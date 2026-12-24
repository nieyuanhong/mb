package main

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nieyuanhong/mb/internal/worker"
)

const (
	defaultLocalMaxPidsPct  = 60.0 // queue new local jobs without forking when cgroup PID usage >= 60%
	defaultLocalHardPidsPct = 75.0 // zero-fork reap top runaway local PGID when cgroup PID usage >= 75%
)

// trackedLocalJob holds runtime metadata for an in-flight local test job so the guard
// can reap its entire process group without forking.
type trackedLocalJob struct {
	JobID      string
	Filename   string
	PGID       int
	StartedAt  time.Time
	Deadline   time.Time
	Cancel     context.CancelFunc
	Reaped     atomic.Bool
	ReapReason string
}

// localJobGuard enforces cgroup v2 PID admission backpressure and zero-fork PGID reaping
// for locally executed tests/local/ jobs.
type localJobGuard struct {
	maxPidsPct  float64
	hardPidsPct float64

	sampler       func() worker.ResourceSnapshot
	threadCounter func(map[int]struct{}) map[int]int
	killer        func(pgid int) error

	startMu       sync.Mutex
	mu            sync.Mutex
	jobs          map[string]*trackedLocalJob
	reapedCount   atomic.Int64
	zombiesReaped atomic.Int64
	zombiePPID1   atomic.Int64
}

func newLocalJobGuard() *localJobGuard {
	return &localJobGuard{
		maxPidsPct:    parseEnvFloat("MB_MAX_PIDS_PCT", defaultLocalMaxPidsPct),
		hardPidsPct:   parseEnvFloat("MB_HARD_PIDS_PCT", defaultLocalHardPidsPct),
		sampler:       worker.SampleSystemResources,
		threadCounter: worker.CountPGIDThreads,
		killer:        worker.KillProcessGroup,
		jobs:          make(map[string]*trackedLocalJob),
	}
}

func parseEnvFloat(key string, fallback float64) float64 {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	v, err := strconv.ParseFloat(raw, 64)
	if err != nil {
		return fallback
	}
	return v
}

func (g *localJobGuard) sample() worker.ResourceSnapshot {
	if g == nil {
		return worker.SampleSystemResources()
	}
	if g.sampler != nil {
		return g.sampler()
	}
	return worker.SampleSystemResources()
}

// checkAdmission returns a non-empty busy message if cgroup PID usage is at or above maxPidsPct.
func (g *localJobGuard) checkAdmission() string {
	if g == nil || g.maxPidsPct <= 0 {
		return ""
	}
	snap := g.sample()
	if !snap.PidsValid {
		return ""
	}
	if snap.PidsUsedPct >= g.maxPidsPct {
		return fmt.Sprintf("local busy: cgroup PID pressure (used %d/%d = %.1f%% >= limit %.1f%%)",
			snap.PidsCurrent, snap.PidsMax, snap.PidsUsedPct, g.maxPidsPct)
	}
	return ""
}

func (g *localJobGuard) Register(job *trackedLocalJob) {
	if g == nil || job == nil || job.JobID == "" {
		return
	}
	g.mu.Lock()
	if g.jobs == nil {
		g.jobs = make(map[string]*trackedLocalJob)
	}
	g.jobs[job.JobID] = job
	g.mu.Unlock()
}

func (g *localJobGuard) Unregister(jobID string) {
	if g == nil || jobID == "" {
		return
	}
	g.mu.Lock()
	delete(g.jobs, jobID)
	g.mu.Unlock()
}

func (g *localJobGuard) ReapedCount() int64 {
	if g == nil {
		return 0
	}
	return g.reapedCount.Load()
}

func (g *localJobGuard) ZombiesReaped() int64 {
	if g == nil {
		return 0
	}
	return g.zombiesReaped.Load()
}

func (g *localJobGuard) ZombiePPID1Count() int64 {
	if g == nil {
		return 0
	}
	return g.zombiePPID1.Load()
}

func (g *localJobGuard) isManagedPID(pid int) bool {
	if g == nil || pid <= 0 {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, j := range g.jobs {
		if j != nil && j.PGID == pid {
			return true
		}
	}
	return false
}

// ReapOrphanZombies reaps orphaned descendant zombie processes reparented to mb
// via Linux PR_SET_CHILD_SUBREAPER, skipping active direct children managed by cmd.Wait.
func (g *localJobGuard) ReapOrphanZombies() int {
	if g == nil {
		return 0
	}
	g.startMu.Lock()
	n, _, ppid1 := scanAndReapZombies(g.isManagedPID)
	g.startMu.Unlock()
	g.zombiePPID1.Store(int64(ppid1))
	if n > 0 {
		total := g.zombiesReaped.Add(int64(n))
		fmt.Fprintf(os.Stderr, "[mb local guard] ZOMBIE_REAP count=%d total=%d\n", n, total)
	}
	return n
}

// ReapVictim selects one active local job using zero-fork smart victim priority:
//  1. Already past Deadline (most overdue first)
//  2. Highest live thread count in its PGID (zero-fork /proc scan)
//  3. Oldest StartedAt
//
// It then sends SIGKILL directly to -pgid without forking and cancels the job context.
func (g *localJobGuard) ReapVictim(reason string, now time.Time) (jobID string, pgid int, threads int, reaped bool) {
	if g == nil {
		return "", 0, 0, false
	}
	g.mu.Lock()
	candidates := make([]*trackedLocalJob, 0, len(g.jobs))
	pgidSet := make(map[int]struct{}, len(g.jobs))
	for _, j := range g.jobs {
		if j == nil || j.Reaped.Load() || j.PGID <= 0 {
			continue
		}
		candidates = append(candidates, j)
		pgidSet[j.PGID] = struct{}{}
	}
	g.mu.Unlock()

	if len(candidates) == 0 {
		return "", 0, 0, false
	}

	var counts map[int]int
	if g.threadCounter != nil {
		counts = g.threadCounter(pgidSet)
	}

	victim := candidates[0]
	victimOverdue := !victim.Deadline.IsZero() && now.After(victim.Deadline)
	victimThreads := counts[victim.PGID]

	for _, c := range candidates[1:] {
		cOverdue := !c.Deadline.IsZero() && now.After(c.Deadline)
		cThreads := counts[c.PGID]

		if cOverdue != victimOverdue {
			if cOverdue {
				victim, victimOverdue, victimThreads = c, cOverdue, cThreads
			}
			continue
		}
		if cOverdue && victimOverdue {
			// Both overdue: pick the one whose deadline passed earliest.
			if c.Deadline.Before(victim.Deadline) {
				victim, victimThreads = c, cThreads
			}
			continue
		}
		if cThreads != victimThreads {
			if cThreads > victimThreads {
				victim, victimThreads = c, cThreads
			}
			continue
		}
		if c.StartedAt.Before(victim.StartedAt) {
			victim, victimThreads = c, cThreads
		}
	}

	if !victim.Reaped.CompareAndSwap(false, true) {
		return "", 0, 0, false
	}
	victim.ReapReason = reason

	killFn := g.killer
	if killFn == nil {
		killFn = worker.KillProcessGroup
	}
	_ = killFn(victim.PGID)
	if victim.Cancel != nil {
		victim.Cancel()
	}
	g.reapedCount.Add(1)

	snap := g.sample()
	fmt.Fprintf(os.Stderr, "[mb local guard] REAP_EVENT reason=%s job_id=%s filename=%s pgid=%d pgid_threads=%d pids=%d/%d (%.1f%%)\n",
		reason, victim.JobID, victim.Filename, victim.PGID, victimThreads, snap.PidsCurrent, snap.PidsMax, snap.PidsUsedPct)
	return victim.JobID, victim.PGID, victimThreads, true
}

// CheckHeartbeatPressure runs on the already-live 1s heartbeat goroutine (zero fork).
// It reaps any overdue local job (deadline + 2s grace) or, if cgroup PID usage >= hardPidsPct,
// reaps the top offending local job PGID.
func (g *localJobGuard) CheckHeartbeatPressure(now time.Time) (snap worker.ResourceSnapshot, reaped bool) {
	if g != nil {
		g.ReapOrphanZombies()
	}
	snap = g.sample()
	if g == nil {
		return snap, false
	}

	// 1. Reap any stuck job past deadline + 2s grace.
	g.mu.Lock()
	hasOverdue := false
	for _, j := range g.jobs {
		if j != nil && !j.Reaped.Load() && !j.Deadline.IsZero() && now.After(j.Deadline.Add(2*time.Second)) {
			hasOverdue = true
			break
		}
	}
	g.mu.Unlock()
	if hasOverdue {
		_, _, _, ok := g.ReapVictim("timeout", now)
		if ok {
			return snap, true
		}
	}

	// 2. Hard cgroup PID ceiling enforcement (default 75%).
	if snap.PidsValid && g.hardPidsPct > 0 && snap.PidsUsedPct >= g.hardPidsPct {
		_, _, _, ok := g.ReapVictim("hard_pids", now)
		return snap, ok
	}
	return snap, false
}
