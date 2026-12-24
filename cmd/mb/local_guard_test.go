package main

import (
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nieyuanhong/mb/internal/protocol"
	"github.com/nieyuanhong/mb/internal/worker"
)

func TestLocalGuardAdmissionBackpressureZeroFork(t *testing.T) {
	g := &localJobGuard{
		maxPidsPct:  60.0,
		hardPidsPct: 75.0,
		sampler: func() worker.ResourceSnapshot {
			return worker.ResourceSnapshot{
				PidsValid:   true,
				PidsCurrent: 6000,
				PidsMax:     9435,
				PidsUsedPct: 63.6,
			}
		},
		jobs: make(map[string]*trackedLocalJob),
	}

	req := protocol.TestRunRequest{
		JobID:      "job-pressure-1",
		Filename:   "noop.sh",
		ContentB64: base64.StdEncoding.EncodeToString([]byte("echo should-not-run\n")),
		Timeout:    10,
	}
	resp := runLocalTestScriptWithGuard(context.Background(), t.TempDir(), req, "", g)
	if resp.OK || resp.Status != "busy" || resp.ExitCode != 429 || !strings.Contains(resp.Error, "PID pressure") {
		t.Fatalf("expected busy/429 PID pressure rejection before fork, got %+v", resp)
	}
}

func TestLocalGuardSmartVictimPriority(t *testing.T) {
	now := time.Now()
	var mu sync.Mutex
	var killed []int
	g := &localJobGuard{
		maxPidsPct:  60.0,
		hardPidsPct: 75.0,
		sampler: func() worker.ResourceSnapshot {
			return worker.ResourceSnapshot{PidsValid: true, PidsCurrent: 7200, PidsMax: 9435, PidsUsedPct: 76.3}
		},
		threadCounter: func(pgids map[int]struct{}) map[int]int {
			return map[int]int{
				101: 2,    // oldest but tiny (e.g. flow-merge.sh)
				102: 2400, // younger but huge (e.g. cargo test)
				103: 5,    // overdue job
			}
		},
		killer: func(pgid int) error {
			mu.Lock()
			killed = append(killed, pgid)
			mu.Unlock()
			return nil
		},
		jobs: make(map[string]*trackedLocalJob),
	}

	g.Register(&trackedLocalJob{JobID: "tiny-old", Filename: "flow-merge.sh", PGID: 101, StartedAt: now.Add(-60 * time.Second), Deadline: now.Add(60 * time.Second)})
	g.Register(&trackedLocalJob{JobID: "heavy-cargo", Filename: "cargo.sh", PGID: 102, StartedAt: now.Add(-10 * time.Second), Deadline: now.Add(60 * time.Second)})
	g.Register(&trackedLocalJob{JobID: "overdue-job", Filename: "stuck.sh", PGID: 103, StartedAt: now.Add(-30 * time.Second), Deadline: now.Add(-5 * time.Second)})

	// 1st reap: must pick overdue job (103)
	id1, pgid1, _, ok1 := g.ReapVictim("hard_pids", now)
	if !ok1 || id1 != "overdue-job" || pgid1 != 103 {
		t.Fatalf("1st reap expected overdue-job/103, got id=%q pgid=%d ok=%v", id1, pgid1, ok1)
	}

	// 2nd reap: must pick highest thread count PGID (102), NOT tiny oldest (101)
	id2, pgid2, threads2, ok2 := g.ReapVictim("hard_pids", now)
	if !ok2 || id2 != "heavy-cargo" || pgid2 != 102 || threads2 != 2400 {
		t.Fatalf("2nd reap expected heavy-cargo/102/2400, got id=%q pgid=%d threads=%d ok=%v", id2, pgid2, threads2, ok2)
	}

	// 3rd reap: falls back to remaining oldest job (101)
	id3, pgid3, _, ok3 := g.ReapVictim("eagain", now)
	if !ok3 || id3 != "tiny-old" || pgid3 != 101 {
		t.Fatalf("3rd reap expected tiny-old/101, got id=%q pgid=%d ok=%v", id3, pgid3, ok3)
	}

	if g.ReapedCount() != 3 {
		t.Fatalf("expected ReapedCount=3, got %d", g.ReapedCount())
	}
}

func isProcessActiveNonZombie(pid int) bool {
	if !isProcessAlive(pid) {
		return false
	}
	raw, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "status"))
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "State:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 && (fields[1] == "Z" || fields[1] == "X") {
				return false
			}
			return true
		}
	}
	return true
}

func TestLocalRunnerKillsOrphanProcessGroupOnTimeout(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix PGID test")
	}
	dir := t.TempDir()
	pidFile := filepath.Join(dir, "grandchild.pid")
	script := "sleep 30 &\necho $! > " + pidFile + "\nwait\n"
	req := protocol.TestRunRequest{
		JobID:      "job-orphan-timeout",
		Filename:   "orphan.sh",
		ContentB64: base64.StdEncoding.EncodeToString([]byte(script)),
		Timeout:    1,
	}
	resp := runLocalTestScriptWithGuard(context.Background(), dir, req, "", nil)
	if resp.Status != "timeout" || resp.ExitCode != 124 {
		t.Fatalf("expected timeout/124, got %+v", resp)
	}
	raw, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatalf("expected grandchild pid file: %v", err)
	}
	gcPID, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || gcPID <= 0 {
		t.Fatalf("invalid grandchild pid: %q", string(raw))
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && isProcessActiveNonZombie(gcPID) {
		time.Sleep(50 * time.Millisecond)
	}
	if isProcessActiveNonZombie(gcPID) {
		t.Fatalf("grandchild pid %d survived local runner timeout (Setpgid killpg failed)", gcPID)
	}
}
