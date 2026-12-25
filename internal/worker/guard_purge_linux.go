//go:build linux

package worker

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/nieyuanhong/mb/internal/protocol"
)

var guardPurgeProtectedExactComms = map[string]struct{}{
	"shell_wrapper.p": {},
	"systemd":         {},
	"init":            {},
	"runit":           {},
	"s6-svscan":       {},
	"tini":            {},
	"dumb-init":       {},
	"docker-init":     {},
	"catatonit":       {},
	"mb":              {},
	"mb-worker":       {},
	"mb-relay":        {},
	"mb-tproxy":       {},
	"tailscaled":      {},
	"sshd":            {},
	"cloudflared":     {},
}

var guardPurgeProtectedCommPrefixes = []string{
	"sandbox_bridge",
	"vmaas_tiered",
	"plyfs-fuse",
	"plyfs-daemon",
}

func (w *Worker) ballastPIDSet() map[int]struct{} {
	w.ballastMu.Lock()
	defer w.ballastMu.Unlock()
	out := make(map[int]struct{}, len(w.ballastProcs))
	for _, bp := range w.ballastProcs {
		if bp != nil && bp.pid > 1 {
			out[bp.pid] = struct{}{}
		}
	}
	return out
}

type procMeta struct {
	pid     int
	ppid    int
	state   string
	threads int
	uid     int
	hasUID  bool
	comm    string
	cmdline string
}

func readAllProcMeta(procRoot string) map[int]procMeta {
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return nil
	}
	res := make(map[int]procMeta, len(entries))
	for _, ent := range entries {
		name := ent.Name()
		if len(name) == 0 || name[0] < '0' || name[0] > '9' {
			continue
		}
		pid, err := strconv.Atoi(name)
		if err != nil || pid <= 0 {
			continue
		}
		statRaw, err := os.ReadFile(filepath.Join(procRoot, name, "stat"))
		if err != nil {
			continue
		}
		comm, state, ppid, ok := parseProcStatSummary(string(statRaw))
		if !ok {
			continue
		}
		pm := procMeta{
			pid:     pid,
			ppid:    ppid,
			state:   state,
			threads: 1,
			comm:    comm,
		}
		if statusRaw, err := os.ReadFile(filepath.Join(procRoot, name, "status")); err == nil {
			s := string(statusRaw)
			if t := parseProcStatusThreads(s); t > 0 {
				pm.threads = t
			}
			if u, uok := parseProcStatusUID(s); uok {
				pm.uid = u
				pm.hasUID = true
			}
		}
		if cmdRaw, err := os.ReadFile(filepath.Join(procRoot, name, "cmdline")); err == nil && len(cmdRaw) > 0 {
			pm.cmdline = strings.TrimSpace(strings.ReplaceAll(string(cmdRaw), "\x00", " "))
		}
		res[pid] = pm
	}
	return res
}

func parseProcStatusUID(status string) (int, bool) {
	for _, line := range strings.Split(status, "\n") {
		if !strings.HasPrefix(line, "Uid:") {
			continue
		}
		fields := strings.Fields(strings.TrimPrefix(line, "Uid:"))
		if len(fields) == 0 {
			return 0, false
		}
		u, err := strconv.Atoi(fields[0])
		if err != nil {
			return 0, false
		}
		return u, true
	}
	return 0, false
}

func isProtectedPurgeProc(pm procMeta, protectedPIDs map[int]struct{}, selfUID int) bool {
	if pm.pid <= 2 || pm.state == "Z" {
		return true
	}
	if _, ok := protectedPIDs[pm.pid]; ok {
		return true
	}
	// Skip kernel threads
	if pm.ppid == 2 && pm.cmdline == "" {
		return true
	}
	// UID safety: only signal processes owned by our own UID when UID info is available
	if selfUID >= 0 && pm.hasUID && pm.uid != selfUID {
		return true
	}
	if _, ok := guardPurgeProtectedExactComms[pm.comm]; ok {
		return true
	}
	for _, pfx := range guardPurgeProtectedCommPrefixes {
		if strings.HasPrefix(pm.comm, pfx) {
			return true
		}
	}
	if strings.Contains(pm.cmdline, "spark-disk-gc.sh") || strings.Contains(pm.cmdline, "spark-rescue-worker.sh") {
		return true
	}
	return false
}

func collectAncestorPIDs(procs map[int]procMeta, startPID int) map[int]struct{} {
	anc := map[int]struct{}{1: {}, startPID: {}}
	cur := startPID
	for step := 0; step < 64; step++ {
		pm, ok := procs[cur]
		if !ok || pm.ppid <= 1 {
			break
		}
		if _, seen := anc[pm.ppid]; seen {
			break
		}
		anc[pm.ppid] = struct{}{}
		cur = pm.ppid
	}
	return anc
}

func hasMatchedAncestor(procs map[int]procMeta, pid int, matched map[int]struct{}) bool {
	cur := pid
	for step := 0; step < 64; step++ {
		if _, ok := matched[cur]; ok {
			return true
		}
		pm, ok := procs[cur]
		if !ok || pm.ppid <= 1 || pm.ppid == cur {
			return false
		}
		cur = pm.ppid
	}
	return false
}

func selectPurgeTargets(procs map[int]procMeta, selfPID, selfUID int, ballastPIDs map[int]struct{}, matchFilter string) (targets []procMeta, protectedCount int) {
	protected := collectAncestorPIDs(procs, selfPID)
	for bpid := range ballastPIDs {
		protected[bpid] = struct{}{}
	}
	matchLower := strings.ToLower(strings.TrimSpace(matchFilter))

	var matchedRoots map[int]struct{}
	if matchLower != "" {
		matchedRoots = make(map[int]struct{})
		for _, pm := range procs {
			if isProtectedPurgeProc(pm, protected, selfUID) {
				continue
			}
			if strings.Contains(strings.ToLower(pm.comm), matchLower) ||
				strings.Contains(strings.ToLower(pm.cmdline), matchLower) {
				matchedRoots[pm.pid] = struct{}{}
			}
		}
	}

	for _, pm := range procs {
		if isProtectedPurgeProc(pm, protected, selfUID) {
			protectedCount++
			continue
		}
		if matchLower != "" && !hasMatchedAncestor(procs, pm.pid, matchedRoots) {
			protectedCount++
			continue
		}
		targets = append(targets, pm)
	}
	return targets, protectedCount
}

// purgeRunawayProcs performs zero-fork multi-wave SIGSTOP freeze followed by SIGKILL.
// Freezing first chokes active fork-bombs so processes cannot spawn new children while being killed.
func purgeRunawayProcs(procRoot string, selfPID, selfUID int, ballastPIDs map[int]struct{}, matchFilter string, dryRun bool) (purged []protocol.GuardProcInfo, protectedCount int, summary string) {
	procs := readAllProcMeta(procRoot)
	targets, prot := selectPurgeTargets(procs, selfPID, selfUID, ballastPIDs, matchFilter)
	protectedCount = prot

	if dryRun {
		out := make([]protocol.GuardProcInfo, 0, len(targets))
		for _, pm := range targets {
			out = append(out, protocol.GuardProcInfo{
				PID:     pm.pid,
				PPID:    pm.ppid,
				State:   pm.state,
				Threads: pm.threads,
				Comm:    pm.comm,
			})
		}
		return out, protectedCount, fmt.Sprintf("dry-run: would purge %d process(es) (protected=%d, match=%q)", len(out), protectedCount, matchFilter)
	}

	frozen := make(map[int]procMeta, len(targets))
	// Wave 1..3: rapid SIGSTOP freeze to choke active fork-storms before killing
	for wave := 0; wave < 3; wave++ {
		if wave > 0 {
			time.Sleep(20 * time.Millisecond)
			procs = readAllProcMeta(procRoot)
			targets, prot = selectPurgeTargets(procs, selfPID, selfUID, ballastPIDs, matchFilter)
			protectedCount = prot
		}
		newFrozen := 0
		for _, pm := range targets {
			if _, already := frozen[pm.pid]; already {
				continue
			}
			_ = syscall.Kill(pm.pid, syscall.SIGSTOP)
			frozen[pm.pid] = pm
			newFrozen++
		}
		if newFrozen == 0 {
			break
		}
	}

	// Kill wave: SIGKILL every frozen target
	killed := 0
	out := make([]protocol.GuardProcInfo, 0, len(frozen))
	for pid, pm := range frozen {
		if err := syscall.Kill(pid, syscall.SIGKILL); err == nil {
			killed++
		}
		out = append(out, protocol.GuardProcInfo{
			PID:     pm.pid,
			PPID:    pm.ppid,
			State:   pm.state,
			Threads: pm.threads,
			Comm:    pm.comm,
		})
	}
	if len(frozen) > 0 {
		time.Sleep(50 * time.Millisecond)
	}
	return out, protectedCount, fmt.Sprintf("zero-fork purge complete: frozen=%d killed=%d protected=%d (match=%q)", len(frozen), killed, protectedCount, matchFilter)
}
