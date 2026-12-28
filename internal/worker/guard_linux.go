//go:build linux

package worker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/nieyuanhong/mb/internal/protocol"
)

const (
	guardDefaultAllowedPID1Comm = "shell_wrapper.p"
	guardDefaultShellSockPath   = "/tmp/shell.sock"
	guardSigTermBitMask         = uint64(1) << (15 - 1) // SIGTERM (15) -> 0x4000
	guardMaxBallast             = 16
	guardDefaultTopProcs        = 10
)

var guardDisallowedPID1Comms = map[string]struct{}{
	"":            {},
	"systemd":     {},
	"init":        {},
	"runit":       {},
	"s6-svscan":   {},
	"tini":        {},
	"dumb-init":   {},
	"docker-init": {},
	"catatonit":   {},
}

type ballastProc struct {
	pid  int
	cmd  *exec.Cmd
	done chan struct{}
}

// startBallast pre-spawns N ultra-lightweight sleeping placeholder processes so
// emergency operators can release N guaranteed PID slots without forking.
func (w *Worker) startBallast(ctx context.Context) {
	n := w.cfg.RescueBallast
	if n <= 0 {
		return
	}
	if n > guardMaxBallast {
		n = guardMaxBallast
	}
	w.ballastMu.Lock()
	defer w.ballastMu.Unlock()

	for i := 0; i < n; i++ {
		cmd := exec.Command("sleep", "infinity")
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		if err := cmd.Start(); err != nil {
			log.Printf("[mb-worker] rescue ballast %d/%d start failed: %v", i+1, n, err)
			break
		}
		bp := &ballastProc{
			pid:  cmd.Process.Pid,
			cmd:  cmd,
			done: make(chan struct{}),
		}
		go func(b *ballastProc) {
			_ = b.cmd.Wait()
			close(b.done)
		}(bp)
		w.ballastProcs = append(w.ballastProcs, bp)
	}
	if len(w.ballastProcs) > 0 {
		log.Printf("[mb-worker] rescue ballast active: %d sacrificial PID slots reserved", len(w.ballastProcs))
	}
}

// releaseBallast kills and reaps all reserved sacrificial ballast processes with zero forks.
func (w *Worker) releaseBallast() int {
	w.ballastMu.Lock()
	procs := w.ballastProcs
	w.ballastProcs = nil
	w.ballastMu.Unlock()

	freed := 0
	for _, bp := range procs {
		if bp == nil || bp.pid <= 1 {
			continue
		}
		err := syscall.Kill(bp.pid, syscall.SIGKILL)
		if err == nil || errors.Is(err, syscall.ESRCH) {
			freed++
		}
		select {
		case <-bp.done:
		case <-time.After(1 * time.Second):
		}
	}
	return freed
}

func (w *Worker) ballastCount() int {
	w.ballastMu.Lock()
	defer w.ballastMu.Unlock()
	alive := 0
	for _, bp := range w.ballastProcs {
		if bp == nil {
			continue
		}
		select {
		case <-bp.done:
		default:
			alive++
		}
	}
	return alive
}

// handleGuard executes zero-fork in-process rescue diagnostics and actions on Linux.
// It always bypasses execution slots and resource admission gates so it remains
// reachable even when cgroup pids.max is saturated (EAGAIN).
func (w *Worker) handleGuard(raw json.RawMessage) (protocol.GuardResponse, func()) {
	start := time.Now()
	var req protocol.GuardRequest
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &req); err != nil {
			return protocol.GuardResponse{
				OK:         false,
				Node:       w.cfg.NodeName,
				OS:         runtime.GOOS,
				Error:      "invalid guard request: " + err.Error(),
				DurationMs: time.Since(start).Milliseconds(),
			}, nil
		}
	}
	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action == "" {
		action = "status"
	}

	procRoot := w.guardProcRoot
	if procRoot == "" {
		procRoot = "/proc"
	}
	allowedComm := strings.TrimSpace(os.Getenv("MB_PID1_ALLOWED_COMM"))
	if allowedComm == "" {
		allowedComm = strings.TrimSpace(os.Getenv("SPARK_PID1_ALLOWED_COMM"))
	}
	if allowedComm == "" {
		allowedComm = guardDefaultAllowedPID1Comm
	}

	snap := w.sampleResources()
	zTotal, zPPID1, topProcs := scanProcGuard(procRoot, guardDefaultTopProcs)
	comm, sigtermOK, safe := inspectPID1Guard(procRoot, allowedComm)

	resp := protocol.GuardResponse{
		OK:             true,
		Node:           w.cfg.NodeName,
		OS:             runtime.GOOS,
		Action:         action,
		PidsValid:      snap.PidsValid,
		PidsCurrent:    snap.PidsCurrent,
		PidsMax:        snap.PidsMax,
		PidsUsedPct:    float64(int(snap.PidsUsedPct*10+0.5)) / 10.0,
		ZombiesTotal:   zTotal,
		ZombiePPID1:    zPPID1,
		PID1Comm:       comm,
		PID1SigtermOK:  sigtermOK,
		PID1TargetSafe: safe,
		BallastCount:   w.ballastCount(),
	}
	if safe {
		sockPath := strings.TrimSpace(os.Getenv("MB_SHELL_SOCK_PATH"))
		if sockPath == "" {
			sockPath = guardDefaultShellSockPath
		}
		sockOK := inspectShellSock(sockPath)
		resp.ShellSockPath = sockPath
		resp.ShellSockOK = &sockOK
	}

	switch action {
	case "status":
		resp.TopProcs = topProcs
		resp.Message = "zero-fork guard status ok"
		resp.DurationMs = time.Since(start).Milliseconds()
		return resp, nil

	case "release_ballast":
		freed := w.releaseBallast()
		resp.BallastCount = w.ballastCount()
		resp.Triggered = freed > 0
		resp.Message = fmt.Sprintf("released %d sacrificial ballast slot(s)", freed)
		resp.DurationMs = time.Since(start).Milliseconds()
		return resp, nil

	case "kill":
		if req.PID <= 1 {
			resp.OK = false
			resp.Error = "refused: pid must be > 1 (use action=reset for PID 1)"
			resp.DurationMs = time.Since(start).Milliseconds()
			return resp, nil
		}
		if req.PID == os.Getpid() {
			resp.OK = false
			resp.Error = "refused: cannot kill mb-worker rescue process itself"
			resp.DurationMs = time.Since(start).Milliseconds()
			return resp, nil
		}
		sig := syscall.SIGTERM
		sigName := "SIGTERM"
		switch strings.ToUpper(strings.TrimSpace(req.Signal)) {
		case "", "TERM", "SIGTERM":
			sig = syscall.SIGTERM
			sigName = "SIGTERM"
		case "KILL", "SIGKILL", "9":
			sig = syscall.SIGKILL
			sigName = "SIGKILL"
		default:
			resp.OK = false
			resp.Error = "unsupported signal (use TERM or KILL): " + req.Signal
			resp.DurationMs = time.Since(start).Milliseconds()
			return resp, nil
		}
		target := req.PID
		if req.PGID {
			target = -req.PID
		}
		if err := syscall.Kill(target, sig); err != nil {
			resp.OK = false
			resp.Error = fmt.Sprintf("kill(%d, %s): %v", target, sigName, err)
			resp.DurationMs = time.Since(start).Milliseconds()
			return resp, nil
		}
		resp.Triggered = true
		resp.Message = fmt.Sprintf("sent %s to %d (pgid=%v) with zero forks", sigName, target, req.PGID)
		resp.DurationMs = time.Since(start).Milliseconds()
		return resp, nil

	case "reset":
		if !safe {
			resp.OK = false
			resp.Error = fmt.Sprintf("refused: unsafe PID 1 target (comm=%q sigterm_caught=%v allowed=%q)", comm, sigtermOK, allowedComm)
			resp.DurationMs = time.Since(start).Milliseconds()
			return resp, nil
		}
		if req.DryRun {
			resp.Message = fmt.Sprintf("dry-run ok: pid1_comm=%s sigterm_caught=%v pids=%d/%d zombie_ppid1=%d",
				comm, sigtermOK, snap.PidsCurrent, snap.PidsMax, zPPID1)
			resp.DurationMs = time.Since(start).Milliseconds()
			return resp, nil
		}
		resp.Triggered = true
		resp.Message = fmt.Sprintf("reply sent; draining FUSE and sending SIGTERM to PID 1 (%s) in 300ms", comm)
		resp.DurationMs = time.Since(start).Milliseconds()
		postReply := func() {
			time.Sleep(300 * time.Millisecond)
			drainFUSEZeroFork(procRoot)
			if err := syscall.Kill(1, syscall.SIGTERM); err != nil {
				log.Printf("[mb-worker] remote guard reset: kill(1, SIGTERM) failed: %v", err)
			}
		}
		return resp, postReply

	case "purge":
		purged, _, msg := purgeRunawayProcs(procRoot, os.Getpid(), os.Getuid(), w.ballastPIDSet(), req.Match, req.DryRun)
		resp.TopProcs = purged
		resp.Triggered = !req.DryRun && len(purged) > 0
		resp.Message = msg
		if !req.DryRun {
			after := w.sampleResources()
			resp.PidsValid = after.PidsValid
			resp.PidsCurrent = after.PidsCurrent
			resp.PidsMax = after.PidsMax
			resp.PidsUsedPct = float64(int(after.PidsUsedPct*10+0.5)) / 10.0
		}
		resp.DurationMs = time.Since(start).Milliseconds()
		return resp, nil

	default:
		resp.OK = false
		resp.Error = "unsupported guard action (use status, kill, release_ballast, purge, reset): " + action
		resp.DurationMs = time.Since(start).Milliseconds()
		return resp, nil
	}
}

func inspectPID1Guard(procRoot, allowedComm string) (comm string, sigtermCaught bool, safe bool) {
	rawComm, err := os.ReadFile(filepath.Join(procRoot, "1", "comm"))
	if err != nil {
		return "", false, false
	}
	comm = strings.TrimSpace(string(rawComm))
	if _, banned := guardDisallowedPID1Comms[comm]; banned {
		return comm, false, false
	}
	if allowedComm == "" || comm != allowedComm {
		return comm, false, false
	}
	rawStatus, err := os.ReadFile(filepath.Join(procRoot, "1", "status"))
	if err != nil {
		return comm, false, false
	}
	for _, line := range strings.Split(string(rawStatus), "\n") {
		if !strings.HasPrefix(line, "SigCgt:") {
			continue
		}
		hexVal := strings.TrimSpace(strings.TrimPrefix(line, "SigCgt:"))
		v, err := strconv.ParseUint(hexVal, 16, 64)
		if err != nil {
			return comm, false, false
		}
		sigtermCaught = (v & guardSigTermBitMask) != 0
		return comm, sigtermCaught, sigtermCaught
	}
	return comm, false, false
}

func scanProcGuard(procRoot string, topN int) (zombiesTotal int, zombiePPID1 int, topProcs []protocol.GuardProcInfo) {
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return 0, 0, nil
	}
	live := make([]protocol.GuardProcInfo, 0, 64)
	for _, entry := range entries {
		name := entry.Name()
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
		if state == "Z" {
			zombiesTotal++
			if ppid == 1 {
				zombiePPID1++
			}
			continue
		}
		threads := 1
		if statusRaw, err := os.ReadFile(filepath.Join(procRoot, name, "status")); err == nil {
			if t := parseProcStatusThreads(string(statusRaw)); t > 0 {
				threads = t
			}
		}
		live = append(live, protocol.GuardProcInfo{
			PID:     pid,
			PPID:    ppid,
			State:   state,
			Threads: threads,
			Comm:    comm,
		})
	}
	slices.SortFunc(live, func(a, b protocol.GuardProcInfo) int {
		if a.Threads != b.Threads {
			if a.Threads > b.Threads {
				return -1
			}
			return 1
		}
		if a.PID < b.PID {
			return -1
		}
		if a.PID > b.PID {
			return 1
		}
		return 0
	})
	if topN > 0 && len(live) > topN {
		live = live[:topN]
	}
	return zombiesTotal, zombiePPID1, live
}

func parseProcStatSummary(stat string) (comm string, state string, ppid int, ok bool) {
	openIdx := strings.IndexByte(stat, '(')
	closeIdx := strings.LastIndexByte(stat, ')')
	if openIdx < 0 || closeIdx <= openIdx || closeIdx+2 >= len(stat) {
		return "", "", 0, false
	}
	comm = stat[openIdx+1 : closeIdx]
	fields := strings.Fields(stat[closeIdx+2:])
	if len(fields) < 2 {
		return "", "", 0, false
	}
	state = fields[0]
	ppid, err := strconv.Atoi(fields[1])
	if err != nil {
		return "", "", 0, false
	}
	return comm, state, ppid, true
}

func drainFUSEZeroFork(procRoot string) {
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return
	}
	var pids []int
	for _, entry := range entries {
		name := entry.Name()
		if len(name) == 0 || name[0] < '0' || name[0] > '9' {
			continue
		}
		pid, err := strconv.Atoi(name)
		if err != nil || pid <= 1 {
			continue
		}
		rawComm, err := os.ReadFile(filepath.Join(procRoot, name, "comm"))
		if err != nil {
			continue
		}
		if strings.TrimSpace(string(rawComm)) == "plyfs-fuse-over" {
			_ = syscall.Kill(pid, syscall.SIGTERM)
			pids = append(pids, pid)
		}
	}
	if len(pids) == 0 {
		return
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		alive := false
		for _, pid := range pids {
			if _, err := os.Stat(filepath.Join(procRoot, strconv.Itoa(pid))); err == nil {
				alive = true
				break
			}
		}
		if !alive {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// inspectShellSock verifies without forking that path exists and is a Unix domain socket.
func inspectShellSock(path string) bool {
	if strings.TrimSpace(path) == "" {
		return false
	}
	info, err := os.Lstat(path)
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeSocket != 0
}
