//go:build linux

package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/nieyuanhong/mb/internal/worker"
)

const (
	defaultPID1AllowedComm         = "shell_wrapper.p"
	defaultShellSockPath           = "/tmp/shell.sock"
	defaultShellSockStrikes        = 2
	defaultPID1ZombiePct           = 85
	defaultPID1MinFree             = 200
	defaultPID1MinFreeZombiePct    = 65
	defaultPID1RequiredStrikes     = 2
	defaultPID1CooldownSec         = 1800
	defaultPID1MaxPerHour          = 2
	defaultPiggybackWarnPidsPct    = 70.0
	defaultPID1MonitorHardPidsPct  = 75.0
	sigTermBitMask                 = uint64(1) << (15 - 1) // SIGTERM (15) -> 0x4000
	fuseDrainMaxWait               = 3 * time.Second
	fuseDrainPollInterval          = 100 * time.Millisecond
)

var pid1DisallowedComms = map[string]struct{}{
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

type pid1ResetState struct {
	LastEpoch int64
	WinStart  int64
	WinCount  int
	Corrupt   bool
}

// pid1CircuitBreaker implements native fail-closed L4 PID 1 zombie saturation recovery.
type pid1CircuitBreaker struct {
	autoReset        bool
	allowedComm      string
	zombiePct        int
	minFree          int64
	minFreeZombiePct int
	requiredStrikes  int
	cooldownSec      int64
	maxPerHour       int

	procRoot    string
	stateFile   string
	disableFile      string
	shellSockPath    string
	shellSockStrikes int

	sampler       func() worker.ResourceSnapshot
	zombieCounter func() (total int, ppid1 int)
	drainFUSE     func() int
	signalPID1    func() error
	nowFn         func() time.Time

	mu              sync.Mutex
	strikes         int
	prevPPID1       int
	lastWarnEpoch        int64
	shellSockSeen        bool
	shellSockMissStrikes int
}

func envBoolDefault(keys []string, fallback bool) bool {
	for _, k := range keys {
		raw := strings.TrimSpace(os.Getenv(k))
		if raw == "" {
			continue
		}
		switch strings.ToLower(raw) {
		case "1", "true", "yes", "on":
			return true
		case "0", "false", "no", "off":
			return false
		}
	}
	return fallback
}

func envIntDefault(keys []string, fallback int) int {
	for _, k := range keys {
		raw := strings.TrimSpace(os.Getenv(k))
		if raw == "" {
			continue
		}
		if v, err := strconv.Atoi(raw); err == nil && v >= 0 {
			return v
		}
	}
	return fallback
}

func envStringDefault(keys []string, fallback string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	return fallback
}

func defaultPID1CachePath(filename string) string {
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		home = "/home/spark"
	}
	return filepath.Join(home, ".cache", filename)
}

func newPID1CircuitBreaker() *pid1CircuitBreaker {
	cb := &pid1CircuitBreaker{
		autoReset:        envBoolDefault([]string{"MB_PID1_AUTO_RESET", "SPARK_PID1_AUTO_RESET"}, true),
		allowedComm:      envStringDefault([]string{"MB_PID1_ALLOWED_COMM", "SPARK_PID1_ALLOWED_COMM"}, defaultPID1AllowedComm),
		zombiePct:        envIntDefault([]string{"MB_PID1_RESET_ZOMBIE_PCT", "SPARK_PID1_RESET_ZOMBIE_PCT"}, defaultPID1ZombiePct),
		minFree:          int64(envIntDefault([]string{"MB_PID1_RESET_MIN_FREE", "SPARK_PID1_RESET_MIN_FREE"}, defaultPID1MinFree)),
		minFreeZombiePct: envIntDefault([]string{"MB_PID1_RESET_MIN_FREE_ZOMBIE_PCT", "SPARK_PID1_RESET_MIN_FREE_ZOMBIE_PCT"}, defaultPID1MinFreeZombiePct),
		requiredStrikes:  envIntDefault([]string{"MB_PID1_RESET_STRIKES", "SPARK_PID1_RESET_STRIKES"}, defaultPID1RequiredStrikes),
		cooldownSec:      int64(envIntDefault([]string{"MB_PID1_RESET_COOLDOWN_SEC", "SPARK_PID1_RESET_COOLDOWN_SEC"}, defaultPID1CooldownSec)),
		maxPerHour:       envIntDefault([]string{"MB_PID1_RESET_MAX_PER_HOUR", "SPARK_PID1_RESET_MAX_PER_HOUR"}, defaultPID1MaxPerHour),
		procRoot:         "/proc",
		stateFile:        envStringDefault([]string{"MB_PID1_STATE_FILE"}, defaultPID1CachePath("spark-pid1-reset.state")),
		disableFile:      envStringDefault([]string{"MB_PID1_DISABLE_FILE"}, defaultPID1CachePath("spark-pid1-reset.disable")),
		shellSockPath:    envStringDefault([]string{"MB_SHELL_SOCK_PATH"}, defaultShellSockPath),
		shellSockStrikes: envIntDefault([]string{"MB_SHELL_SOCK_STRIKES"}, defaultShellSockStrikes),
		sampler:          worker.SampleSystemResources,
		zombieCounter:    countZombiesSnapshot,
		nowFn:            time.Now,
	}
	cb.drainFUSE = cb.gracefulDrainFUSE
	cb.signalPID1 = func() error {
		return syscall.Kill(1, syscall.SIGTERM)
	}
	return cb
}

func (cb *pid1CircuitBreaker) now() time.Time {
	if cb != nil && cb.nowFn != nil {
		return cb.nowFn()
	}
	return time.Now()
}

// inspectPID1 checks /proc/1/comm and /proc/1/status SigCgt (SIGTERM bit 0x4000) without forking.
func (cb *pid1CircuitBreaker) inspectPID1() (comm string, sigtermCaught bool, safe bool) {
	procRoot := cb.procRoot
	if procRoot == "" {
		procRoot = "/proc"
	}
	rawComm, err := os.ReadFile(filepath.Join(procRoot, "1", "comm"))
	if err != nil {
		return "", false, false
	}
	comm = strings.TrimSpace(string(rawComm))
	if _, banned := pid1DisallowedComms[comm]; banned {
		return comm, false, false
	}
	if cb.allowedComm == "" || comm != cb.allowedComm {
		return comm, false, false
	}

	rawStatus, err := os.ReadFile(filepath.Join(procRoot, "1", "status"))
	if err != nil {
		return comm, false, false
	}
	sigtermCaught = statusHasSigCgtBit(string(rawStatus), sigTermBitMask)
	return comm, sigtermCaught, sigtermCaught
}

func statusHasSigCgtBit(statusText string, mask uint64) bool {
	for _, line := range strings.Split(statusText, "\n") {
		if !strings.HasPrefix(line, "SigCgt:") {
			continue
		}
		hexVal := strings.TrimSpace(strings.TrimPrefix(line, "SigCgt:"))
		v, err := strconv.ParseUint(hexVal, 16, 64)
		if err != nil {
			return false
		}
		return (v & mask) != 0
	}
	return false
}

// readState loads persistent reset state. Fail-closed: if the file exists and is
// unreadable, empty (0 bytes), or malformed, Corrupt is set to true.
func (cb *pid1CircuitBreaker) readState() pid1ResetState {
	info, err := os.Stat(cb.stateFile)
	if err != nil {
		if os.IsNotExist(err) {
			return pid1ResetState{}
		}
		return pid1ResetState{Corrupt: true}
	}
	if info.Size() == 0 {
		return pid1ResetState{Corrupt: true}
	}
	raw, err := os.ReadFile(cb.stateFile)
	if err != nil {
		return pid1ResetState{Corrupt: true}
	}
	fields := strings.Fields(strings.TrimSpace(string(raw)))
	if len(fields) != 3 {
		return pid1ResetState{Corrupt: true}
	}
	a, err1 := strconv.ParseInt(fields[0], 10, 64)
	b, err2 := strconv.ParseInt(fields[1], 10, 64)
	c, err3 := strconv.Atoi(fields[2])
	if err1 != nil || err2 != nil || err3 != nil || a < 0 || b < 0 || c < 0 {
		return pid1ResetState{Corrupt: true}
	}
	return pid1ResetState{LastEpoch: a, WinStart: b, WinCount: c}
}

func (cb *pid1CircuitBreaker) writeStateAtomic(st pid1ResetState) error {
	if err := os.MkdirAll(filepath.Dir(cb.stateFile), 0755); err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.tmp.%d.%d", cb.stateFile, os.Getpid(), cb.now().UnixNano())
	payload := fmt.Sprintf("%d %d %d\n", st.LastEpoch, st.WinStart, st.WinCount)
	if err := os.WriteFile(tmp, []byte(payload), 0644); err != nil {
		return err
	}
	if err := os.Rename(tmp, cb.stateFile); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// gracefulDrainFUSE sends SIGTERM to plyfs-fuse-over processes and polls /proc/<pid>
// up to fuseDrainMaxWait (exiting early once all drained) so dirty stripes flush cleanly.
func (cb *pid1CircuitBreaker) gracefulDrainFUSE() int {
	procRoot := cb.procRoot
	if procRoot == "" {
		procRoot = "/proc"
	}
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return 0
	}
	var pids []int
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 1 {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(procRoot, entry.Name(), "comm"))
		if err != nil {
			continue
		}
		if strings.TrimSpace(string(raw)) == "plyfs-fuse-over" {
			if err := syscall.Kill(pid, syscall.SIGTERM); err == nil {
				pids = append(pids, pid)
			}
		}
	}
	if len(pids) == 0 {
		return 0
	}
	deadline := time.Now().Add(fuseDrainMaxWait)
	for time.Now().Before(deadline) {
		alive := 0
		for _, pid := range pids {
			if _, err := os.Stat(filepath.Join(procRoot, strconv.Itoa(pid))); err == nil {
				alive++
			}
		}
		if alive == 0 {
			break
		}
		time.Sleep(fuseDrainPollInterval)
	}
	return len(pids)
}

func (cb *pid1CircuitBreaker) isSaturationTripped(snap worker.ResourceSnapshot, ppid1 int) bool {
	if !snap.PidsValid || snap.PidsMax <= 0 {
		return false
	}
	zpct := int(int64(ppid1) * 100 / snap.PidsMax)
	free := snap.PidsMax - snap.PidsCurrent
	if zpct >= cb.zombiePct {
		return true
	}
	if free <= cb.minFree && zpct >= cb.minFreeZombiePct {
		return true
	}
	return false
}

// AttemptReset executes the fail-closed PID 1 reset path.
// mode must be "auto", "manual", or "dry-run".
func (cb *pid1CircuitBreaker) AttemptReset(mode string, snap worker.ResourceSnapshot, ppid1 int) (triggered bool, reason string) {
	now := cb.now()
	ep := now.Unix()
	ts := now.UTC().Format(time.RFC3339)

	comm, sigtermOK, safe := cb.inspectPID1()
	if !safe {
		reason = fmt.Sprintf("unsupported_pid1(comm=%q expected=%q sigterm_caught=%v)", comm, cb.allowedComm, sigtermOK)
		fmt.Fprintf(os.Stderr, "[%s] PID1_RESET_BLOCKED mode=%s reason=%s\n", ts, mode, reason)
		return false, reason
	}

	if mode == "auto" || strings.HasPrefix(mode, "auto_") {
		if !cb.autoReset {
			return false, "auto_reset_disabled"
		}
		if _, err := os.Stat(cb.disableFile); err == nil {
			cb.logThrottled(ep, fmt.Sprintf("[%s] PID1_RESET_BLOCKED mode=auto reason=disable_file_present file=%s", ts, cb.disableFile))
			return false, "disable_file_present"
		}
		st := cb.readState()
		if st.Corrupt {
			cb.logThrottled(ep, fmt.Sprintf("[%s] PID1_RESET_BLOCKED mode=auto reason=state_file_corrupt file=%s", ts, cb.stateFile))
			return false, "state_file_corrupt"
		}
		if st.LastEpoch > 0 && (ep-st.LastEpoch) < cb.cooldownSec {
			rem := cb.cooldownSec - (ep - st.LastEpoch)
			cb.logThrottled(ep, fmt.Sprintf("[%s] PID1_RESET_BLOCKED mode=auto reason=cooldown remaining=%ds", ts, rem))
			return false, "cooldown"
		}
		winStart := st.WinStart
		winCount := st.WinCount
		if winStart == 0 || (ep-winStart) >= 3600 {
			winStart = ep
			winCount = 0
		}
		if winCount >= cb.maxPerHour {
			cb.logThrottled(ep, fmt.Sprintf("[%s] PID1_RESET_DISARMED mode=auto reason=hourly_cap_reached count=%d/%d (remove %s to re-arm)", ts, winCount, cb.maxPerHour, cb.stateFile))
			return false, "hourly_cap_reached"
		}

		// Fail-closed: persist updated cooldown & hourly counter atomically BEFORE signaling PID 1.
		nextState := pid1ResetState{
			LastEpoch: ep,
			WinStart:  winStart,
			WinCount:  winCount + 1,
		}
		if err := cb.writeStateAtomic(nextState); err != nil {
			cb.logThrottled(ep, fmt.Sprintf("[%s] PID1_RESET_BLOCKED mode=auto reason=state_write_failed err=%v", ts, err))
			return false, "state_write_failed"
		}
	}

	if mode == "dry-run" {
		st := cb.readState()
		_, disErr := os.Stat(cb.disableFile)
		fmt.Printf("[%s] PID1_RESET_DRY_RUN pid1_comm=%s sigterm_caught=%v pids=%d/%d (%.1f%%) zombie_ppid1=%d auto=%v state_corrupt=%v disable_file=%v last_reset=%d hourly_count=%d/%d\n",
			ts, comm, sigtermOK, snap.PidsCurrent, snap.PidsMax, snap.PidsUsedPct, ppid1, cb.autoReset, st.Corrupt, disErr == nil, st.LastEpoch, st.WinCount, cb.maxPerHour)
		return false, "dry_run"
	}

	fmt.Fprintf(os.Stderr, "[%s] PID1_RESET_TRIGGERING mode=%s pid1_comm=%s pids=%d/%d (%.1f%%) zombie_ppid1=%d (draining FUSE then SIGTERM PID 1)\n",
		ts, mode, comm, snap.PidsCurrent, snap.PidsMax, snap.PidsUsedPct, ppid1)
	if cb.drainFUSE != nil {
		cb.drainFUSE()
	}
	if cb.signalPID1 != nil {
		if err := cb.signalPID1(); err != nil {
			return false, "signal_failed: " + err.Error()
		}
	}
	return true, "triggered"
}

func (cb *pid1CircuitBreaker) logThrottled(ep int64, msg string) {
	if ep-cb.lastWarnEpoch >= 60 {
		cb.lastWarnEpoch = ep
		fmt.Fprintln(os.Stderr, msg)
	}
}

// EvaluateAutoTick checks for irreversible PPID=1 zombie saturation with strike confirmation.
func (cb *pid1CircuitBreaker) EvaluateAutoTick(snap worker.ResourceSnapshot, ppid1 int) (triggered bool, reason string) {
	cb.mu.Lock()
	defer cb.mu.Unlock()

	tripped := cb.isSaturationTripped(snap, ppid1)
	if tripped && ppid1 >= cb.prevPPID1 {
		cb.strikes++
		cb.prevPPID1 = ppid1
		if cb.strikes >= cb.requiredStrikes {
			return cb.AttemptReset("auto", snap, ppid1)
		}
		return false, fmt.Sprintf("strike_%d_of_%d", cb.strikes, cb.requiredStrikes)
	}
	cb.strikes = 0
	cb.prevPPID1 = ppid1
	return false, "ok"
}

// checkShellSock returns true if cb.shellSockPath exists and is a Unix domain socket.
func (cb *pid1CircuitBreaker) checkShellSock() bool {
	if strings.TrimSpace(cb.shellSockPath) == "" {
		return false
	}
	info, err := os.Lstat(cb.shellSockPath)
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeSocket != 0
}

// EvaluateShellSockTick monitors the sandbox shell daemon Unix socket (e.g. /tmp/shell.sock).
// Fail-closed: it only triggers an L4 PID 1 reset if the socket was previously observed
// healthy in this process and subsequently disappears for shellSockStrikes consecutive ticks.
func (cb *pid1CircuitBreaker) EvaluateShellSockTick(snap worker.ResourceSnapshot) (triggered bool, reason string) {
	cb.mu.Lock()
	defer cb.mu.Unlock()

	if strings.TrimSpace(cb.shellSockPath) == "" {
		return false, "disabled"
	}
	if cb.checkShellSock() {
		cb.shellSockSeen = true
		cb.shellSockMissStrikes = 0
		return false, "ok"
	}
	if !cb.shellSockSeen {
		return false, "never_seen"
	}
	reqStrikes := cb.shellSockStrikes
	if reqStrikes <= 0 {
		reqStrikes = defaultShellSockStrikes
	}
	cb.shellSockMissStrikes++
	cb.logThrottled(cb.now().Unix(), fmt.Sprintf("[mb pid guard] WARN: shell socket missing (%s) strike=%d/%d",
		cb.shellSockPath, cb.shellSockMissStrikes, reqStrikes))
	if cb.shellSockMissStrikes >= reqStrikes {
		return cb.AttemptReset("auto_shell_sock_missing", snap, 0)
	}
	return false, fmt.Sprintf("shell_sock_missing_strike_%d_of_%d", cb.shellSockMissStrikes, reqStrikes)
}

// startLockedPID1Monitor runs a dedicated OS-thread-locked L4 monitor goroutine
// inside mb test watch so it retains an already-allocated OS thread even under
// extreme cgroup PID pressure.
func startLockedPID1Monitor(ctx context.Context, guard *localJobGuard) {
	cb := newPID1CircuitBreaker()
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		// Seed shell socket baseline on startup so we only auto-reset if a previously
		// healthy sandbox socket later disappears (fail-closed on non-sandbox hosts).
		cb.EvaluateShellSockTick(worker.ResourceSnapshot{})

		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				var snap worker.ResourceSnapshot
				if guard != nil {
					snap = guard.sample()
				} else {
					snap = cb.sampler()
				}
				cb.EvaluateShellSockTick(snap)
				if !snap.PidsValid || snap.PidsUsedPct < defaultPID1MonitorHardPidsPct {
					cb.mu.Lock()
					cb.strikes = 0
					cb.mu.Unlock()
					continue
				}
				_, ppid1 := cb.zombieCounter()
				if guard != nil {
					guard.zombiePPID1.Store(int64(ppid1))
				}
				cb.EvaluateAutoTick(snap, ppid1)
			}
		}
	}()
}

// piggybackPIDCheck runs a <0.1ms zero-fork cgroup check on regular mb CLI invocations.
// If the sandbox silently restarted and mb test watch is not resident, this still detects
// PID pressure (>=70%) and, if irreversible PPID=1 saturation is confirmed twice, executes
// the fail-closed L4 circuit breaker automatically.
func piggybackPIDCheck(subcmd string) {
	switch subcmd {
	case "version", "-version", "--version", "keygen", "derive", "guard":
		return
	}
	snap := worker.SampleSystemResources()
	if !snap.PidsValid || snap.PidsUsedPct < defaultPiggybackWarnPidsPct {
		return
	}
	totalZ, ppid1Z := countZombiesSnapshot()
	fmt.Fprintf(os.Stderr, "[mb pid guard] WARN: cgroup PIDs=%d/%d (%.1f%%) zombies_total=%d zombie_ppid1=%d (run 'mb guard status' for details)\n",
		snap.PidsCurrent, snap.PidsMax, snap.PidsUsedPct, totalZ, ppid1Z)

	cb := newPID1CircuitBreaker()
	if !cb.autoReset || !cb.isSaturationTripped(snap, ppid1Z) {
		return
	}
	// First strike confirmed; wait 1s and verify non-decreasing before L4 trigger.
	cb.EvaluateAutoTick(snap, ppid1Z)
	time.Sleep(1 * time.Second)
	snap2 := worker.SampleSystemResources()
	_, ppid1Z2 := countZombiesSnapshot()
	cb.EvaluateAutoTick(snap2, ppid1Z2)
}

func cmdGuardLocal(args []string) {
	if len(args) == 0 {
		cmdGuardStatus(nil)
		return
	}
	switch args[0] {
	case "status":
		cmdGuardStatus(args[1:])
	case "reset":
		cmdGuardReset(args[1:])
	default:
		fatal(fmt.Errorf("usage: mb guard status [-json] | mb guard reset [-dry-run]"))
	}
}

func cmdGuardStatus(args []string) {
	fs := flag.NewFlagSet("guard status", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "Output JSON")
	_ = fs.Parse(args)

	cb := newPID1CircuitBreaker()
	snap := cb.sampler()
	totalZ, ppid1Z := cb.zombieCounter()
	comm, sigtermOK, safe := cb.inspectPID1()
	st := cb.readState()
	_, disErr := os.Stat(cb.disableFile)
	disablePresent := disErr == nil

	zpct := 0.0
	if snap.PidsValid && snap.PidsMax > 0 {
		zpct = float64(ppid1Z) * 100.0 / float64(snap.PidsMax)
	}

	if *asJSON {
		out := map[string]any{
			"ok":               true,
			"pids_valid":       snap.PidsValid,
			"pids_current":     snap.PidsCurrent,
			"pids_max":         snap.PidsMax,
			"pids_used_pct":    float64(int(snap.PidsUsedPct*10+0.5)) / 10.0,
			"zombies_total":    totalZ,
			"zombie_ppid1":     ppid1Z,
			"zombie_ppid1_pct": float64(int(zpct*10+0.5)) / 10.0,
			"pid1_comm":        comm,
			"pid1_sigterm_ok":  sigtermOK,
			"pid1_target_safe": safe,
			"shell_sock_path":  cb.shellSockPath,
			"shell_sock_ok":    cb.checkShellSock(),
			"auto_reset":       cb.autoReset,
			"disable_file":     cb.disableFile,
			"disable_present":  disablePresent,
			"state_file":       cb.stateFile,
			"state_corrupt":    st.Corrupt,
			"last_reset_epoch": st.LastEpoch,
			"hourly_count":     st.WinCount,
			"hourly_cap":       cb.maxPerHour,
			"cooldown_sec":     cb.cooldownSec,
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(out)
		return
	}

	fmt.Printf("=== mb native PID1 guard status ===\n")
	if snap.PidsValid {
		fmt.Printf("PIDS: %d / %d (%.1f%%)  ZOMBIES: total=%d ppid1=%d (%.1f%%)\n",
			snap.PidsCurrent, snap.PidsMax, snap.PidsUsedPct, totalZ, ppid1Z, zpct)
	} else {
		fmt.Printf("PIDS: unavailable  ZOMBIES: total=%d ppid1=%d\n", totalZ, ppid1Z)
	}
	fmt.Printf("PID1: comm=%s sigterm_caught=%v target_safe=%v (allowed=%s)\n", comm, sigtermOK, safe, cb.allowedComm)
	if safe {
		if cb.checkShellSock() {
			fmt.Printf("SHELL_SOCK: ok (%s)\n", cb.shellSockPath)
		} else {
			fmt.Printf("SHELL_SOCK: MISSING (%s) -- container tools unreachable\n", cb.shellSockPath)
		}
	}
	fmt.Printf("AUTO_RESET: %v  disable_file=%v  state_corrupt=%v  hourly=%d/%d  cooldown=%ds\n",
		cb.autoReset, disablePresent, st.Corrupt, st.WinCount, cb.maxPerHour, cb.cooldownSec)
}

func cmdGuardReset(args []string) {
	fs := flag.NewFlagSet("guard reset", flag.ExitOnError)
	dryRun := fs.Bool("dry-run", false, "Check PID 1 gates without sending SIGTERM")
	_ = fs.Parse(args)

	cb := newPID1CircuitBreaker()
	snap := cb.sampler()
	_, ppid1Z := cb.zombieCounter()
	mode := "manual"
	if *dryRun {
		mode = "dry-run"
	}
	triggered, reason := cb.AttemptReset(mode, snap, ppid1Z)
	if !*dryRun && !triggered {
		fatal(fmt.Errorf("pid1 reset blocked: %s", reason))
	}
}
