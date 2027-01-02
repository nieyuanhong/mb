package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/nieyuanhong/mb/internal/client"
	"github.com/nieyuanhong/mb/internal/protocol"
	"github.com/nieyuanhong/mb/internal/version"
)

const (
	watchStateFilename      = "_state.json"
	watchReportFormatNotice = ".reports/<name>.log -> <job_id>.log (MB_JOB_START..MB_JOB_END; incremental view_file(StartLine=...); companion tests/local=local; legacy .json compat)"
	defaultWatchScanMs      = 150
	minWatchScanMs          = 10
	maxWatchScanMs          = 2000
	defaultWatchHeartbeatMs = 1000
	defaultWatchIdle        = 0
	watchFreshnessWindowMs  = 5000
	transientRetryCooldown  = 5 * time.Second
	maxTransientRetries     = 3
)

// TestWatchActiveJob tracks an in-flight script being executed by the bound consumer pool.
type TestWatchActiveJob struct {
	Filename  string `json:"filename"`
	SHA256    string `json:"sha256"`
	StartedAt int64  `json:"started_at"`
	Async     bool   `json:"async,omitempty"`
}

// TestWatchState is persisted atomically to tests/rightnow/.reports/_state.json,
// unifying watcher liveness (heartbeat) and in-flight jobs into a single file.
type TestWatchState struct {
	PID             int                           `json:"pid"`
	Version         string                        `json:"version,omitempty"`
	ReportFormat    string                        `json:"report_format,omitempty"`
	Pool            string                        `json:"pool"`
	Dir             string                        `json:"dir"`
	ScanMs          int                           `json:"scan_ms"`
	HeartbeatUnixMs int64                         `json:"heartbeat_unix_ms"`
	Active          map[string]TestWatchActiveJob `json:"active"`
}

func watchStatePath(testDir string) string {
	return filepath.Join(testDir, testReportsSubdir, watchStateFilename)
}

func readWatchState(testDir string) (*TestWatchState, error) {
	raw, err := os.ReadFile(watchStatePath(testDir))
	if err != nil {
		return nil, err
	}
	var st TestWatchState
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, err
	}
	if st.Active == nil {
		st.Active = map[string]TestWatchActiveJob{}
	}
	return &st, nil
}

func isWatchStateFresh(st *TestWatchState, nowMs int64) bool {
	if st == nil || st.HeartbeatUnixMs <= 0 {
		return false
	}
	return nowMs-st.HeartbeatUnixMs < watchFreshnessWindowMs
}

func writeWatchStateAtomic(testDir string, st TestWatchState) error {
	p := watchStatePath(testDir)
	if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
		return err
	}
	if st.Active == nil {
		st.Active = map[string]TestWatchActiveJob{}
	}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	tmp := fmt.Sprintf("%s.%d.tmp", p, os.Getpid())
	if err := os.WriteFile(tmp, raw, 0644); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

func cleanupOwnWatchState(testDir string) {
	st, err := readWatchState(testDir)
	if err == nil && st.PID == os.Getpid() {
		_ = os.Remove(watchStatePath(testDir))
	}
}

type fileStabilityEntry struct {
	size    int64
	modUnix int64
	stable  bool
	done    bool
}

type retryRecord struct {
	count   int
	nextTry time.Time
}

type testDispatchFunc func(ctx context.Context, req protocol.TestRunRequest, logPath string) protocol.TestRunResponse

type testWatcher struct {
	pool        string
	relDir      string
	testDir     string
	scanMs      int
	heartbeatMs int
	timeoutSec  int
	weight      string
	idleTimeout time.Duration
	dispatchFn  testDispatchFunc

	mu         sync.Mutex
	active     map[string]TestWatchActiveJob
	completed  map[string]bool
	retries    map[string]retryRecord
	seen       map[string]fileStabilityEntry
	lastActive time.Time
	sem        chan struct{}
	wg         sync.WaitGroup
}

func (tw *testWatcher) snapshotState() TestWatchState {
	tw.mu.Lock()
	defer tw.mu.Unlock()
	cp := make(map[string]TestWatchActiveJob, len(tw.active))
	for k, v := range tw.active {
		cp[k] = v
	}
	return TestWatchState{
		PID:             os.Getpid(),
		Version:         version.Version,
		ReportFormat:    watchReportFormatNotice,
		Pool:            tw.pool,
		Dir:             tw.relDir,
		ScanMs:          tw.scanMs,
		HeartbeatUnixMs: time.Now().UnixMilli(),
		Active:          cp,
	}
}

func (tw *testWatcher) flushState() {
	_ = writeWatchStateAtomic(tw.testDir, tw.snapshotState())
}

func (tw *testWatcher) scanOnce(ctx context.Context) {
	entries, err := os.ReadDir(tw.testDir)
	if err != nil {
		return
	}
	present := make(map[string]struct{}, len(entries))
	reportsDir := filepath.Join(tw.testDir, testReportsSubdir)

	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		name := ent.Name()
		if strings.HasPrefix(name, ".") || strings.HasSuffix(name, "~") || strings.HasSuffix(name, ".tmp") || strings.HasSuffix(name, ".part") {
			continue
		}
		ext := strings.ToLower(filepath.Ext(name))
		if !slices.Contains(supportedTestExts, ext) {
			continue
		}
		info, err := ent.Info()
		if err != nil || info.Size() == 0 {
			continue
		}
		present[name] = struct{}{}

		// 1-tick write stability check (20ms) prevents dispatching half-written scripts.
		prev, ok := tw.seen[name]
		modUnix := info.ModTime().UnixNano()
		if !ok || prev.size != info.Size() || prev.modUnix != modUnix {
			tw.seen[name] = fileStabilityEntry{size: info.Size(), modUnix: modUnix, stable: false, done: false}
			continue
		}
		if prev.done {
			continue
		}
		if !prev.stable {
			prev.stable = true
			tw.seen[name] = prev
		}

		fullPath := filepath.Join(tw.testDir, name)
		content, err := os.ReadFile(fullPath)
		if err != nil || len(content) == 0 {
			continue
		}
		sum := sha256.Sum256(content)
		shaHex := hex.EncodeToString(sum[:])
		jobID := computeTestJobID(name, shaHex)
		// Already has a matching completed report (.log or legacy .json)?
		if _, _, ok := readCompletedReport(reportsDir, jobID, shaHex); ok {
			prev.done = true
			tw.seen[name] = prev
			continue
		}
		reportPath := filepath.Join(reportsDir, jobID+".log")

		tw.mu.Lock()
		if _, running := tw.active[jobID]; running || tw.completed[jobID] {
			tw.mu.Unlock()
			continue
		}
		if rr, hasRetry := tw.retries[jobID]; hasRetry {
			if rr.count >= maxTransientRetries || time.Now().Before(rr.nextTry) {
				tw.mu.Unlock()
				continue
			}
		}
		tw.active[jobID] = TestWatchActiveJob{
			Filename:  name,
			SHA256:    shaHex,
			StartedAt: time.Now().Unix(),
		}
		tw.lastActive = time.Now()
		tw.mu.Unlock()

		tw.flushState()
		tw.wg.Add(1)
		go tw.runJob(ctx, jobID, name, shaHex, content, reportPath)
	}

	// Prune deleted files from stability map.
	for name := range tw.seen {
		if _, ok := present[name]; !ok {
			delete(tw.seen, name)
		}
	}
}

func (tw *testWatcher) runJob(ctx context.Context, jobID, filename, shaHex string, content []byte, reportPath string) {
	defer tw.wg.Done()
	select {
	case tw.sem <- struct{}{}:
		defer func() { <-tw.sem }()
	case <-ctx.Done():
		tw.mu.Lock()
		delete(tw.active, jobID)
		tw.mu.Unlock()
		tw.flushState()
		return
	}

	req := protocol.TestRunRequest{
		JobID:      jobID,
		Filename:   filename,
		ContentB64: base64.StdEncoding.EncodeToString(content),
		SHA256:     shaHex,
		Timeout:    tw.timeoutSec,
		Weight:     tw.weight,
	}
	resp := tw.dispatchFn(ctx, req, reportPath)
	if resp.JobID == "" {
		resp.JobID = jobID
	}
	if resp.SHA256 == "" {
		resp.SHA256 = shaHex
	}
	if resp.Filename == "" {
		resp.Filename = filename
	}

	tw.mu.Lock()
	if resp.Status == "busy" || resp.Status == "error" {
		rr := tw.retries[jobID]
		rr.count++
		rr.nextTry = time.Now().Add(transientRetryCooldown)
		tw.retries[jobID] = rr
		if rr.count >= maxTransientRetries && !hasCompletedLogFile(reportPath, jobID, shaHex) {
			// Persist final error report after max retries so waiters unblock with the real error.
			_ = writeLogReportAtomic(reportPath, tw.pool, resp)
		}
	} else {
		delete(tw.retries, jobID)
		if !hasCompletedLogFile(reportPath, jobID, shaHex) {
			_ = writeLogReportAtomic(reportPath, tw.pool, resp)
		}
		if tw.completed == nil {
			tw.completed = make(map[string]bool)
		}
		tw.completed[jobID] = true
	}
	delete(tw.active, jobID)
	tw.lastActive = time.Now()
	tw.mu.Unlock()

	tw.flushState()
}

func (tw *testWatcher) Run(ctx context.Context) {
	tw.lastActive = time.Now()
	tw.flushState()
	defer func() {
		tw.wg.Wait()
		cleanupOwnWatchState(tw.testDir)
	}()

	scanTicker := time.NewTicker(time.Duration(tw.scanMs) * time.Millisecond)
	defer scanTicker.Stop()
	hbTicker := time.NewTicker(time.Duration(tw.heartbeatMs) * time.Millisecond)
	defer hbTicker.Stop()

	// Immediate initial scan.
	tw.scanOnce(ctx)

	for {
		select {
		case <-ctx.Done():
			return
		case <-scanTicker.C:
			tw.scanOnce(ctx)
		case <-hbTicker.C:
			tw.flushState()
			if tw.idleTimeout > 0 {
				tw.mu.Lock()
				idle := len(tw.active) == 0 && time.Since(tw.lastActive) >= tw.idleTimeout
				tw.mu.Unlock()
				if idle {
					return
				}
			}
		}
	}
}

func cmdTestWatch(args []string) {
	fs := flag.NewFlagSet("test watch", flag.ExitOnError)
	bindingFile := fs.String("file", "", "Optional explicit binding file path (implies -single)")
	single := fs.Bool("single", false, "Watch only the current project instead of all registered projects globally")
	scanMs := fs.Int("scan-ms", defaultWatchScanMs, "Local directory scan interval in ms (10..2000)")
	heartbeatMs := fs.Int("heartbeat-ms", defaultWatchHeartbeatMs, "State file heartbeat interval in ms (250..5000)")
	timeoutSec := fs.Int("timeout", 0, "Override per-script timeout seconds (1..120)")
	weight := fs.String("weight", "", "Override task weight (light|normal|heavy)")
	idle := fs.Duration("idle", defaultWatchIdle, "Auto-exit after idle duration (default 0 = run until stopped; e.g. 15m)")
	daemon := fs.Bool("daemon", false, "Detach into background (Setsid) and return immediately once state file is live")
	restart := fs.Bool("restart", false, "Gracefully reload the running global watcher (drains active jobs; starts one if not running)")
	statusFlag := fs.Bool("status", false, "Print current global watcher status, channels, and active/degraded projects")
	reapFlag := fs.Bool("reap", false, "Send SIGUSR1 to the running global watcher to zero-fork reap the top runaway local job PGID")
	keyHex := fs.String("key", "", "Optional explicit 64-hex queue key")
	relayURL := fs.String("relay", "", "Override relay URL (single endpoint)")
	token := fs.String("token", "", "Override MB_INGRESS_TOKEN")
	_ = fs.Parse(args)

	if *scanMs < minWatchScanMs {
		*scanMs = minWatchScanMs
	}
	if *scanMs > maxWatchScanMs {
		*scanMs = maxWatchScanMs
	}
	if *heartbeatMs < 250 {
		*heartbeatMs = 250
	}
	if *heartbeatMs > 5000 {
		*heartbeatMs = 5000
	}

	if *statusFlag {
		cmdTestWatchStatus()
		return
	}
	if *reapFlag {
		cmdTestWatchReap()
		return
	}
	if !*single && strings.TrimSpace(*bindingFile) == "" {
		cmdTestWatchGlobal(*scanMs, *heartbeatMs, *timeoutSec, *weight, *idle, *daemon, *restart, *keyHex, *relayURL, *token)
		return
	}

	b, rootDir, _, err := loadTestBinding(*bindingFile)
	if err != nil {
		fatal(err)
	}
	testDir := resolveTestDir(rootDir, b.Dir)
	if err := os.MkdirAll(filepath.Join(testDir, testReportsSubdir), 0755); err != nil {
		fatal(err)
	}

	// Single-instance guard using _state.json heartbeat freshness (no stale lockfile friction).
	if existing, err := readWatchState(testDir); err == nil {
		if existing.PID != os.Getpid() && isWatchStateFresh(existing, time.Now().UnixMilli()) {
			printJSON(map[string]any{
				"ok":              true,
				"already_running": true,
				"pid":             existing.PID,
				"pool":            existing.Pool,
				"state_file":      filepath.ToSlash(filepath.Join(b.Dir, testReportsSubdir, watchStateFilename)),
			})
			return
		}
	}

	if *scanMs < minWatchScanMs {
		*scanMs = minWatchScanMs
	}
	if *scanMs > maxWatchScanMs {
		*scanMs = maxWatchScanMs
	}
	if *heartbeatMs < 250 {
		*heartbeatMs = 250
	}
	if *heartbeatMs > 5000 {
		*heartbeatMs = 5000
	}

	effTimeout := b.DefaultTimeout
	if *timeoutSec > 0 {
		effTimeout = *timeoutSec
	}
	effTimeout = clampTestTimeout(b.Pool, effTimeout)
	effWeight := b.DefaultWeight
	if strings.TrimSpace(*weight) != "" {
		effWeight = strings.TrimSpace(*weight)
	}

	if *daemon {
		exe, err := os.Executable()
		if err != nil {
			fatal(fmt.Errorf("resolve executable: %w", err))
		}
		childArgs := []string{"test", "watch", "-single",
			"-scan-ms", fmt.Sprintf("%d", *scanMs),
			"-heartbeat-ms", fmt.Sprintf("%d", *heartbeatMs),
			"-idle", (*idle).String(),
		}
		if strings.TrimSpace(*bindingFile) != "" {
			childArgs = append(childArgs, "-file", *bindingFile)
		}
		if *timeoutSec > 0 {
			childArgs = append(childArgs, "-timeout", fmt.Sprintf("%d", *timeoutSec))
		}
		if strings.TrimSpace(*weight) != "" {
			childArgs = append(childArgs, "-weight", *weight)
		}
		if strings.TrimSpace(*keyHex) != "" {
			childArgs = append(childArgs, "-key", *keyHex)
		}
		if strings.TrimSpace(*relayURL) != "" {
			childArgs = append(childArgs, "-relay", *relayURL)
		}
		if strings.TrimSpace(*token) != "" {
			childArgs = append(childArgs, "-token", *token)
		}

		logPath := filepath.Join(testDir, testReportsSubdir, "_watch.log")
		logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
		if err != nil {
			fatal(fmt.Errorf("open watch log: %w", err))
		}
		devNull, _ := os.Open(os.DevNull)
		cmd := exec.Command(exe, childArgs...)
		cmd.Stdin = devNull
		cmd.Stdout = logFile
		cmd.Stderr = logFile
		configureDetachedProcess(cmd)
		if err := cmd.Start(); err != nil {
			_ = logFile.Close()
			if devNull != nil {
				_ = devNull.Close()
			}
			fatal(fmt.Errorf("start detached watcher: %w", err))
		}
		childPID := cmd.Process.Pid
		_ = cmd.Process.Release()
		_ = logFile.Close()
		if devNull != nil {
			_ = devNull.Close()
		}

		// Wait briefly for child to write fresh _state.json.
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if st, err := readWatchState(testDir); err == nil && st.PID == childPID && isWatchStateFresh(st, time.Now().UnixMilli()) {
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		printJSON(map[string]any{
			"ok":         true,
			"daemon":     true,
			"pid":        childPID,
			"pool":       b.Pool,
			"scan_ms":    *scanMs,
			"idle":       (*idle).String(),
			"state_file": filepath.ToSlash(filepath.Join(b.Dir, testReportsSubdir, watchStateFilename)),
			"log_file":   filepath.ToSlash(filepath.Join(b.Dir, testReportsSubdir, "_watch.log")),
		})
		return
	}

	var dispatchFn testDispatchFunc
	if isLocalTestPool(b.Pool) {
		dispatchFn = func(ctx context.Context, req protocol.TestRunRequest, logPath string) protocol.TestRunResponse {
			return runLocalTestScriptStream(ctx, rootDir, req, logPath)
		}
	} else {
		key, err := resolveQueueKey(b.Pool, *keyHex)
		if err != nil {
			fatal(err)
		}
		sc := buildSmartClient(*relayURL, *token)
		dispatchFn = makeRelayTestDispatch(sc, key, b.Pool, effTimeout)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	tw := &testWatcher{
		pool:        b.Pool,
		relDir:      b.Dir,
		testDir:     testDir,
		scanMs:      *scanMs,
		heartbeatMs: *heartbeatMs,
		timeoutSec:  effTimeout,
		weight:      effWeight,
		idleTimeout: *idle,
		active:      make(map[string]TestWatchActiveJob),
		completed:   make(map[string]bool),
		retries:     make(map[string]retryRecord),
		seen:        make(map[string]fileStabilityEntry),
		sem:         make(chan struct{}, maxTestSyncParallel),
		dispatchFn:  dispatchFn,
	}

	fmt.Fprintf(os.Stderr, "[mb test watch] pid=%d pool=%s dir=%s scan=%dms state=%s\n",
		os.Getpid(), b.Pool, b.Dir, *scanMs, filepath.ToSlash(filepath.Join(b.Dir, testReportsSubdir, watchStateFilename)))
	tw.Run(ctx)
}

func makeRelayTestDispatch(sc *client.SmartClient, key []byte, pool string, timeoutSec int) testDispatchFunc {
	return func(ctx context.Context, req protocol.TestRunRequest, logPath string) protocol.TestRunResponse {
		_ = writeLogStartHeaderWithRoute(logPath, req.JobID, req.Filename, req.SHA256, pool, sc.ActiveRouteHint(), time.Now().Unix())
		waitDur := time.Duration(timeoutSec+25) * time.Second
		callCtx, cancel := context.WithTimeout(ctx, waitDur+10*time.Second)
		defer cancel()

		// Background fast-lane incremental log tailer for remote jobs (>800ms):
		// polls test_status(include_log=true, log_offset=N) every 1.2s and appends chunks to logPath.
		// Old v1.2.0 workers ignore include_log and return empty chunks harmlessly.
		tailCtx, tailCancel := context.WithCancel(callCtx)
		tailDone := make(chan struct{})
		go func() {
			defer close(tailDone)
			if logPath == "" {
				return
			}
			select {
			case <-tailCtx.Done():
				return
			case <-time.After(800 * time.Millisecond):
			}
			offset := 0
			ticker := time.NewTicker(1200 * time.Millisecond)
			defer ticker.Stop()
			for {
				pollCtx, pollCancel := context.WithTimeout(tailCtx, 5*time.Second)
				rep, _, pErr := sc.RoundTripWithOptions(pollCtx, key, pool, defaultSenderID(), "test_status", protocol.TestStatusRequest{
					JobID:      req.JobID,
					IncludeLog: true,
					LogOffset:  offset,
				}, 10, 4*time.Second, client.RoundTripOptions{DisableGitHub: true})
				pollCancel()
				if pErr == nil && rep != nil {
					var st protocol.TestStatusResponse
					if json.Unmarshal(rep.Body, &st) == nil {
						for _, j := range st.Jobs {
							if j.JobID == req.JobID && j.LogChunk != "" {
								if f, fErr := os.OpenFile(logPath, os.O_WRONLY|os.O_APPEND, 0644); fErr == nil {
									_, _ = f.WriteString(j.LogChunk)
									_ = f.Close()
								}
								if j.LogOffset > offset {
									offset = j.LogOffset
								} else {
									offset += len(j.LogChunk)
								}
							}
						}
					}
				}
				select {
				case <-tailCtx.Done():
					return
				case <-ticker.C:
				}
			}
		}()

		reply, route, err := sc.RoundTrip(callCtx, key, pool, defaultSenderID(), "test_run", req, timeoutSec+30, waitDur)
		tailCancel()
		<-tailDone
		if err != nil {
			status := "error"
			if errors.Is(err, client.ErrGitHubFallbackBlocked) {
				// Non-retryable circuit-breaker rejection: persist final report immediately to alert caller.
				status = "rejected"
			}
			return protocol.TestRunResponse{
				OK:       false,
				JobID:    req.JobID,
				Route:    route,
				Filename: req.Filename,
				SHA256:   req.SHA256,
				Status:   status,
				ExitCode: 1,
				Error:    err.Error(),
			}
		}
		var resp protocol.TestRunResponse
		if uErr := json.Unmarshal(reply.Body, &resp); uErr != nil {
			return protocol.TestRunResponse{
				OK:       false,
				JobID:    req.JobID,
				Route:    route,
				Filename: req.Filename,
				SHA256:   req.SHA256,
				Status:   "error",
				ExitCode: 1,
				Error:    "decode test_run response: " + uErr.Error(),
			}
		}
		resp.Route = route
		if strings.HasPrefix(route, "github(") {
			warn := fmt.Sprintf("[MB_ROUTE_WARN] job %s fell back to %s (HTTP relays unreachable; inspect Cloudflare tunnel on relay host)\n", req.JobID, route)
			fmt.Fprint(os.Stderr, warn)
			resp.Output = warn + resp.Output
		}
		return resp
	}
}

func cmdTestWatchGlobal(scanMs, heartbeatMs, timeoutSec int, weight string, idle time.Duration, daemon, restart bool, keyHex, relayURL, token string) {
	cfgDir, err := resolveWatchConfigDir()
	if err != nil {
		fatal(err)
	}
	if err := os.MkdirAll(cfgDir, 0755); err != nil {
		fatal(err)
	}
	// If invoked inside a project that already has .mb-test-binding.json, ensure it is registered.
	if _, rootDir, _, bErr := loadTestBinding(""); bErr == nil {
		_, _ = registerWatchProject(cfgDir, rootDir)
	}

	// Graceful hot-reload or clean restart of an existing global watcher.
	if restart {
		if existing, err := readGlobalWatchState(cfgDir); err == nil && existing.PID != os.Getpid() && isGlobalWatchStateFresh(existing, time.Now().UnixMilli()) {
			if existing.StartedAtUnixMs == 0 {
				// Pre-v1.3.2 watcher does not trap SIGHUP; gracefully stop when idle and respawn.
				if len(existing.Active) > 0 {
					fatal(fmt.Errorf("running legacy watcher pid=%d has %d active job(s); wait until idle before restarting", existing.PID, len(existing.Active)))
				}
				if err := terminateWatchProcess(existing.PID); err != nil {
					fatal(fmt.Errorf("stop legacy watcher pid=%d: %w", existing.PID, err))
				}
				waitEnd := time.Now().Add(3 * time.Second)
				for time.Now().Before(waitEnd) && isProcessAlive(existing.PID) {
					time.Sleep(50 * time.Millisecond)
				}
				daemon = true
			} else {
				if err := signalWatchReload(existing.PID); err != nil {
					fatal(fmt.Errorf("signal reload to watcher pid=%d: %w", existing.PID, err))
				}
				waitEnd := time.Now().Add(5 * time.Second)
				for time.Now().Before(waitEnd) {
					if st, rErr := readGlobalWatchState(cfgDir); rErr == nil && isGlobalWatchStateFresh(st, time.Now().UnixMilli()) {
						if st.StartedAtUnixMs > existing.StartedAtUnixMs || st.Version != existing.Version || st.PID != existing.PID {
							printJSON(map[string]any{
								"ok":                 true,
								"reloaded":           true,
								"mode":               "global",
								"pid":                st.PID,
								"version":            st.Version,
								"prev_version":       existing.Version,
								"started_at_unix_ms": st.StartedAtUnixMs,
								"state_file":         globalWatchStatePath(cfgDir),
							})
							return
						}
					}
					time.Sleep(50 * time.Millisecond)
				}
				st, _ := readGlobalWatchState(cfgDir)
				activeCount := 0
				if st != nil {
					activeCount = len(st.Active)
				}
				printJSON(map[string]any{
					"ok":          true,
					"draining":    true,
					"mode":        "global",
					"pid":         existing.PID,
					"active_jobs": activeCount,
					"state_file":  globalWatchStatePath(cfgDir),
				})
				return
			}
		} else {
			// Not running; start a fresh daemon.
			daemon = true
		}
	}

	// Single-instance guard using global watch-state.json heartbeat freshness.
	if !restart {
		if existing, err := readGlobalWatchState(cfgDir); err == nil {
			if existing.PID != os.Getpid() && isGlobalWatchStateFresh(existing, time.Now().UnixMilli()) {
				printJSON(map[string]any{
					"ok":              true,
					"already_running": true,
					"mode":            "global",
					"pid":             existing.PID,
					"version":         existing.Version,
					"state_file":      globalWatchStatePath(cfgDir),
					"registry_file":   watchRegistryPath(cfgDir),
					"projects":        existing.Projects,
				})
				return
			}
		}
	}

	if daemon {
		exe, err := os.Executable()
		if err != nil {
			fatal(fmt.Errorf("resolve executable: %w", err))
		}
		childArgs := []string{"test", "watch",
			"-scan-ms", fmt.Sprintf("%d", scanMs),
			"-heartbeat-ms", fmt.Sprintf("%d", heartbeatMs),
			"-idle", idle.String(),
		}
		if timeoutSec > 0 {
			childArgs = append(childArgs, "-timeout", fmt.Sprintf("%d", timeoutSec))
		}
		if strings.TrimSpace(weight) != "" {
			childArgs = append(childArgs, "-weight", weight)
		}
		if strings.TrimSpace(keyHex) != "" {
			childArgs = append(childArgs, "-key", keyHex)
		}
		if strings.TrimSpace(relayURL) != "" {
			childArgs = append(childArgs, "-relay", relayURL)
		}
		if strings.TrimSpace(token) != "" {
			childArgs = append(childArgs, "-token", token)
		}

		logPath := filepath.Join(cfgDir, globalWatchLogFilename)
		logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
		if err != nil {
			fatal(fmt.Errorf("open global watch log: %w", err))
		}
		devNull, _ := os.Open(os.DevNull)
		cmd := exec.Command(exe, childArgs...)
		cmd.Stdin = devNull
		cmd.Stdout = logFile
		cmd.Stderr = logFile
		configureDetachedProcess(cmd)
		if err := cmd.Start(); err != nil {
			_ = logFile.Close()
			if devNull != nil {
				_ = devNull.Close()
			}
			fatal(fmt.Errorf("start detached global watcher: %w", err))
		}
		childPID := cmd.Process.Pid
		_ = cmd.Process.Release()
		_ = logFile.Close()
		if devNull != nil {
			_ = devNull.Close()
		}

		var liveState *GlobalWatchState
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if st, err := readGlobalWatchState(cfgDir); err == nil && st.PID == childPID && isGlobalWatchStateFresh(st, time.Now().UnixMilli()) {
				liveState = st
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		out := map[string]any{
			"ok":            true,
			"daemon":        true,
			"mode":          "global",
			"pid":           childPID,
			"scan_ms":       scanMs,
			"idle":          idle.String(),
			"state_file":    globalWatchStatePath(cfgDir),
			"registry_file": watchRegistryPath(cfgDir),
			"log_file":      logPath,
		}
		if liveState != nil {
			out["projects"] = liveState.Projects
		}
		printJSON(out)
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	localGuard := newLocalJobGuard()
	gw := &globalTestWatcher{
		cfgDir:          cfgDir,
		scanMs:          scanMs,
		heartbeatMs:     heartbeatMs,
		timeoutOverride: timeoutSec,
		weightOverride:  weight,
		idleTimeout:     idle,
		projects:        make(map[string]*watchedProjectRuntime),
		active:          make(map[string]TestWatchActiveJob),
		sem:             make(chan struct{}, maxGlobalWatchParallel),
		localGuard:      localGuard,
		dispatchFactory: func(rootDir string, b TestBinding, effTimeout int) (testDispatchFunc, error) {
			if isLocalTestPool(b.Pool) {
				return func(ctx context.Context, req protocol.TestRunRequest, logPath string) protocol.TestRunResponse {
					return runLocalTestScriptWithGuard(ctx, rootDir, req, logPath, localGuard)
				}, nil
			}
			key, err := resolveQueueKey(b.Pool, keyHex)
			if err != nil {
				return nil, err
			}
			sc := buildSmartClient(relayURL, token)
			return makeRelayTestDispatch(sc, key, b.Pool, effTimeout), nil
		},
	}
	exePath := resolveCurrentExecutablePath()
	reloadCh := make(chan os.Signal, 2)
	registerReloadSignal(reloadCh)
	defer signal.Stop(reloadCh)
	reapCh := make(chan os.Signal, 2)
	registerReapSignal(reapCh)
	defer signal.Stop(reapCh)
	gw.binWatcher = newBinaryChangeWatcher(exePath)
	gw.reloadCh = reloadCh
	gw.reapCh = reapCh

	fmt.Fprintf(os.Stderr, "[mb test watch global] pid=%d version=%s scan=%dms state=%s registry=%s\n",
		os.Getpid(), version.Version, scanMs, globalWatchStatePath(cfgDir), watchRegistryPath(cfgDir))
	if gw.Run(ctx) {
		fmt.Fprintf(os.Stderr, "[mb test watch global] pid=%d re-execing %s\n", os.Getpid(), exePath)
		if err := reexecSelf(exePath, os.Args); err != nil {
			fmt.Fprintf(os.Stderr, "[mb test watch global] pid=%d re-exec failed: %v\n", os.Getpid(), err)
			cleanupOwnGlobalWatchState(cfgDir)
			os.Exit(1)
		}
	}
}

func cmdTestWatchStatus() {
	cfgDir, err := resolveWatchConfigDir()
	if err != nil {
		fatal(err)
	}
	st, rErr := readGlobalWatchState(cfgDir)
	nowMs := time.Now().UnixMilli()
	running := rErr == nil && isGlobalWatchStateFresh(st, nowMs)
	if !running {
		roots, _ := loadWatchRegistry(cfgDir)
		projs := make([]GlobalWatchedProject, 0, len(roots))
		for _, root := range roots {
			bp := filepath.Join(root, defaultTestBindingFile)
			if b, _, _, bErr := loadTestBinding(bp); bErr == nil {
				item := GlobalWatchedProject{
					RootDir: root,
					Status:  "stopped",
					Pool:    b.Pool,
					Dir:     b.Dir,
					TestDir: resolveTestDir(root, b.Dir),
				}
				if compRel, compAbs := resolveCompanionLocalDir(root, item.TestDir, b.Pool, b.LocalDir); compAbs != "" {
					item.LocalDir = compRel
					item.LocalTestDir = compAbs
				}
				if len(b.Channels) > 0 {
					for chDir, chPool := range b.Channels {
						item.ExtraChannels = append(item.ExtraChannels, GlobalWatchedChannel{
							Pool:    chPool,
							Dir:     filepath.ToSlash(filepath.Clean(chDir)),
							TestDir: resolveTestDir(root, chDir),
						})
					}
				}
				projs = append(projs, item)
			} else {
				projs = append(projs, GlobalWatchedProject{
					RootDir:        root,
					Status:         "degraded",
					DegradedReason: diagnoseMissingBinding(root, bp),
				})
			}
		}
		printJSON(map[string]any{
			"ok":            true,
			"running":       false,
			"mode":          "global",
			"state_file":    globalWatchStatePath(cfgDir),
			"registry_file": watchRegistryPath(cfgDir),
			"projects":      projs,
		})
		return
	}
	activeCount, degradedCount := 0, 0
	for _, p := range st.Projects {
		if p.Status == "degraded" {
			degradedCount++
		} else {
			activeCount++
		}
	}
	printJSON(map[string]any{
		"ok":                 true,
		"running":            true,
		"mode":               st.Mode,
		"pid":                st.PID,
		"version":            st.Version,
		"inotify":            st.Inotify,
		"scan_ms":            st.ScanMs,
		"effective_scan_ms":  st.EffectiveScanMs,
		"draining":           st.Draining,
		"started_at_unix_ms": st.StartedAtUnixMs,
		"heartbeat_unix_ms":  st.HeartbeatUnixMs,
		"pids_current":       st.PidsCurrent,
		"pids_max":           st.PidsMax,
		"pids_used_pct":      st.PidsUsedPct,
		"max_pids_pct":       st.MaxPidsPct,
		"hard_pids_pct":      st.HardPidsPct,
		"reaped_count":       st.ReapedCount,
		"active_jobs":        len(st.Active),
		"active_projects":    activeCount,
		"degraded_projects":  degradedCount,
		"state_file":         globalWatchStatePath(cfgDir),
		"registry_file":      watchRegistryPath(cfgDir),
		"projects":           st.Projects,
		"active":             st.Active,
	})
}

func cmdTestWatchReap() {
	cfgDir, err := resolveWatchConfigDir()
	if err != nil {
		fatal(err)
	}
	st, rErr := readGlobalWatchState(cfgDir)
	if rErr != nil || !isGlobalWatchStateFresh(st, time.Now().UnixMilli()) {
		fatal(fmt.Errorf("no fresh global watcher running (state=%s)", globalWatchStatePath(cfgDir)))
	}
	if err := signalWatchReap(st.PID); err != nil {
		fatal(fmt.Errorf("signal reap to watcher pid=%d: %w", st.PID, err))
	}
	printJSON(map[string]any{
		"ok":          true,
		"signaled":    "SIGUSR1",
		"pid":         st.PID,
		"active_jobs": len(st.Active),
	})
}
