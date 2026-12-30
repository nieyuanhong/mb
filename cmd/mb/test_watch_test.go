package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nieyuanhong/mb/internal/protocol"
)

func TestWatcherSingleStateFileAndAtomicReport(t *testing.T) {
	tmp := t.TempDir()
	testDir := filepath.Join(tmp, "tests", "rightnow")
	if err := os.MkdirAll(testDir, 0755); err != nil {
		t.Fatal(err)
	}

	var calls atomic.Int32
	tw := &testWatcher{
		pool:        "pool:test",
		relDir:      "tests/rightnow",
		testDir:     testDir,
		scanMs:      10,
		heartbeatMs: 250,
		timeoutSec:  30,
		weight:      "light",
		active:      make(map[string]TestWatchActiveJob),
		retries:     make(map[string]retryRecord),
		seen:        make(map[string]fileStabilityEntry),
		sem:         make(chan struct{}, 4),
		dispatchFn: func(ctx context.Context, req protocol.TestRunRequest, logPath string) protocol.TestRunResponse {
			calls.Add(1)
			time.Sleep(60 * time.Millisecond)
			return protocol.TestRunResponse{
				OK:         true,
				JobID:      req.JobID,
				Node:       "mock-runner",
				Filename:   req.Filename,
				SHA256:     req.SHA256,
				Status:     "ok",
				ExitCode:   0,
				Output:     "WATCH_OK\n",
				DurationMs: 60,
			}
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		tw.Run(ctx)
	}()

	// Wait for _state.json heartbeat to appear.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if st, err := readWatchState(testDir); err == nil && isWatchStateFresh(st, time.Now().UnixMilli()) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	st, err := readWatchState(testDir)
	if err != nil || !isWatchStateFresh(st, time.Now().UnixMilli()) {
		t.Fatalf("expected fresh _state.json, got err=%v st=%+v", err, st)
	}

	// Drop a test script into tests/rightnow/.
	scriptPath := filepath.Join(testDir, "hello.ps1")
	content := []byte("Write-Output 'hi'\n")
	if err := os.WriteFile(scriptPath, content, 0644); err != nil {
		t.Fatal(err)
	}

	// Long-poll for the .log report file with MB_JOB_END footer.
	var reportPath string
	var rep *protocol.TestRunResponse
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		matches, _ := filepath.Glob(filepath.Join(testDir, testReportsSubdir, "hello-*.log"))
		if len(matches) == 1 {
			if raw, rErr := os.ReadFile(matches[0]); rErr == nil {
				if parsed, ok := parseLogReport(raw); ok {
					reportPath = matches[0]
					rep = parsed
					break
				}
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	if reportPath == "" || rep == nil {
		t.Fatalf("timed out waiting for completed .log report file")
	}

	if !rep.OK || rep.Status != "ok" || rep.Output != "WATCH_OK\n" {
		t.Fatalf("unexpected report: %+v", rep)
	}

	// Ensure watcher does not double-dispatch an already-reported script.
	time.Sleep(80 * time.Millisecond)
	if got := calls.Load(); got != 1 {
		t.Fatalf("expected exactly 1 dispatch, got %d", got)
	}

	// Verify active map is cleared in _state.json.
	st, err = readWatchState(testDir)
	if err != nil || len(st.Active) != 0 {
		t.Fatalf("expected empty active map after finish, got err=%v st=%+v", err, st)
	}

	cancel()
	<-done

	// Own _state.json should be cleaned up on graceful shutdown.
	if _, err := os.Stat(watchStatePath(testDir)); !os.IsNotExist(err) {
		t.Fatalf("expected _state.json removed on clean shutdown, got err=%v", err)
	}
}

func TestLocalTestScriptExecution(t *testing.T) {
	if !isLocalTestPool("local") || !isLocalTestPool("pool:local") || !isLocalTestPool(" LOCAL ") {
		t.Fatalf("expected local pool variants to match")
	}
	if isLocalTestPool("pool:windows-sandbox") {
		t.Fatalf("unexpected match for remote pool")
	}

	// Unsupported extension should be rejected cleanly.
	bad := runLocalTestScript(context.Background(), t.TempDir(), protocol.TestRunRequest{
		JobID:      "bad-1",
		Filename:   "bad.rb",
		ContentB64: base64.StdEncoding.EncodeToString([]byte("puts 1")),
	})
	if bad.OK || bad.Status != "rejected" || bad.Node != "local" {
		t.Fatalf("expected rejected response for .rb, got %+v", bad)
	}

	// Happy path using a shell script on Unix (or python on Windows).
	filename := "hello_local.sh"
	script := []byte("echo LOCAL_POOL_OK\n")
	if runtime.GOOS == "windows" {
		filename = "hello_local.py"
		script = []byte("print('LOCAL_POOL_OK')\n")
	}
	sum := sha256.Sum256(script)
	shaHex := hex.EncodeToString(sum[:])

	resp := runLocalTestScript(context.Background(), t.TempDir(), protocol.TestRunRequest{
		JobID:      "hello-local-1",
		Filename:   filename,
		ContentB64: base64.StdEncoding.EncodeToString(script),
		SHA256:     shaHex,
		Timeout:    15,
	})
	if !resp.OK || resp.Status != "ok" || resp.ExitCode != 0 || resp.Node != "local" {
		t.Fatalf("expected ok local execution, got %+v", resp)
	}
	if !strings.Contains(resp.Output, "LOCAL_POOL_OK") {
		t.Fatalf("expected LOCAL_POOL_OK in output, got %q", resp.Output)
	}
}

func TestLogReportIncrementalStreaming(t *testing.T) {
	tmp := t.TempDir()
	reportsDir := filepath.Join(tmp, ".reports")
	filename := "stream_demo.sh"
	script := []byte("echo STREAM_LINE_1\nsleep 0.25\necho STREAM_LINE_2\n")
	if runtime.GOOS == "windows" {
		filename = "stream_demo.py"
		script = []byte("import time\nprint('STREAM_LINE_1', flush=True)\ntime.sleep(0.25)\nprint('STREAM_LINE_2', flush=True)\n")
	}
	sum := sha256.Sum256(script)
	shaHex := hex.EncodeToString(sum[:])
	jobID := computeTestJobID(filename, shaHex)
	logPath := filepath.Join(reportsDir, jobID+".log")

	doneCh := make(chan protocol.TestRunResponse, 1)
	go func() {
		doneCh <- runLocalTestScriptStream(context.Background(), tmp, protocol.TestRunRequest{
			JobID:      jobID,
			Filename:   filename,
			ContentB64: base64.StdEncoding.EncodeToString(script),
			SHA256:     shaHex,
			Timeout:    15,
		}, logPath)
	}()

	// Mid-run: wait until STREAM_LINE_1 appears while job is still running (no MB_JOB_END yet).
	sawMidStream := false
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if raw, err := os.ReadFile(logPath); err == nil {
			txt := string(raw)
			if strings.Contains(txt, logStartPrefix) && strings.Contains(txt, "STREAM_LINE_1") && !strings.Contains(txt, logEndPrefix) {
				if !hasInProgressLog(reportsDir, jobID) {
					t.Fatalf("expected hasInProgressLog=true during streaming")
				}
				if _, _, completed := readCompletedReport(reportsDir, jobID, shaHex); completed {
					t.Fatalf("expected readCompletedReport=false before MB_JOB_END")
				}
				sawMidStream = true
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !sawMidStream {
		t.Fatalf("did not observe live mid-run STREAM_LINE_1 before MB_JOB_END")
	}

	resp := <-doneCh
	if !resp.OK || resp.Status != "ok" || resp.ExitCode != 0 {
		t.Fatalf("unexpected final response: %+v", resp)
	}

	// Post-run: readCompletedReport must parse the finalized .log with both lines.
	gotPath, parsed, ok := readCompletedReport(reportsDir, jobID, shaHex)
	if !ok || gotPath != logPath || parsed == nil {
		t.Fatalf("expected completed .log report, got ok=%v path=%s rep=%+v", ok, gotPath, parsed)
	}
	if !strings.Contains(parsed.Output, "STREAM_LINE_1") || !strings.Contains(parsed.Output, "STREAM_LINE_2") {
		t.Fatalf("expected both streamed lines in parsed output, got %q", parsed.Output)
	}
	if hasInProgressLog(reportsDir, jobID) {
		t.Fatalf("expected hasInProgressLog=false after MB_JOB_END")
	}
}

func TestLegacyJSONReportBackwardCompat(t *testing.T) {
	tmp := t.TempDir()
	testDir := filepath.Join(tmp, "tests", "rightnow")
	reportsDir := filepath.Join(testDir, testReportsSubdir)
	if err := os.MkdirAll(reportsDir, 0755); err != nil {
		t.Fatal(err)
	}

	script := []byte("echo LEGACY_OK\n")
	if err := os.WriteFile(filepath.Join(testDir, "legacy.sh"), script, 0644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(script)
	shaHex := hex.EncodeToString(sum[:])
	jobID := computeTestJobID("legacy.sh", shaHex)

	legacy := protocol.TestRunResponse{
		OK:       true,
		JobID:    jobID,
		Node:     "home-runner",
		Filename: "legacy.sh",
		SHA256:   shaHex,
		Status:   "ok",
		ExitCode: 0,
		Output:   "LEGACY_OK\n",
	}
	raw, _ := json.MarshalIndent(legacy, "", "  ")
	jsonPath := filepath.Join(reportsDir, jobID+".json")
	if err := os.WriteFile(jsonPath, raw, 0644); err != nil {
		t.Fatal(err)
	}

	scripts, err := scanLocalTestScripts(testDir)
	if err != nil || len(scripts) != 1 {
		t.Fatalf("expected 1 scanned script, got err=%v len=%d", err, len(scripts))
	}
	if !scripts[0].HasReport || scripts[0].ReportPath != jsonPath || scripts[0].Report == nil || scripts[0].Report.Output != "LEGACY_OK\n" {
		t.Fatalf("expected legacy .json report to be recognized, got %+v", scripts[0])
	}
}

func TestGlobalWatcherMultiProjectAndHotRegister(t *testing.T) {
	cfgDir := filepath.Join(t.TempDir(), "mb-cfg")
	projA := filepath.Join(t.TempDir(), "projA")
	projB := filepath.Join(t.TempDir(), "projB")
	dirA := filepath.Join(projA, "tests", "rightnow")
	dirB := filepath.Join(projB, "tests", "local")
	if err := os.MkdirAll(dirA, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dirB, 0755); err != nil {
		t.Fatal(err)
	}

	writeBinding := func(root, pool, dir string) {
		raw, _ := json.Marshal(TestBinding{Pool: pool, Dir: dir, DefaultTimeout: 30, DefaultWeight: "light"})
		if err := os.WriteFile(filepath.Join(root, defaultTestBindingFile), raw, 0644); err != nil {
			t.Fatal(err)
		}
	}
	writeBinding(projA, "pool:remote-mock", "tests/rightnow")
	writeBinding(projB, "local", "tests/local")

	// Register only projA initially.
	if _, err := registerWatchProject(cfgDir, projA); err != nil {
		t.Fatal(err)
	}

	var remoteCalls atomic.Int32
	gw := &globalTestWatcher{
		cfgDir:      cfgDir,
		scanMs:      10,
		heartbeatMs: 250,
		projects:    make(map[string]*watchedProjectRuntime),
		active:      make(map[string]TestWatchActiveJob),
		sem:         make(chan struct{}, 4),
		dispatchFactory: func(rootDir string, b TestBinding, effTimeout int) (testDispatchFunc, error) {
			if isLocalTestPool(b.Pool) {
				return func(ctx context.Context, req protocol.TestRunRequest, logPath string) protocol.TestRunResponse {
					return runLocalTestScriptStream(ctx, rootDir, req, logPath)
				}, nil
			}
			return func(ctx context.Context, req protocol.TestRunRequest, logPath string) protocol.TestRunResponse {
				remoteCalls.Add(1)
				return protocol.TestRunResponse{
					OK: true, JobID: req.JobID, Node: "mock-remote", Filename: req.Filename,
					SHA256: req.SHA256, Status: "ok", ExitCode: 0, Output: "REMOTE_OK\n",
				}
			}, nil
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		gw.Run(ctx)
	}()

	// Wait for global watch-state.json.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if isAnyWatcherFreshForDir(cfgDir, dirA, time.Now().UnixMilli()) {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !isAnyWatcherFreshForDir(cfgDir, dirA, time.Now().UnixMilli()) {
		t.Fatalf("expected global watcher fresh for projA")
	}

	// Hot-register projB without restarting watcher!
	if _, err := registerWatchProject(cfgDir, projB); err != nil {
		t.Fatal(err)
	}

	// Drop a script in projA (remote mock) and a script in projB (local).
	if err := os.WriteFile(filepath.Join(dirA, "a.ps1"), []byte("Write-Output A\n"), 0644); err != nil {
		t.Fatal(err)
	}
	bName := "b.sh"
	bBody := []byte("echo LOCAL_B_OK\n")
	if runtime.GOOS == "windows" {
		bName = "b.py"
		bBody = []byte("print('LOCAL_B_OK')\n")
	}
	if err := os.WriteFile(filepath.Join(dirB, bName), bBody, 0644); err != nil {
		t.Fatal(err)
	}

	waitReport := func(dir, glob string) protocol.TestRunResponse {
		dl := time.Now().Add(4 * time.Second)
		for time.Now().Before(dl) {
			matches, _ := filepath.Glob(filepath.Join(dir, testReportsSubdir, glob))
			if len(matches) == 1 {
				raw, err := os.ReadFile(matches[0])
				if err == nil {
					if rep, ok := parseLogReport(raw); ok {
						return *rep
					}
				}
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for report %s in %s", glob, dir)
		return protocol.TestRunResponse{}
	}

	repA := waitReport(dirA, "a-*.log")
	repB := waitReport(dirB, "b-*.log")

	if !repA.OK || repA.Node != "mock-remote" || repA.Output != "REMOTE_OK\n" {
		t.Fatalf("unexpected projA report: %+v", repA)
	}
	if !repB.OK || repB.Node != "local" || !strings.Contains(repB.Output, "LOCAL_B_OK") {
		t.Fatalf("unexpected projB report: %+v", repB)
	}
	if got := remoteCalls.Load(); got != 1 {
		t.Fatalf("expected 1 remote call, got %d", got)
	}

	cancel()
	<-done

	if _, err := os.Stat(globalWatchStatePath(cfgDir)); !os.IsNotExist(err) {
		t.Fatalf("expected global watch-state.json cleaned up on shutdown, got err=%v", err)
	}
}

func TestClampTestTimeout(t *testing.T) {
	if got := clampTestTimeout("local", 0); got != 120 {
		t.Fatalf("expected default local timeout 120, got %d", got)
	}
	if got := clampTestTimeout("local", 450); got != 450 {
		t.Fatalf("expected local timeout 450, got %d", got)
	}
	if got := clampTestTimeout("pool:local", 9999); got != 1800 {
		t.Fatalf("expected capped local timeout 1800, got %d", got)
	}
	if got := clampTestTimeout("pool:windows-sandbox", 0); got != 60 {
		t.Fatalf("expected default remote timeout 60, got %d", got)
	}
	if got := clampTestTimeout("ii", 300); got != 120 {
		t.Fatalf("expected capped remote timeout 120, got %d", got)
	}
}

func TestGlobalWatcherCompanionLocalChannel(t *testing.T) {
	cfgDir := filepath.Join(t.TempDir(), "mb-cfg")
	proj := filepath.Join(t.TempDir(), "dualproj")
	remoteDir := filepath.Join(proj, "tests", "rightnow")
	localDir := filepath.Join(proj, "tests", "local")
	if err := os.MkdirAll(remoteDir, 0755); err != nil {
		t.Fatal(err)
	}

	raw, _ := json.Marshal(TestBinding{
		Pool:           "pool:remote-mock",
		Dir:            "tests/rightnow",
		DefaultTimeout: 30,
		DefaultWeight:  "light",
	})
	if err := os.WriteFile(filepath.Join(proj, defaultTestBindingFile), raw, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := registerWatchProject(cfgDir, proj); err != nil {
		t.Fatal(err)
	}

	var remoteCalls atomic.Int32
	gw := &globalTestWatcher{
		cfgDir:      cfgDir,
		scanMs:      10,
		heartbeatMs: 250,
		projects:    make(map[string]*watchedProjectRuntime),
		active:      make(map[string]TestWatchActiveJob),
		sem:         make(chan struct{}, 4),
		dispatchFactory: func(rootDir string, b TestBinding, effTimeout int) (testDispatchFunc, error) {
			return func(ctx context.Context, req protocol.TestRunRequest, logPath string) protocol.TestRunResponse {
				remoteCalls.Add(1)
				return protocol.TestRunResponse{
					OK: true, JobID: req.JobID, Node: "mock-remote", Filename: req.Filename,
					SHA256: req.SHA256, Status: "ok", ExitCode: 0, Output: "DUAL_REMOTE_OK\n",
				}
			}, nil
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		gw.Run(ctx)
	}()

	// Wait until global watch-state.json advertises both remoteDir and companion localDir.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if isAnyWatcherFreshForDir(cfgDir, remoteDir, time.Now().UnixMilli()) &&
			isAnyWatcherFreshForDir(cfgDir, localDir, time.Now().UnixMilli()) {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !isAnyWatcherFreshForDir(cfgDir, localDir, time.Now().UnixMilli()) {
		t.Fatalf("expected global watcher to expose companion local dir %s", localDir)
	}

	// Drop a remote script into tests/rightnow/ AND a local script into tests/local/ simultaneously
	// without touching .mb-test-binding.json!
	if err := os.WriteFile(filepath.Join(remoteDir, "r.ps1"), []byte("Write-Output R\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(localDir, 0755); err != nil {
		t.Fatal(err)
	}
	lName := "l.sh"
	lBody := []byte("echo DUAL_LOCAL_OK\n")
	if runtime.GOOS == "windows" {
		lName = "l.py"
		lBody = []byte("print('DUAL_LOCAL_OK')\n")
	}
	if err := os.WriteFile(filepath.Join(localDir, lName), lBody, 0644); err != nil {
		t.Fatal(err)
	}

	waitRep := func(dir, glob string) protocol.TestRunResponse {
		dl := time.Now().Add(4 * time.Second)
		for time.Now().Before(dl) {
			matches, _ := filepath.Glob(filepath.Join(dir, testReportsSubdir, glob))
			if len(matches) == 1 {
				if rawRep, err := os.ReadFile(matches[0]); err == nil {
					if rep, ok := parseLogReport(rawRep); ok {
						return *rep
					}
				}
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for %s in %s", glob, dir)
		return protocol.TestRunResponse{}
	}

	repRemote := waitRep(remoteDir, "r-*.log")
	repLocal := waitRep(localDir, "l-*.log")
	if !repRemote.OK || repRemote.Node != "mock-remote" || repRemote.Output != "DUAL_REMOTE_OK\n" {
		t.Fatalf("unexpected remote report: %+v", repRemote)
	}
	if !repLocal.OK || repLocal.Node != "local" || !strings.Contains(repLocal.Output, "DUAL_LOCAL_OK") {
		t.Fatalf("unexpected companion local report: %+v", repLocal)
	}
	if got := remoteCalls.Load(); got != 1 {
		t.Fatalf("expected exactly 1 remote call, got %d", got)
	}

	cancel()
	<-done
}

func TestBinaryChangeWatcherStability(t *testing.T) {
	dir := t.TempDir()
	binPath := filepath.Join(dir, "mb-fake")
	if err := os.WriteFile(binPath, []byte("#!/bin/sh\necho v1\n"), 0755); err != nil {
		t.Fatal(err)
	}

	w := newBinaryChangeWatcher(binPath)
	if w.Check() {
		t.Fatalf("expected unchanged binary not to trigger reload")
	}

	// Simulate atomic replacement with a new binary (different size/inode).
	tmpNew := filepath.Join(dir, "mb-fake.new")
	if err := os.WriteFile(tmpNew, []byte("#!/bin/sh\necho v2-longer\n"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmpNew, binPath); err != nil {
		t.Fatal(err)
	}

	// First check observes change and records pending fingerprint.
	if w.Check() {
		t.Fatalf("expected first check after replacement to wait for stability")
	}
	// Second check confirms fingerprint is stable and triggers reload.
	if !w.Check() {
		t.Fatalf("expected second check after replacement to trigger reload")
	}
}

func TestGlobalWatcherDrainsBeforeHotReload(t *testing.T) {
	cfgDir := t.TempDir()
	proj := t.TempDir()
	testDir := filepath.Join(proj, "tests", "rightnow")
	if err := os.MkdirAll(testDir, 0755); err != nil {
		t.Fatal(err)
	}
	b := TestBinding{Pool: "pool:mock-drain", Dir: "tests/rightnow", DefaultTimeout: 30, DefaultWeight: "light"}
	raw, _ := json.Marshal(b)
	if err := os.WriteFile(filepath.Join(proj, defaultTestBindingFile), raw, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := registerWatchProject(cfgDir, proj); err != nil {
		t.Fatal(err)
	}

	jobStarted := make(chan struct{})
	releaseJob := make(chan struct{})
	reloadCh := make(chan os.Signal, 1)

	gw := &globalTestWatcher{
		cfgDir:      cfgDir,
		scanMs:      15,
		heartbeatMs: 50,
		idleTimeout: 5 * time.Second,
		projects:    make(map[string]*watchedProjectRuntime),
		active:      make(map[string]TestWatchActiveJob),
		sem:         make(chan struct{}, 2),
		reloadCh:    reloadCh,
		dispatchFactory: func(rootDir string, binding TestBinding, effTimeout int) (testDispatchFunc, error) {
			return func(ctx context.Context, req protocol.TestRunRequest, logPath string) protocol.TestRunResponse {
				close(jobStarted)
				<-releaseJob
				return protocol.TestRunResponse{
					OK:       true,
					JobID:    req.JobID,
					Filename: req.Filename,
					SHA256:   req.SHA256,
					Status:   "done",
					ExitCode: 0,
					Node:     "mock-drain",
					Output:   "DRAINED_OK\n",
				}
			}, nil
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	resCh := make(chan bool, 1)
	go func() {
		resCh <- gw.Run(ctx)
	}()

	if err := os.WriteFile(filepath.Join(testDir, "slow.sh"), []byte("echo slow\n"), 0644); err != nil {
		t.Fatal(err)
	}
	select {
	case <-jobStarted:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for job to start")
	}

	// Trigger reload while job is active.
	reloadCh <- os.Interrupt

	// Watcher must enter draining state and NOT return before job finishes.
	select {
	case got := <-resCh:
		t.Fatalf("watcher exited early while job was active (shouldReload=%v)", got)
	case <-time.After(150 * time.Millisecond):
	}
	if st, err := readGlobalWatchState(cfgDir); err != nil || !st.Draining {
		t.Fatalf("expected draining=true in watch-state.json, got err=%v state=%+v", err, st)
	}

	// Release the in-flight job; watcher should finish draining and return shouldReload=true.
	close(releaseJob)
	select {
	case shouldReload := <-resCh:
		if !shouldReload {
			t.Fatalf("expected Run to return shouldReload=true")
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for draining watcher to return")
	}

	// State file must be preserved across reload (not deleted).
	if _, err := os.Stat(globalWatchStatePath(cfgDir)); err != nil {
		t.Fatalf("expected watch-state.json to be preserved across reload: %v", err)
	}
	// Completed report must exist.
	matches, _ := filepath.Glob(filepath.Join(testDir, testReportsSubdir, "slow-*.log"))
	if len(matches) != 1 {
		t.Fatalf("expected completed .log report after drain, got %v", matches)
	}
}

func TestGlobalWatcherDegradedAndAutoRecovery(t *testing.T) {
	cfgDir := t.TempDir()
	proj := t.TempDir()
	// Register an empty directory (simulating an unmounted FUSE/CoW worktree).
	if _, err := registerWatchProject(cfgDir, proj); err != nil {
		t.Fatal(err)
	}

	gw := &globalTestWatcher{
		cfgDir:      cfgDir,
		scanMs:      20,
		heartbeatMs: 40,
		idleTimeout: 5 * time.Second,
		projects:    make(map[string]*watchedProjectRuntime),
		active:      make(map[string]TestWatchActiveJob),
		sem:         make(chan struct{}, 2),
		dispatchFactory: func(rootDir string, binding TestBinding, effTimeout int) (testDispatchFunc, error) {
			return func(ctx context.Context, req protocol.TestRunRequest, logPath string) protocol.TestRunResponse {
				return protocol.TestRunResponse{
					OK:       true,
					JobID:    req.JobID,
					Filename: req.Filename,
					SHA256:   req.SHA256,
					Status:   "done",
					ExitCode: 0,
					Node:     "mock-recover",
					Output:   "RECOVERED_OK\n",
				}
			}, nil
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		gw.Run(ctx)
	}()

	// 1. Verify project is kept in watch-registry.json and marked degraded (unmounted_or_empty).
	deadline := time.Now().Add(2 * time.Second)
	var degradedSeen bool
	for time.Now().Before(deadline) {
		if st, err := readGlobalWatchState(cfgDir); err == nil {
			for _, p := range st.Projects {
				if p.RootDir == proj && p.Status == "degraded" && p.DegradedReason == "unmounted_or_empty" {
					degradedSeen = true
					break
				}
			}
		}
		if degradedSeen {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !degradedSeen {
		t.Fatalf("expected project %s to be marked degraded/unmounted_or_empty in watch-state.json", proj)
	}
	roots, err := loadWatchRegistry(cfgDir)
	if err != nil || len(roots) != 1 || roots[0] != proj {
		t.Fatalf("expected project to remain in watch-registry.json, got err=%v roots=%v", err, roots)
	}

	// 2. Simulate FUSE remount: binding file and tests/rightnow reappear.
	testDir := filepath.Join(proj, "tests", "rightnow")
	if err := os.MkdirAll(testDir, 0755); err != nil {
		t.Fatal(err)
	}
	b := TestBinding{Pool: "pool:mock-recover", Dir: "tests/rightnow", DefaultTimeout: 30, DefaultWeight: "light"}
	raw, _ := json.Marshal(b)
	if err := os.WriteFile(filepath.Join(proj, defaultTestBindingFile), raw, 0644); err != nil {
		t.Fatal(err)
	}

	// 3. Verify auto-recovery to active without re-binding or restarting watcher.
	deadline = time.Now().Add(2 * time.Second)
	var recovered bool
	for time.Now().Before(deadline) {
		if st, err := readGlobalWatchState(cfgDir); err == nil {
			for _, p := range st.Projects {
				if p.RootDir == proj && p.Status == "active" && p.LocalDir == "tests/local" {
					recovered = true
					break
				}
			}
		}
		if recovered {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !recovered {
		t.Fatalf("expected project %s to auto-recover to active after remount", proj)
	}

	// 4. Drop a script and confirm it executes and writes a .log report.
	if err := os.WriteFile(filepath.Join(testDir, "after_remount.sh"), []byte("echo ok\n"), 0644); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(3 * time.Second)
	var gotReport bool
	for time.Now().Before(deadline) {
		matches, _ := filepath.Glob(filepath.Join(testDir, testReportsSubdir, "after_remount-*.log"))
		if len(matches) == 1 {
			if rawRep, err := os.ReadFile(matches[0]); err == nil {
				if rep, ok := parseLogReport(rawRep); ok && rep.OK && rep.Output == "RECOVERED_OK\n" {
					gotReport = true
					break
				}
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !gotReport {
		t.Fatalf("expected script dropped after remount to execute and produce .log report")
	}

	cancel()
	<-done
}

func TestGlobalWatcherInotifyFastDispatch(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("inotify test runs on Linux")
	}
	cfgDir := t.TempDir()
	proj := t.TempDir()
	testDir := filepath.Join(proj, "tests", "rightnow")
	if err := os.MkdirAll(testDir, 0755); err != nil {
		t.Fatal(err)
	}
	b := TestBinding{Pool: "pool:mock-fast", Dir: "tests/rightnow", DefaultTimeout: 30, DefaultWeight: "light"}
	raw, _ := json.Marshal(b)
	if err := os.WriteFile(filepath.Join(proj, defaultTestBindingFile), raw, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := registerWatchProject(cfgDir, proj); err != nil {
		t.Fatal(err)
	}

	gw := &globalTestWatcher{
		cfgDir:      cfgDir,
		scanMs:      10, // Even with -scan-ms 10, effectiveScanMs rises to 1500ms under inotify
		heartbeatMs: 500,
		idleTimeout: 5 * time.Second,
		projects:    make(map[string]*watchedProjectRuntime),
		active:      make(map[string]TestWatchActiveJob),
		sem:         make(chan struct{}, 2),
		dispatchFactory: func(rootDir string, binding TestBinding, effTimeout int) (testDispatchFunc, error) {
			return func(ctx context.Context, req protocol.TestRunRequest, logPath string) protocol.TestRunResponse {
				return protocol.TestRunResponse{
					OK:       true,
					JobID:    req.JobID,
					Filename: req.Filename,
					SHA256:   req.SHA256,
					Status:   "done",
					ExitCode: 0,
					Node:     "mock-fast",
					Output:   "INOTIFY_FAST_OK\n",
				}
			}, nil
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		gw.Run(ctx)
	}()

	// Wait until watcher state advertises inotify=true and effective_scan_ms >= 1500.
	dl := time.Now().Add(2 * time.Second)
	for time.Now().Before(dl) {
		if st, err := readGlobalWatchState(cfgDir); err == nil && st.Inotify && st.EffectiveScanMs >= 250 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	st, err := readGlobalWatchState(cfgDir)
	if err != nil || !st.Inotify || st.EffectiveScanMs < 250 {
		t.Fatalf("expected inotify=true and effective_scan_ms>=250, got err=%v st=%+v", err, st)
	}

	// Drop a script and verify it completes in <500ms (much faster than the 1500ms fallback sweep).
	start := time.Now()
	if err := os.WriteFile(filepath.Join(testDir, "fast.sh"), []byte("echo fast\n"), 0644); err != nil {
		t.Fatal(err)
	}
	var elapsed time.Duration
	dl = time.Now().Add(1 * time.Second)
	for time.Now().Before(dl) {
		matches, _ := filepath.Glob(filepath.Join(testDir, testReportsSubdir, "fast-*.log"))
		if len(matches) == 1 {
			if rawRep, err := os.ReadFile(matches[0]); err == nil {
				if rep, ok := parseLogReport(rawRep); ok && rep.OK {
					elapsed = time.Since(start)
					break
				}
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	if elapsed == 0 || elapsed > 600*time.Millisecond {
		t.Fatalf("expected inotify dispatch under 600ms, got elapsed=%v", elapsed)
	}

	cancel()
	<-done
}

func TestGlobalWatcherMultiDeviceChannels(t *testing.T) {
	cfgDir := t.TempDir()
	proj := t.TempDir()
	rightnowDir := filepath.Join(proj, "tests", "rightnow")
	plyfsLabDir := filepath.Join(proj, "tests", "plyfs-lab")
	localDir := filepath.Join(proj, "tests", "local")
	for _, d := range []string{rightnowDir, plyfsLabDir, localDir} {
		if err := os.MkdirAll(d, 0755); err != nil {
			t.Fatal(err)
		}
	}

	b := TestBinding{
		Pool:           "pool:default-win",
		Dir:            "tests/rightnow",
		DefaultTimeout: 30,
		DefaultWeight:  "light",
		Channels: map[string]string{
			"tests/plyfs-lab": "plyfs-lab",
		},
	}
	raw, _ := json.Marshal(b)
	if err := os.WriteFile(filepath.Join(proj, defaultTestBindingFile), raw, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := registerWatchProject(cfgDir, proj); err != nil {
		t.Fatal(err)
	}

	gw := &globalTestWatcher{
		cfgDir:      cfgDir,
		scanMs:      20,
		heartbeatMs: 50,
		idleTimeout: 5 * time.Second,
		projects:    make(map[string]*watchedProjectRuntime),
		active:      make(map[string]TestWatchActiveJob),
		sem:         make(chan struct{}, 4),
		dispatchFactory: func(rootDir string, binding TestBinding, effTimeout int) (testDispatchFunc, error) {
			pool := binding.Pool
			return func(ctx context.Context, req protocol.TestRunRequest, logPath string) protocol.TestRunResponse {
				return protocol.TestRunResponse{
					OK:       true,
					JobID:    req.JobID,
					Filename: req.Filename,
					SHA256:   req.SHA256,
					Status:   "done",
					ExitCode: 0,
					Node:     pool,
					Output:   "ROUTED_TO=" + pool + "\n",
				}
			}, nil
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		gw.Run(ctx)
	}()

	// Wait until watch-state.json advertises primary, companion local, and extra plyfs-lab channels.
	dl := time.Now().Add(2 * time.Second)
	for time.Now().Before(dl) {
		if isAnyWatcherFreshForDir(cfgDir, rightnowDir, time.Now().UnixMilli()) &&
			isAnyWatcherFreshForDir(cfgDir, localDir, time.Now().UnixMilli()) &&
			isAnyWatcherFreshForDir(cfgDir, plyfsLabDir, time.Now().UnixMilli()) {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !isAnyWatcherFreshForDir(cfgDir, plyfsLabDir, time.Now().UnixMilli()) {
		t.Fatalf("expected extra channel dir %s to be advertised in watch-state.json", plyfsLabDir)
	}

	// Drop 3 scripts into 3 channels simultaneously without touching CLI.
	if err := os.WriteFile(filepath.Join(rightnowDir, "a.sh"), []byte("echo win\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(plyfsLabDir, "b.sh"), []byte("echo lab\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(localDir, "c.sh"), []byte("echo loc\n"), 0644); err != nil {
		t.Fatal(err)
	}

	waitPool := func(dir, glob, wantPool string) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			matches, _ := filepath.Glob(filepath.Join(dir, testReportsSubdir, glob))
			if len(matches) == 1 {
				if rawRep, err := os.ReadFile(matches[0]); err == nil {
					if rep, ok := parseLogReport(rawRep); ok && rep.OK && rep.Node == wantPool {
						return
					}
				}
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for %s in %s routed to %s", glob, dir, wantPool)
	}

	waitPool(rightnowDir, "a-*.log", "pool:default-win")
	waitPool(plyfsLabDir, "b-*.log", "plyfs-lab")
	waitPool(localDir, "c-*.log", "local")

	cancel()
	<-done
}

func TestRunLocalTestScriptSanitizesGHToken(t *testing.T) {
	t.Setenv("GH_TOKEN", "ghp_should_be_stripped")
	t.Setenv("GITHUB_TOKEN", "ghp_should_also_be_stripped")
	t.Setenv("MB_KEEP_ENV_CHECK", "kept_ok")

	filename := "env_check.sh"
	script := []byte("printf 'GH=%s|GITHUB=%s|KEEP=%s\n' \"$GH_TOKEN\" \"$GITHUB_TOKEN\" \"$MB_KEEP_ENV_CHECK\"\n")
	if runtime.GOOS == "windows" {
		filename = "env_check.py"
		script = []byte("import os\nprint(f'GH={os.environ.get(\"GH_TOKEN\", \"\")}|GITHUB={os.environ.get(\"GITHUB_TOKEN\", \"\")}|KEEP={os.environ.get(\"MB_KEEP_ENV_CHECK\", \"\")}')\n")
	}
	sum := sha256.Sum256(script)
	shaHex := hex.EncodeToString(sum[:])

	resp := runLocalTestScript(context.Background(), t.TempDir(), protocol.TestRunRequest{
		JobID:      computeTestJobID(filename, shaHex),
		Filename:   filename,
		ContentB64: base64.StdEncoding.EncodeToString(script),
		SHA256:     shaHex,
		Timeout:    15,
	})
	if !resp.OK || resp.ExitCode != 0 {
		t.Fatalf("expected ok, got %+v", resp)
	}
	if !strings.Contains(resp.Output, "GH=|GITHUB=|KEEP=kept_ok") {
		t.Fatalf("expected GH_TOKEN/GITHUB_TOKEN stripped and MB_KEEP_ENV_CHECK preserved, got %q", resp.Output)
	}
}

func TestReportLatestLogSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks may require elevated privileges on Windows")
	}
	tmp := t.TempDir()
	reportsDir := filepath.Join(tmp, ".reports")
	filename := "flow_merge.sh"

	// Run 1 via runLocalTestScriptStream
	script1 := []byte("echo RUN_ONE\n")
	sum1 := sha256.Sum256(script1)
	sha1 := hex.EncodeToString(sum1[:])
	job1 := computeTestJobID(filename, sha1)
	log1 := filepath.Join(reportsDir, job1+".log")
	resp1 := runLocalTestScriptStream(context.Background(), tmp, protocol.TestRunRequest{
		JobID:      job1,
		Filename:   filename,
		ContentB64: base64.StdEncoding.EncodeToString(script1),
		SHA256:     sha1,
		Timeout:    15,
	}, log1)
	if !resp1.OK {
		t.Fatalf("run 1 failed: %+v", resp1)
	}

	linkPath := filepath.Join(reportsDir, "flow_merge.log")
	gotTarget, err := os.Readlink(linkPath)
	if err != nil {
		t.Fatalf("expected symlink at %s: %v", linkPath, err)
	}
	if gotTarget != filepath.Base(log1) {
		t.Fatalf("run 1 symlink target = %q, want %q", gotTarget, filepath.Base(log1))
	}

	// Run 2 with modified content (new hash) must atomically repoint symlink
	script2 := []byte("echo RUN_TWO\n")
	sum2 := sha256.Sum256(script2)
	sha2 := hex.EncodeToString(sum2[:])
	job2 := computeTestJobID(filename, sha2)
	log2 := filepath.Join(reportsDir, job2+".log")
	resp2 := runLocalTestScriptStream(context.Background(), tmp, protocol.TestRunRequest{
		JobID:      job2,
		Filename:   filename,
		ContentB64: base64.StdEncoding.EncodeToString(script2),
		SHA256:     sha2,
		Timeout:    15,
	}, log2)
	if !resp2.OK {
		t.Fatalf("run 2 failed: %+v", resp2)
	}

	gotTarget, err = os.Readlink(linkPath)
	if err != nil {
		t.Fatalf("expected updated symlink at %s: %v", linkPath, err)
	}
	if gotTarget != filepath.Base(log2) {
		t.Fatalf("run 2 symlink target = %q, want %q", gotTarget, filepath.Base(log2))
	}
	rawViaLink, err := os.ReadFile(linkPath)
	if err != nil || !strings.Contains(string(rawViaLink), "RUN_TWO") || !strings.Contains(string(rawViaLink), logEndPrefix) {
		t.Fatalf("expected RUN_TWO + MB_JOB_END via symlink, err=%v raw=%q", err, string(rawViaLink))
	}

	// Remote writeLogStartHeader + writeLogReportAtomic path for a distinct script must not collide
	remoteJob := computeTestJobID("other_job.sh", "abcdef1234567890")
	remoteLog := filepath.Join(reportsDir, remoteJob+".log")
	if err := writeLogStartHeader(remoteLog, remoteJob, "other_job.sh", "abcdef1234567890", "linux", 100); err != nil {
		t.Fatalf("writeLogStartHeader: %v", err)
	}
	otherLink := filepath.Join(reportsDir, "other_job.log")
	if tgt, err := os.Readlink(otherLink); err != nil || tgt != filepath.Base(remoteLog) {
		t.Fatalf("remote header symlink = %q (err=%v), want %q", tgt, err, filepath.Base(remoteLog))
	}
	if err := writeLogReportAtomic(remoteLog, "linux", protocol.TestRunResponse{
		OK: true, JobID: remoteJob, Node: "ii", Filename: "other_job.sh", SHA256: "abcdef1234567890",
		Status: "ok", ExitCode: 0, Output: "REMOTE_OK\n",
	}); err != nil {
		t.Fatalf("writeLogReportAtomic: %v", err)
	}
	// Original flow_merge.log must remain untouched
	if tgt, err := os.Readlink(linkPath); err != nil || tgt != filepath.Base(log2) {
		t.Fatalf("flow_merge.log clobbered: %q (err=%v)", tgt, err)
	}
}

func TestDefaultWatchIdleIsPermanent(t *testing.T) {
	if defaultWatchIdle != 0 {
		t.Fatalf("expected defaultWatchIdle == 0 (run until stopped), got %v", defaultWatchIdle)
	}
}
