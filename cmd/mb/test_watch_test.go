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
	if got := clampTestTimeout("pool:local", 999); got != 600 {
		t.Fatalf("expected capped local timeout 600, got %d", got)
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
