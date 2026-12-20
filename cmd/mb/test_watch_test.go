package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"runtime"
	"strings"
	"os"
	"path/filepath"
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
		dispatchFn: func(ctx context.Context, req protocol.TestRunRequest) protocol.TestRunResponse {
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

	// Long-poll for the atomic report file to appear.
	var reportPath string
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		matches, _ := filepath.Glob(filepath.Join(testDir, testReportsSubdir, "hello-*.json"))
		if len(matches) == 1 {
			reportPath = matches[0]
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if reportPath == "" {
		t.Fatalf("timed out waiting for report file")
	}

	raw, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatal(err)
	}
	var rep protocol.TestRunResponse
	if err := json.Unmarshal(raw, &rep); err != nil {
		t.Fatal(err)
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
				return func(ctx context.Context, req protocol.TestRunRequest) protocol.TestRunResponse {
					return runLocalTestScript(ctx, rootDir, req)
				}, nil
			}
			return func(ctx context.Context, req protocol.TestRunRequest) protocol.TestRunResponse {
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
					var rep protocol.TestRunResponse
					if json.Unmarshal(raw, &rep) == nil {
						return rep
					}
				}
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for report %s in %s", glob, dir)
		return protocol.TestRunResponse{}
	}

	repA := waitReport(dirA, "a-*.json")
	repB := waitReport(dirB, "b-*.json")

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
