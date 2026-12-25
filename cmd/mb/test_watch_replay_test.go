package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nieyuanhong/mb/internal/protocol"
)

func TestStartupHorizonSkipsHistoricalScripts(t *testing.T) {
	cfgDir := t.TempDir()
	projDir := t.TempDir()
	testDir := filepath.Join(projDir, "tests", "local")
	if err := os.MkdirAll(testDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := writeTestBinding(projDir, TestBinding{Pool: "local", Dir: "tests/local"}); err != nil {
		t.Fatal(err)
	}
	if _, err := registerWatchProject(cfgDir, projDir); err != nil {
		t.Fatal(err)
	}

	// Old script (10 minutes before startup) -> must be skipped by 5m startup horizon
	oldScript := filepath.Join(testDir, "old_historical.sh")
	if err := os.WriteFile(oldScript, []byte("#!/bin/sh\necho old\n"), 0755); err != nil {
		t.Fatal(err)
	}
	oldTime := time.Now().Add(-10 * time.Minute)
	if err := os.Chtimes(oldScript, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}

	// Fresh script (now) -> must execute
	freshScript := filepath.Join(testDir, "fresh_now.sh")
	if err := os.WriteFile(freshScript, []byte("#!/bin/sh\necho fresh\n"), 0755); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var ran []string
	gw := &globalTestWatcher{
		cfgDir:         cfgDir,
		scanMs:         20,
		heartbeatMs:    50,
		startupHorizon: 5 * time.Minute,
		dispatchFactory: func(rootDir string, b TestBinding, effTimeout int) (testDispatchFunc, error) {
			return func(ctx context.Context, req protocol.TestRunRequest, reportPath string) protocol.TestRunResponse {
				mu.Lock()
				ran = append(ran, req.Filename)
				mu.Unlock()
				return protocol.TestRunResponse{OK: true, JobID: req.JobID, Filename: req.Filename, SHA256: req.SHA256, Status: "ok", ExitCode: 0}
			}, nil
		},
		projects: make(map[string]*watchedProjectRuntime),
		active:   make(map[string]TestWatchActiveJob),
		sem:      make(chan struct{}, 2),
		asyncSem: make(chan struct{}, 2),
	}

	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	gw.Run(ctx)

	mu.Lock()
	defer mu.Unlock()
	if len(ran) != 1 || ran[0] != "fresh_now.sh" {
		t.Fatalf("expected only fresh_now.sh to run, got: %v", ran)
	}
}

func TestCompletedLedgerPreventsReplayAfterReportDeletion(t *testing.T) {
	cfgDir := t.TempDir()
	projDir := t.TempDir()
	testDir := filepath.Join(projDir, "tests", "local")
	reportsDir := filepath.Join(testDir, ".reports")
	if err := os.MkdirAll(testDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := writeTestBinding(projDir, TestBinding{Pool: "local", Dir: "tests/local"}); err != nil {
		t.Fatal(err)
	}
	if _, err := registerWatchProject(cfgDir, projDir); err != nil {
		t.Fatal(err)
	}

	script := filepath.Join(testDir, "once_only.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho once\n"), 0755); err != nil {
		t.Fatal(err)
	}

	var runCount atomic.Int32
	mkWatcher := func() *globalTestWatcher {
		return &globalTestWatcher{
			cfgDir:         cfgDir,
			scanMs:         20,
			heartbeatMs:    50,
			startupHorizon: 5 * time.Minute,
			dispatchFactory: func(rootDir string, b TestBinding, effTimeout int) (testDispatchFunc, error) {
				return func(ctx context.Context, req protocol.TestRunRequest, reportPath string) protocol.TestRunResponse {
					runCount.Add(1)
					return protocol.TestRunResponse{OK: true, JobID: req.JobID, Filename: req.Filename, SHA256: req.SHA256, Status: "ok", ExitCode: 0}
				}, nil
			},
			projects: make(map[string]*watchedProjectRuntime),
			active:   make(map[string]TestWatchActiveJob),
			sem:      make(chan struct{}, 2),
			asyncSem: make(chan struct{}, 2),
		}
	}

	// Run 1: executes script and records in completed-ledger.json
	ctx1, cancel1 := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel1()
	mkWatcher().Run(ctx1)
	if runCount.Load() != 1 {
		t.Fatalf("expected 1 run on first start, got %d", runCount.Load())
	}

	// Simulate .reports/* being wiped while script remains fresh (<5m old)
	if err := os.RemoveAll(reportsDir); err != nil {
		t.Fatal(err)
	}

	// Run 2 (cold restart): ledger must prevent replay even with .reports deleted!
	ctx2, cancel2 := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel2()
	mkWatcher().Run(ctx2)
	if runCount.Load() != 1 {
		t.Fatalf("expected completed-ledger to prevent replay after .reports deletion, got %d runs", runCount.Load())
	}
}

func TestBoundedActiveQueueNewestFirstAndFastDrain(t *testing.T) {
	cfgDir := t.TempDir()
	projDir := t.TempDir()
	testDir := filepath.Join(projDir, "tests", "local")
	if err := os.MkdirAll(testDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := writeTestBinding(projDir, TestBinding{Pool: "local", Dir: "tests/local"}); err != nil {
		t.Fatal(err)
	}
	if _, err := registerWatchProject(cfgDir, projDir); err != nil {
		t.Fatal(err)
	}

	// Create 4 scripts with ascending mtime (s4 is newest)
	baseTime := time.Now().Add(-10 * time.Second)
	for i, name := range []string{"s1.sh", "s2.sh", "s3.sh", "s4.sh"} {
		p := filepath.Join(testDir, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\necho "+name+"\n"), 0755); err != nil {
			t.Fatal(err)
		}
		mt := baseTime.Add(time.Duration(i) * time.Second)
		_ = os.Chtimes(p, mt, mt)
	}

	reloadCh := make(chan os.Signal, 1)
	firstStarted := make(chan struct{}, 1)
	releaseFirst := make(chan struct{})
	var mu sync.Mutex
	var ran []string
	var maxActiveObserved int

	gw := &globalTestWatcher{
		cfgDir:         cfgDir,
		scanMs:         20,
		heartbeatMs:    50,
		startupHorizon: 5 * time.Minute,
		reloadCh:       reloadCh,
		dispatchFactory: func(rootDir string, b TestBinding, effTimeout int) (testDispatchFunc, error) {
			return func(ctx context.Context, req protocol.TestRunRequest, reportPath string) protocol.TestRunResponse {
				mu.Lock()
				ran = append(ran, req.Filename)
				mu.Unlock()
				select {
				case firstStarted <- struct{}{}:
				default:
				}
				<-releaseFirst
				return protocol.TestRunResponse{OK: true, JobID: req.JobID, Filename: req.Filename, SHA256: req.SHA256, Status: "ok", ExitCode: 0}
			}, nil
		},
		projects: make(map[string]*watchedProjectRuntime),
		active:   make(map[string]TestWatchActiveJob),
		sem:      make(chan struct{}, 1), // strictly 1 slot!
		asyncSem: make(chan struct{}, 1),
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	done := make(chan bool, 1)
	go func() {
		done <- gw.Run(ctx)
	}()

	select {
	case <-firstStarted:
	case <-time.After(1 * time.Second):
		t.Fatal("timed out waiting for first job to start")
	}

	// Verify active count is strictly bounded to 1 (never 4!)
	maxActiveObserved = gw.activeCount()
	if maxActiveObserved != 1 {
		t.Fatalf("expected activeCount == 1 (bounded by sem), got %d", maxActiveObserved)
	}

	// Trigger reload drain while 3 other scripts are still pending;
	// drain must finish immediately after releasing the 1 active job (NOT running all 4!).
	reloadCh <- os.Interrupt
	time.Sleep(30 * time.Millisecond)
	close(releaseFirst)

	select {
	case shouldReload := <-done:
		if !shouldReload {
			t.Fatalf("expected shouldReload=true after drain")
		}
	case <-time.After(1 * time.Second):
		t.Fatal("timed out waiting for fast drain")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(ran) != 1 || ran[0] != "s4.sh" {
		t.Fatalf("expected only newest script s4.sh to run before fast drain, got: %v", ran)
	}
}

func TestGCRemovesDanglingSymlinksAndExpiredCompletedPairs(t *testing.T) {
	dir := t.TempDir()
	reportsDir := filepath.Join(dir, ".reports")
	if err := os.MkdirAll(reportsDir, 0755); err != nil {
		t.Fatal(err)
	}

	// 1. Dangling symlink
	dangling := filepath.Join(reportsDir, "dangling.log")
	if err := os.Symlink("nonexistent-deadbeef.log", dangling); err != nil {
		t.Fatal(err)
	}

	// 2. Expired completed script (>24h old, in ledger)
	ledger := newCompletedLedger(t.TempDir())
	oldScript := filepath.Join(dir, "expired.sh")
	oldContent := []byte("#!/bin/sh\necho old\n")
	if err := os.WriteFile(oldScript, oldContent, 0755); err != nil {
		t.Fatal(err)
	}
	oldTime := time.Now().Add(-30 * time.Hour)
	_ = os.Chtimes(oldScript, oldTime, oldTime)
	oldSha := sha256Hex(oldContent)
	oldJobID := computeTestJobID("expired.sh", oldSha)
	ledger.Record(oldJobID, oldSha, oldTime.Unix())
	oldRep := filepath.Join(reportsDir, oldJobID+".log")
	_ = os.WriteFile(oldRep, []byte("done"), 0644)
	_ = os.Symlink(oldJobID+".log", filepath.Join(reportsDir, "expired.log"))

	// 3. Fresh completed script (<24h old) -> must be preserved
	freshScript := filepath.Join(dir, "fresh.sh")
	freshContent := []byte("#!/bin/sh\necho fresh\n")
	if err := os.WriteFile(freshScript, freshContent, 0755); err != nil {
		t.Fatal(err)
	}
	freshSha := sha256Hex(freshContent)
	ledger.Record(computeTestJobID("fresh.sh", freshSha), freshSha, time.Now().Unix())

	removedScripts, removedSymlinks := gcExpiredChannelFiles(dir, reportsDir, ledger, 24*time.Hour, time.Now())
	if removedSymlinks != 1 || removedScripts != 1 {
		t.Fatalf("expected removedScripts=1 removedSymlinks=1, got scripts=%d symlinks=%d", removedScripts, removedSymlinks)
	}
	if _, err := os.Stat(oldScript); !os.IsNotExist(err) {
		t.Fatalf("expected expired.sh to be removed")
	}
	if _, err := os.Stat(oldRep); !os.IsNotExist(err) {
		t.Fatalf("expected expired report to be removed")
	}
	if _, err := os.Stat(freshScript); err != nil {
		t.Fatalf("expected fresh.sh to be preserved: %v", err)
	}
}

func writeTestBinding(projDir string, b TestBinding) error {
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(projDir, ".mb-test-binding.json"), data, 0644)
}
