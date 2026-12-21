package worker

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nieyuanhong/mb/internal/protocol"
)

func newTestConsumerWorker(t *testing.T, enableConsumer bool, conc int) *Worker {
	t.Helper()
	keyHex := strings.Repeat("ab", 32)
	w, err := New(Config{
		RelayURL:           "http://127.0.0.1:18792",
		IngressToken:       "tok",
		NodeName:           "test-node",
		Queues:             map[string]string{"pool:test": keyHex},
		Concurrency:        conc,
		EnableTestConsumer: enableConsumer,
		MaxMemPct:          90.0,
		MinAvailMemMB:      512,
	})
	if err != nil {
		t.Fatalf("New worker failed: %v", err)
	}
	w.resourceSampler = func() ResourceSnapshot {
		return ResourceSnapshot{MemUsedPct: 40.0, MemAvailMB: 8192, Load1: 0.5, Valid: true}
	}
	return w
}

func makeTestRunRaw(t *testing.T, jobID, filename, script string, timeout int, weight string) json.RawMessage {
	t.Helper()
	sum := sha256.Sum256([]byte(script))
	req := protocol.TestRunRequest{
		JobID:      jobID,
		Filename:   filename,
		ContentB64: base64.StdEncoding.EncodeToString([]byte(script)),
		SHA256:     hex.EncodeToString(sum[:]),
		Timeout:    timeout,
		Weight:     weight,
	}
	raw, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("marshal TestRunRequest: %v", err)
	}
	return raw
}

func TestConsumerDisabledByDefault(t *testing.T) {
	w := newTestConsumerWorker(t, false, 8)
	raw := makeTestRunRaw(t, "smoke-12345678", "smoke.sh", "echo hi\n", 10, "normal")
	resp := w.handleTestRun(context.Background(), raw)
	if resp.OK || resp.Status != "rejected" || resp.ExitCode != 403 {
		t.Fatalf("expected 403 rejected when disabled, got %+v", resp)
	}
	if !strings.Contains(resp.Error, "enable_test_consumer") {
		t.Fatalf("expected opt-in hint in error, got %q", resp.Error)
	}
}

func TestConsumerValidationGuards(t *testing.T) {
	w := newTestConsumerWorker(t, true, 8)

	// 1. SHA256 mismatch
	badSHA, _ := json.Marshal(protocol.TestRunRequest{
		JobID:      "badsha-1",
		Filename:   "ok.sh",
		ContentB64: base64.StdEncoding.EncodeToString([]byte("echo hi\n")),
		SHA256:     strings.Repeat("00", 32),
	})
	resp := w.handleTestRun(context.Background(), badSHA)
	if resp.OK || resp.Status != "rejected" || !strings.Contains(resp.Error, "sha256 mismatch") {
		t.Fatalf("expected sha256 mismatch rejection, got %+v", resp)
	}

	// 2. Unsupported extension
	badExt := makeTestRunRaw(t, "badext-1", "evil.exe", "echo hi\n", 10, "")
	resp = w.handleTestRun(context.Background(), badExt)
	if resp.OK || resp.Status != "rejected" || !strings.Contains(resp.Error, "unsupported script extension") {
		t.Fatalf("expected extension rejection, got %+v", resp)
	}

	// 3. Path traversal in filename
	badName := makeTestRunRaw(t, "badname-1", "../escape.sh", "echo hi\n", 10, "")
	resp = w.handleTestRun(context.Background(), badName)
	if resp.OK || resp.Status != "rejected" {
		t.Fatalf("expected path traversal rejection, got %+v", resp)
	}
}

func TestConsumerHappyPathAndStatus(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix bash script test")
	}
	w := newTestConsumerWorker(t, true, 8)
	raw := makeTestRunRaw(t, "hello-11223344", "hello.sh", "#!/usr/bin/env bash\necho hello-decoupled\n", 15, "normal")
	resp := w.handleTestRun(context.Background(), raw)
	if !resp.OK || resp.Status != "ok" || resp.ExitCode != 0 {
		t.Fatalf("expected ok test run, got %+v", resp)
	}
	if !strings.Contains(resp.Output, "hello-decoupled") {
		t.Fatalf("expected script output, got %q", resp.Output)
	}

	st := w.handleTestStatus(nil)
	if !st.OK || !st.EnableTestConsumer || len(st.Jobs) != 1 || st.Jobs[0].JobID != "hello-11223344" || st.Jobs[0].Status != "ok" {
		t.Fatalf("unexpected test_status response: %+v", st)
	}
}

func TestConsumerRealTimeCancel(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix bash script test")
	}
	w := newTestConsumerWorker(t, true, 8)
	raw := makeTestRunRaw(t, "sleep-99999999", "slow.sh", "#!/usr/bin/env bash\nsleep 30\n", 30, "normal")

	var resp protocol.TestRunResponse
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		resp = w.handleTestRun(context.Background(), raw)
	}()

	// Wait until job is registered as active.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		st := w.handleTestStatus(nil)
		if len(st.Jobs) == 1 && st.Jobs[0].Status == "running" {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	cancelRaw, _ := json.Marshal(protocol.TestCancelRequest{JobID: "sleep-99999999"})
	cResp := w.handleTestCancel(cancelRaw)
	if !cResp.OK || !cResp.Cancelled {
		t.Fatalf("expected cancel to succeed, got %+v", cResp)
	}

	wg.Wait()
	if resp.OK || resp.Status != "cancelled" {
		t.Fatalf("expected cancelled test run, got %+v", resp)
	}
}

func TestTieredConcurrencyAndResourceGuard(t *testing.T) {
	w := newTestConsumerWorker(t, true, 2)

	// 1. High memory pressure rejects normal/heavy, but light fast-lane still succeeds.
	w.resourceSampler = func() ResourceSnapshot {
		return ResourceSnapshot{MemUsedPct: 95.2, MemAvailMB: 256, Load1: 4.2, Valid: true}
	}

	if rel, busy := w.acquireSlot(context.Background(), "normal"); rel != nil || !strings.Contains(busy, "memory pressure") {
		if rel != nil {
			rel()
		}
		t.Fatalf("expected normal task rejected by memory pressure, got busy=%q", busy)
	}
	if rel, busy := w.acquireSlot(context.Background(), "heavy"); rel != nil || !strings.Contains(busy, "memory pressure") {
		if rel != nil {
			rel()
		}
		t.Fatalf("expected heavy task rejected by memory pressure, got busy=%q", busy)
	}
	relLight, busyLight := w.acquireSlot(context.Background(), "light")
	if busyLight != "" || relLight == nil {
		t.Fatalf("expected light task to bypass memory pressure, got busy=%q", busyLight)
	}
	relLight()

	// 2. Low available memory rejects normal even if percentage is below limit.
	w.resourceSampler = func() ResourceSnapshot {
		return ResourceSnapshot{MemUsedPct: 70.0, MemAvailMB: 200, Load1: 1.0, Valid: true}
	}
	if rel, busy := w.acquireSlot(context.Background(), "normal"); rel != nil || !strings.Contains(busy, "low host available memory") {
		if rel != nil {
			rel()
		}
		t.Fatalf("expected normal task rejected by low avail mem, got busy=%q", busy)
	}

	// 3. When all heavy slots are occupied, light fast-lane still runs freely.
	w.resourceSampler = func() ResourceSnapshot {
		return ResourceSnapshot{MemUsedPct: 35.0, MemAvailMB: 4096, Load1: 0.4, Valid: true}
	}
	r1, b1 := w.acquireSlot(context.Background(), "heavy")
	r2, b2 := w.acquireSlot(context.Background(), "heavy")
	if b1 != "" || b2 != "" {
		t.Fatalf("expected 2 heavy slots acquired, got %q / %q", b1, b2)
	}
	defer r1()
	defer r2()

	// Fast-lane light tasks succeed immediately even though all 2 main slots are busy.
	for i := 0; i < 10; i++ {
		rl, bl := w.acquireSlot(context.Background(), "light")
		if bl != "" || rl == nil {
			t.Fatalf("light task #%d failed while main slots full: %q", i, bl)
		}
		rl()
	}

	// Ping reports concurrency, active tasks, enable_test_consumer, and resource metrics.
	ping := w.handlePing()
	if ping.Concurrency != 2 || ping.ActiveTasks != 2 || !ping.EnableTestConsumer || ping.MemAvailMB != 4096 {
		t.Fatalf("unexpected ping telemetry: %+v", ping)
	}
}

func TestConsumerIncrementalLogStatus(t *testing.T) {
	w := newTestConsumerWorker(t, true, 4)

	filename := "remote_stream.sh"
	script := []byte("echo REMOTE_PART_1\nsleep 0.25\necho REMOTE_PART_2\n")
	if runtime.GOOS == "windows" {
		filename = "remote_stream.py"
		script = []byte("import time\nprint('REMOTE_PART_1', flush=True)\ntime.sleep(0.25)\nprint('REMOTE_PART_2', flush=True)\n")
	}
	sum := sha256.Sum256(script)
	reqRaw, _ := json.Marshal(protocol.TestRunRequest{
		JobID:      "remote-stream-1",
		Filename:   filename,
		ContentB64: base64.StdEncoding.EncodeToString(script),
		SHA256:     hex.EncodeToString(sum[:]),
		Timeout:    15,
	})

	doneCh := make(chan protocol.TestRunResponse, 1)
	go func() {
		doneCh <- w.handleTestRun(context.Background(), reqRaw)
	}()

	var offset int
	var collected strings.Builder
	sawPart1 := false
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		stReq, _ := json.Marshal(protocol.TestStatusRequest{
			JobID:      "remote-stream-1",
			IncludeLog: true,
			LogOffset:  offset,
		})
		st := w.handleTestStatus(stReq)
		if len(st.Jobs) == 1 && st.Jobs[0].LogChunk != "" {
			collected.WriteString(st.Jobs[0].LogChunk)
			offset = st.Jobs[0].LogOffset
			if strings.Contains(collected.String(), "REMOTE_PART_1") && st.Jobs[0].Status == "running" {
				sawPart1 = true
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !sawPart1 {
		t.Fatalf("expected incremental REMOTE_PART_1 chunk while running, got %q", collected.String())
	}

	resp := <-doneCh
	if !resp.OK || resp.Status != "ok" || !strings.Contains(resp.Output, "REMOTE_PART_2") {
		t.Fatalf("unexpected final response: %+v", resp)
	}
}
