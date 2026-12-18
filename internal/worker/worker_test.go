package worker

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/nieyuanhong/mb/internal/client"
	"github.com/nieyuanhong/mb/internal/crypto"
	"github.com/nieyuanhong/mb/internal/protocol"
	"github.com/nieyuanhong/mb/internal/relay"
)

func TestEndToEndBlindRelayWorkerRoundTrip(t *testing.T) {
	// 1. Start blind relay (holds ZERO encryption keys!)
	broker := relay.NewBroker()
	relaySrv := httptest.NewServer(relay.NewServer(broker, "anti-flood-tok").Handler())
	defer relaySrv.Close()

	// 2. Start mock local HTTP service (like primary-host studio)
	localStudio := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/health" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true,"service":"mock-studio"}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer localStudio.Close()

	// 3. Derive isolated per-queue keys from master key (worker NEVER gets master key!)
	masterKey, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	nodeKey, err := crypto.DeriveQueueKey(masterKey, "node-a")
	if err != nil {
		t.Fatal(err)
	}
	poolKey, err := crypto.DeriveQueueKey(masterKey, "pool:accel")
	if err != nil {
		t.Fatal(err)
	}

	defaultShell := "bash"
	if runtime.GOOS == "windows" {
		defaultShell = "powershell"
	}

	w, err := New(Config{
		RelayURL:     relaySrv.URL,
		IngressToken: "anti-flood-tok",
		NodeName:     "node-a",
		Queues: map[string]string{
			"node-a":     hex.EncodeToString(nodeKey),
			"pool:accel": hex.EncodeToString(poolKey),
		},
		DefaultShell: defaultShell,
		LocalHTTPAllowlist: map[string]string{
			"studio": localStudio.URL,
		},
	})
	if err != nil {
		t.Fatalf("New worker: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = w.Run(ctx) }()

	rc := client.NewRelayClient(relaySrv.URL, "anti-flood-tok")

	// 4. Test encrypted ping to node-a
	reply, err := rc.RoundTrip(ctx, nodeKey, "node-a", "test-cli", "ping", map[string]any{}, 60, 10*time.Second)
	if err != nil {
		t.Fatalf("ping roundtrip failed: %v", err)
	}
	var pr protocol.PingResponse
	if err := json.Unmarshal(reply.Body, &pr); err != nil {
		t.Fatal(err)
	}
	if !pr.OK || pr.Node != "node-a" {
		t.Fatalf("unexpected ping response: %+v", pr)
	}

	// 5. Test encrypted exec via shared acceleration pool (pool:accel)
	reply, err = rc.RoundTrip(ctx, poolKey, "pool:accel", "test-cli", "exec", protocol.ExecRequest{
		Cmd: "echo hello-mb-bus",
	}, 60, 15*time.Second)
	if err != nil {
		t.Fatalf("exec roundtrip failed: %v", err)
	}
	var er protocol.ExecResponse
	if err := json.Unmarshal(reply.Body, &er); err != nil {
		t.Fatal(err)
	}
	if !er.OK || er.ExitCode != 0 || !strings.Contains(er.Output, "hello-mb-bus") {
		t.Fatalf("unexpected exec response: %+v", er)
	}

	// 6. Test denylist blocks destructive command
	reply, err = rc.RoundTrip(ctx, nodeKey, "node-a", "test-cli", "exec", protocol.ExecRequest{
		Cmd: "rm -rf /",
	}, 60, 10*time.Second)
	if err != nil {
		t.Fatalf("denylist roundtrip failed: %v", err)
	}
	var blocked protocol.ExecResponse
	_ = json.Unmarshal(reply.Body, &blocked)
	if blocked.OK || blocked.ExitCode != 403 || !strings.Contains(blocked.Error, "denylist") {
		t.Fatalf("expected denylist 403, got: %+v", blocked)
	}

	// 7. Test encrypted http_local proxy to mock studio
	reply, err = rc.RoundTrip(ctx, nodeKey, "node-a", "test-cli", "http_local", protocol.HTTPLocalRequest{
		Service: "studio",
		Method:  "GET",
		Path:    "/api/health",
	}, 60, 10*time.Second)
	if err != nil {
		t.Fatalf("http_local roundtrip failed: %v", err)
	}
	var hr protocol.HTTPLocalResponse
	_ = json.Unmarshal(reply.Body, &hr)
	if !hr.OK || hr.StatusCode != 200 || !strings.Contains(hr.Body, "mock-studio") {
		t.Fatalf("unexpected http_local response: %+v", hr)
	}
}

func TestRunShellWaitDelayWithOrphanChild(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix shell grandchild test")
	}
	// Case 1: Command exits 0 immediately but leaves a background grandchild holding stdout open.
	start := time.Now()
	rc, out, err := RunShell(context.Background(), "bash", "echo started; (sleep 30) &", "", "", 15*time.Second)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if rc != 0 {
		t.Fatalf("expected rc=0, got rc=%d out=%q", rc, out)
	}
	if !strings.Contains(out, "started") || !strings.Contains(out, "WaitDelay") && !strings.Contains(out, "background child kept stdio open") {
		t.Fatalf("expected started + WaitDelay note, got: %q", out)
	}
	if elapsed > 10*time.Second {
		t.Fatalf("RunShell took too long (%s); WaitDelay did not bound orphan stdio", elapsed)
	}

	// Case 2: Command times out while spawning a child process; process group kill must return promptly.
	start = time.Now()
	rc, out, err = RunShell(context.Background(), "bash", "echo before-timeout; sleep 30", "", "", 5*time.Second)
	elapsed = time.Since(start)
	if err != nil {
		t.Fatalf("unexpected error on timeout: %v", err)
	}
	if rc != 124 || !strings.Contains(out, "[TIMEOUT") {
		t.Fatalf("expected rc=124 TIMEOUT, got rc=%d out=%q", rc, out)
	}
	if elapsed > 9*time.Second {
		t.Fatalf("timeout took too long (%s); process group kill may have failed", elapsed)
	}
}

func TestPingNotBlockedWhenExecSlotsFull(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix sleep test")
	}
	broker := relay.NewBroker()
	relaySrv := httptest.NewServer(relay.NewServer(broker, "tok").Handler())
	defer relaySrv.Close()

	masterKey, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	nodeKey, err := crypto.DeriveQueueKey(masterKey, "busy-node")
	if err != nil {
		t.Fatal(err)
	}

	w, err := New(Config{
		RelayURL:     relaySrv.URL,
		IngressToken: "tok",
		NodeName:     "busy-node",
		Queues:       map[string]string{"busy-node": hex.EncodeToString(nodeKey)},
		DefaultShell: "bash",
		Concurrency:  1,
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = w.Run(ctx) }()

	rc := client.NewRelayClient(relaySrv.URL, "tok")

	// Occupy the single exec slot with a 7s command.
	slowDone := make(chan error, 1)
	go func() {
		_, err := rc.RoundTrip(ctx, nodeKey, "busy-node", "cli", "exec", protocol.ExecRequest{
			Cmd:     "sleep 7 && echo slow-done",
			Timeout: 15,
		}, 60, 20*time.Second)
		slowDone <- err
	}()

	time.Sleep(500 * time.Millisecond)

	// Ping must succeed immediately even though all exec slots are full.
	pingStart := time.Now()
	reply, err := rc.RoundTrip(ctx, nodeKey, "busy-node", "cli", "ping", map[string]any{}, 60, 3*time.Second)
	if err != nil {
		t.Fatalf("ping failed while exec slot full: %v", err)
	}
	if time.Since(pingStart) > 2*time.Second {
		t.Fatalf("ping was delayed (%s) by busy exec slot", time.Since(pingStart))
	}
	var pr protocol.PingResponse
	if err := json.Unmarshal(reply.Body, &pr); err != nil || !pr.OK {
		t.Fatalf("unexpected ping reply: %+v err=%v", pr, err)
	}

	// Second exec while slot is busy should fail fast with 429 instead of deadlocking.
	busyReply, err := rc.RoundTrip(ctx, nodeKey, "busy-node", "cli", "exec", protocol.ExecRequest{
		Cmd: "echo should-be-busy",
	}, 60, 10*time.Second)
	if err != nil {
		t.Fatalf("second exec roundtrip failed: %v", err)
	}
	var er protocol.ExecResponse
	_ = json.Unmarshal(busyReply.Body, &er)
	if er.OK || er.ExitCode != 429 || !strings.Contains(er.Error, "worker busy") {
		t.Fatalf("expected 429 worker busy, got: %+v", er)
	}

	if err := <-slowDone; err != nil {
		t.Fatalf("slow exec failed: %v", err)
	}
}

func TestWorkerInstantFailoverToSecondaryRelay(t *testing.T) {
	primaryBroker := relay.NewBroker()
	primarySrv := httptest.NewServer(relay.NewServer(primaryBroker, "tok").Handler())

	secondaryBroker := relay.NewBroker()
	secondarySrv := httptest.NewServer(relay.NewServer(secondaryBroker, "tok").Handler())
	defer secondarySrv.Close()

	masterKey, _ := crypto.GenerateKey()
	nodeKey, _ := crypto.DeriveQueueKey(masterKey, "failover-node")

	defaultShell := "bash"
	if runtime.GOOS == "windows" {
		defaultShell = "powershell"
	}

	w, err := New(Config{
		RelayURLs:        []string{primarySrv.URL, secondarySrv.URL},
		FailThreshold:    2,
		ProbeIntervalSec: 60,
		IngressToken:     "tok",
		NodeName:         "failover-node",
		Queues:           map[string]string{"failover-node": hex.EncodeToString(nodeKey)},
		DefaultShell:     defaultShell,
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = w.Run(ctx) }()

	// 1. Ping via primary works
	rcPrimary := client.NewRelayClient(primarySrv.URL, "tok")
	reply, err := rcPrimary.RoundTrip(ctx, nodeKey, "failover-node", "cli", "ping", map[string]any{}, 60, 5*time.Second)
	if err != nil {
		t.Fatalf("primary ping failed: %v", err)
	}
	var pr protocol.PingResponse
	_ = json.Unmarshal(reply.Body, &pr)
	if !pr.OK || pr.Node != "failover-node" {
		t.Fatalf("unexpected primary ping: %+v", pr)
	}

	// 2. Kill primary -> worker immediately switches to secondary and answers ping there!
	primarySrv.Close()
	rcSecondary := client.NewRelayClient(secondarySrv.URL, "tok")
	reply, err = rcSecondary.RoundTrip(ctx, nodeKey, "failover-node", "cli", "ping", map[string]any{}, 60, 5*time.Second)
	if err != nil {
		t.Fatalf("secondary failover ping failed: %v", err)
	}
	pr = protocol.PingResponse{}
	_ = json.Unmarshal(reply.Body, &pr)
	if !pr.OK || pr.Node != "failover-node" {
		t.Fatalf("unexpected secondary ping: %+v", pr)
	}
}

func TestBatchRoundTripStopOnErrorAndQuota(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix shell batch test")
	}
	broker := relay.NewBroker()
	relaySrv := httptest.NewServer(relay.NewServer(broker, "tok").Handler())
	defer relaySrv.Close()

	masterKey, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	nodeKey, err := crypto.DeriveQueueKey(masterKey, "batch-node")
	if err != nil {
		t.Fatal(err)
	}

	w, err := New(Config{
		RelayURL:     relaySrv.URL,
		IngressToken: "tok",
		NodeName:     "batch-node",
		Queues:       map[string]string{"batch-node": hex.EncodeToString(nodeKey)},
		DefaultShell: "bash",
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = w.Run(ctx) }()

	rc := client.NewRelayClient(relaySrv.URL, "tok")

	// 1. Continue on error + per-step output quota isolation.
	reply, err := rc.RoundTrip(ctx, nodeKey, "batch-node", "cli", "batch", protocol.BatchRequest{
		StopOnError: false,
		MaxBytes:    1024,
		Steps: []protocol.BatchStep{
			{Name: "noisy", Cmd: "python3 -c 'print(\"A\"*3000)' || printf '%03000d\n' 0"},
			{Name: "fail", Cmd: "echo boom && exit 7"},
			{Name: "after", Cmd: "echo still-alive"},
		},
	}, 60, 20*time.Second)
	if err != nil {
		t.Fatalf("batch continue-on-error roundtrip failed: %v", err)
	}
	var br protocol.BatchResponse
	if err := json.Unmarshal(reply.Body, &br); err != nil {
		t.Fatal(err)
	}
	if br.OK || br.StoppedEarly || len(br.Results) != 3 {
		t.Fatalf("unexpected batch response summary: ok=%v stopped=%v len=%d", br.OK, br.StoppedEarly, len(br.Results))
	}
	if !br.Results[0].OK || !br.Results[0].Truncated {
		t.Fatalf("expected step 0 ok+truncated, got: %+v", br.Results[0])
	}
	if br.Results[1].OK || br.Results[1].ExitCode != 7 || !strings.Contains(br.Results[1].Output, "boom") {
		t.Fatalf("expected step 1 exit=7 boom, got: %+v", br.Results[1])
	}
	if !br.Results[2].OK || br.Results[2].Truncated || !strings.Contains(br.Results[2].Output, "still-alive") {
		t.Fatalf("expected step 2 ok+intact still-alive, got: %+v", br.Results[2])
	}

	// 2. Stop on error aborts remaining steps immediately.
	reply, err = rc.RoundTrip(ctx, nodeKey, "batch-node", "cli", "batch", protocol.BatchRequest{
		StopOnError: true,
		Steps: []protocol.BatchStep{
			{Name: "s1", Cmd: "echo first"},
			{Name: "s2", Cmd: "echo fail-here && exit 3"},
			{Name: "s3", Cmd: "echo should-not-run"},
		},
	}, 60, 20*time.Second)
	if err != nil {
		t.Fatalf("batch stop-on-error roundtrip failed: %v", err)
	}
	var br2 protocol.BatchResponse
	if err := json.Unmarshal(reply.Body, &br2); err != nil {
		t.Fatal(err)
	}
	if br2.OK || !br2.StoppedEarly || len(br2.Results) != 2 {
		t.Fatalf("expected stopped_early with 2 results, got: %+v", br2)
	}
	if br2.Results[1].ExitCode != 3 {
		t.Fatalf("expected step 1 exit=3, got: %+v", br2.Results[1])
	}
}
