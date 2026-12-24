package worker

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nieyuanhong/mb/internal/client"
	"github.com/nieyuanhong/mb/internal/crypto"
	"github.com/nieyuanhong/mb/internal/protocol"
	"github.com/nieyuanhong/mb/internal/version"
)

const (
	busyWaitTimeout          = 5 * time.Second
	defaultConcurrency       = 8
	defaultMaxMemPct         = 90.0
	defaultMinAvailMemMB     = 512
	defaultMaxPidsPct        = 60.0
	maxBatchSteps            = 32
	defaultBatchStepMaxBytes = 16 * 1024  // 16 KiB per step default
	minBatchStepMaxBytes     = 512        // floor when explicit per-step cap is given
	maxBatchTotalOutputBytes = 256 * 1024 // 256 KiB total output budget (fits safely in 512 KiB relay envelope)
)

// Config defines a node worker that polls one or more queues on the blind relay.
type Config struct {
	RelayURL           string            `json:"relay_url,omitempty"`         // legacy single relay URL (kept for compatibility)
	RelayURLs          []string          `json:"relay_urls,omitempty"`        // ordered primary -> secondary relay URLs
	FailThreshold      int               `json:"fail_threshold,omitempty"`    // consecutive primary failures before switching default (default 2)
	ProbeIntervalSec   int               `json:"probe_interval_sec,omitempty"` // seconds between primary recovery probes when on secondary (default 60)
	IngressToken       string            `json:"ingress_token"`
	NodeName           string            `json:"node_name"`
	Queues             map[string]string `json:"queues"`               // queueName -> 64-hex derived key (or group key)
	DefaultShell       string            `json:"default_shell"`        // git-bash, powershell, bash
	AvailableShells    []string          `json:"available_shells"`     // allowlist of shells
	GitBashExe         string            `json:"git_bash_exe"`         // Windows git-bash path
	DefaultCwd         string            `json:"default_cwd"`          // default working dir
	FileAllowedRoots   []string          `json:"file_allowed_roots,omitempty"` // optional allowlist of roots for file_put/file_get
	LocalHTTPAllowlist map[string]string `json:"local_http_allowlist"` // e.g. {"app-api": "http://127.0.0.1:8080"}
	AllowedFrom        []string          `json:"allowed_from"`         // optional sender ID allowlist (empty = any key holder)
	Concurrency        int               `json:"concurrency"`          // max parallel normal/heavy tasks (default 8)
	EnableTestConsumer bool              `json:"enable_test_consumer,omitempty"` // opt-in decoupled test script consumer (default false)
	MaxMemPct          float64           `json:"max_mem_pct,omitempty"`          // reject normal/heavy tasks when host memory usage >= pct (default 90, <0 disables)
	MinAvailMemMB      int64             `json:"min_avail_mem_mb,omitempty"`     // reject normal/heavy tasks when host available memory < MB (default 512, <0 disables)
	MaxPidsPct         float64           `json:"max_pids_pct,omitempty"`         // reject normal/heavy tasks when cgroup PID usage >= pct (default 60, <0 disables)
	RescueBallast      int               `json:"rescue_ballast,omitempty"`       // optional sacrificial PID slots (Linux, max 16) releasable with zero forks
	UpdateRepo         string            `json:"update_repo,omitempty"`          // GitHub repo for self-update (default nieyuanhong/mb)
	GHToken            string            `json:"gh_token,omitempty"`             // optional GitHub token for private release downloads
	ConfigPath         string            `json:"-"`                              // runtime config path (populated by main)
	LogPath            string            `json:"-"`                              // runtime log path (populated by main)
}

type Worker struct {
	cfg             Config
	keys            map[string][]byte
	queueNames      []string
	relays          []*client.RelayClient
	failThreshold   int
	probeInterval   time.Duration
	replay          *crypto.ReplayGuard
	startedAt       time.Time
	localHTTP       *http.Client
	sem             chan struct{}
	lightSem        chan struct{}
	dispatch        chan struct{}
	activeTasks     atomic.Int32
	resourceSampler func() ResourceSnapshot
	putMu           sync.Mutex
	stagedPuts      map[string]*stagedPut
	testMu          sync.Mutex
	activeTests     map[string]context.CancelFunc
	activeLogs      map[string]*cappedBuffer
	recentTests     map[string]protocol.TestJobSummary
	guardProcRoot   string
	ballastMu       sync.Mutex
	ballastProcs    []*ballastProc
}

func New(cfg Config) (*Worker, error) {
	var rawURLs []string
	for _, u := range cfg.RelayURLs {
		u = strings.TrimRight(strings.TrimSpace(u), "/")
		if u != "" {
			rawURLs = append(rawURLs, u)
		}
	}
	if u := strings.TrimRight(strings.TrimSpace(cfg.RelayURL), "/"); u != "" {
		if !slices.Contains(rawURLs, u) {
			rawURLs = append(rawURLs, u)
		}
	}
	if len(rawURLs) == 0 {
		return nil, fmt.Errorf("relay_url or relay_urls is required")
	}
	if strings.TrimSpace(cfg.NodeName) == "" {
		return nil, fmt.Errorf("node_name is required")
	}
	if len(cfg.Queues) == 0 {
		return nil, fmt.Errorf("at least one queue key must be configured in queues")
	}
	keys := make(map[string][]byte, len(cfg.Queues))
	names := make([]string, 0, len(cfg.Queues))
	for q, hexKey := range cfg.Queues {
		k, err := crypto.ParseKeyHex(strings.TrimSpace(hexKey))
		if err != nil {
			return nil, fmt.Errorf("queue %q: %w", q, err)
		}
		keys[q] = k
		names = append(names, q)
	}
	slices.Sort(names)

	if cfg.DefaultShell == "" {
		if runtime.GOOS == "windows" {
			cfg.DefaultShell = "git-bash"
		} else {
			cfg.DefaultShell = "bash"
		}
	}
	if len(cfg.AvailableShells) == 0 {
		if runtime.GOOS == "windows" {
			cfg.AvailableShells = []string{"git-bash", "powershell", "wsl"}
		} else {
			cfg.AvailableShells = []string{"bash", "sh"}
		}
	}
	conc := cfg.Concurrency
	if conc <= 0 {
		conc = defaultConcurrency
	}
	cfg.Concurrency = conc
	if cfg.MaxMemPct == 0 {
		cfg.MaxMemPct = defaultMaxMemPct
	}
	if cfg.MinAvailMemMB == 0 {
		cfg.MinAvailMemMB = defaultMinAvailMemMB
	}
	if cfg.MaxPidsPct == 0 {
		cfg.MaxPidsPct = defaultMaxPidsPct
	}
	lightCap := max(32, conc*4)
	dispatchCap := max(64, conc*8)

	ft := cfg.FailThreshold
	if ft <= 0 {
		ft = 2
	}
	probeSec := cfg.ProbeIntervalSec
	if probeSec <= 0 {
		probeSec = 60
	}

	relays := make([]*client.RelayClient, 0, len(rawURLs))
	for _, u := range rawURLs {
		relays = append(relays, client.NewRelayClient(u, cfg.IngressToken))
	}
	cfg.RelayURLs = rawURLs
	cfg.RelayURL = rawURLs[0]

	return &Worker{
		cfg:             cfg,
		keys:            keys,
		queueNames:      names,
		relays:          relays,
		failThreshold:   ft,
		probeInterval:   time.Duration(probeSec) * time.Second,
		replay:          crypto.NewReplayGuard(10000),
		startedAt:       time.Now(),
		localHTTP:       &http.Client{Timeout: 45 * time.Second},
		sem:             make(chan struct{}, conc),
		lightSem:        make(chan struct{}, lightCap),
		dispatch:        make(chan struct{}, dispatchCap),
		resourceSampler: sampleSystemResources,
		activeTests:     make(map[string]context.CancelFunc),
		activeLogs:      make(map[string]*cappedBuffer),
		recentTests:     make(map[string]protocol.TestJobSummary),
	}, nil
}

// Run continuously long-polls the active relay with instant failover to secondary relay(s)
// and periodic recovery probes back to primary.
// Polling never blocks on heavy execution slots so heartbeats and ping replies stay live.
func (w *Worker) Run(ctx context.Context) error {
	log.Printf("[mb-worker] node=%s listening on queues=%v relays=%v concurrency=%d test_consumer=%v max_mem_pct=%.0f min_avail_mb=%d",
		w.cfg.NodeName, w.queueNames, w.cfg.RelayURLs, w.cfg.Concurrency, w.cfg.EnableTestConsumer, w.cfg.MaxMemPct, w.cfg.MinAvailMemMB)
	backoff := time.Second
	activeIdx := 0
	tryIdx := 0
	roundFails := 0
	primaryFails := 0
	var nextPrimaryProbe time.Time

	w.startBallast(ctx)
	defer w.releaseBallast()

	var wg sync.WaitGroup
	defer wg.Wait()

	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}

		// Periodically probe primary when sticky-failed-over to secondary
		if activeIdx > 0 && len(w.relays) > 1 && !nextPrimaryProbe.IsZero() && time.Now().After(nextPrimaryProbe) {
			if err := w.relays[0].ProbeHealth(ctx, 1500*time.Millisecond); err == nil {
				log.Printf("[mb-worker] primary relay %s recovered -> switching back", w.relays[0].BaseURL)
				activeIdx = 0
				tryIdx = 0
				primaryFails = 0
				roundFails = 0
				nextPrimaryProbe = time.Time{}
			} else {
				nextPrimaryProbe = time.Now().Add(w.probeInterval)
			}
		}

		srcRelay := w.relays[tryIdx]
		env, err := srcRelay.Poll(ctx, w.queueNames, 20)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			roundFails++
			if tryIdx == 0 {
				primaryFails++
			}
			if len(w.relays) > 1 && roundFails < len(w.relays) {
				nextIdx := (tryIdx + 1) % len(w.relays)
				log.Printf("[mb-worker] relay %s poll error: %v -> immediately trying %s", srcRelay.BaseURL, err, w.relays[nextIdx].BaseURL)
				tryIdx = nextIdx
				continue
			}

			log.Printf("[mb-worker] poll error on %s: %v (retrying in %s)", srcRelay.BaseURL, err, backoff)
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(backoff):
			}
			if backoff < 15*time.Second {
				backoff *= 2
			}
			roundFails = 0
			tryIdx = activeIdx
			continue
		}

		backoff = time.Second
		roundFails = 0
		if tryIdx == 0 {
			primaryFails = 0
			activeIdx = 0
			nextPrimaryProbe = time.Time{}
		} else if tryIdx != activeIdx {
			if activeIdx == 0 && primaryFails >= w.failThreshold {
				activeIdx = tryIdx
				nextPrimaryProbe = time.Now().Add(w.probeInterval)
				log.Printf("[mb-worker] primary failed %d times -> switched default relay to %s (probe every %s)", primaryFails, srcRelay.BaseURL, w.probeInterval)
			} else if activeIdx > 0 {
				activeIdx = tryIdx
				log.Printf("[mb-worker] switched fallback relay to %s", srcRelay.BaseURL)
			} else {
				// First primary glitch: served via secondary this cycle, try primary again next cycle
				tryIdx = activeIdx
			}
		}

		if env == nil {
			continue
		}

		select {
		case w.dispatch <- struct{}{}:
			wg.Add(1)
			go func(r *client.RelayClient, e *protocol.Envelope) {
				defer wg.Done()
				defer func() { <-w.dispatch }()
				w.handleEnvelope(ctx, r, e)
			}(srcRelay, env)
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func normalizeWeight(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "light":
		return "light"
	case "heavy":
		return "heavy"
	default:
		return "normal"
	}
}

func extractWeight(raw json.RawMessage) string {
	if len(raw) == 0 {
		return "normal"
	}
	var probe struct {
		Weight string `json:"weight"`
	}
	_ = json.Unmarshal(raw, &probe)
	return normalizeWeight(probe.Weight)
}

func (w *Worker) sampleResources() ResourceSnapshot {
	if w.resourceSampler != nil {
		return w.resourceSampler()
	}
	return sampleSystemResources()
}

func (w *Worker) checkResourcePressure() string {
	snap := w.sampleResources()
	if snap.Valid {
		if w.cfg.MaxMemPct > 0 && snap.MemUsedPct >= w.cfg.MaxMemPct {
			return fmt.Sprintf("worker busy: host memory pressure (used %.1f%% >= limit %.1f%%, avail %dMB)", snap.MemUsedPct, w.cfg.MaxMemPct, snap.MemAvailMB)
		}
		if w.cfg.MinAvailMemMB > 0 && snap.MemAvailMB < w.cfg.MinAvailMemMB {
			return fmt.Sprintf("worker busy: low host available memory (%dMB < min %dMB, used %.1f%%)", snap.MemAvailMB, w.cfg.MinAvailMemMB, snap.MemUsedPct)
		}
	}
	if snap.PidsValid && w.cfg.MaxPidsPct > 0 && snap.PidsUsedPct >= w.cfg.MaxPidsPct {
		return fmt.Sprintf("worker busy: cgroup PID pressure (used %d/%d = %.1f%% >= limit %.1f%%)", snap.PidsCurrent, snap.PidsMax, snap.PidsUsedPct, w.cfg.MaxPidsPct)
	}
	return ""
}

// acquireSlot implements tiered concurrency & real-time host resource admission control:
//   - "light" tasks take the fast-lane semaphore and bypass heavy slot limits & memory watermarks.
//   - "normal" and "heavy" tasks check host memory watermarks first, then acquire the main execution semaphore.
func (w *Worker) acquireSlot(ctx context.Context, weight string) (func(), string) {
	weight = normalizeWeight(weight)
	if weight == "light" {
		if w.lightSem == nil {
			w.activeTasks.Add(1)
			return func() { w.activeTasks.Add(-1) }, ""
		}
		select {
		case w.lightSem <- struct{}{}:
			w.activeTasks.Add(1)
			return func() {
				w.activeTasks.Add(-1)
				<-w.lightSem
			}, ""
		default:
		}
		timer := time.NewTimer(busyWaitTimeout)
		defer timer.Stop()
		select {
		case w.lightSem <- struct{}{}:
			w.activeTasks.Add(1)
			return func() {
				w.activeTasks.Add(-1)
				<-w.lightSem
			}, ""
		case <-timer.C:
			return nil, fmt.Sprintf("worker busy: all %d fast-lane slots in use", cap(w.lightSem))
		case <-ctx.Done():
			return nil, "worker shutting down"
		}
	}

	if msg := w.checkResourcePressure(); msg != "" {
		return nil, msg
	}

	if w.sem == nil {
		w.activeTasks.Add(1)
		return func() { w.activeTasks.Add(-1) }, ""
	}
	select {
	case w.sem <- struct{}{}:
		w.activeTasks.Add(1)
		return func() {
			w.activeTasks.Add(-1)
			<-w.sem
		}, ""
	default:
	}
	timer := time.NewTimer(busyWaitTimeout)
	defer timer.Stop()
	select {
	case w.sem <- struct{}{}:
		w.activeTasks.Add(1)
		return func() {
			w.activeTasks.Add(-1)
			<-w.sem
		}, ""
	case <-timer.C:
		return nil, fmt.Sprintf("worker busy: all %d execution slots in use", cap(w.sem))
	case <-ctx.Done():
		return nil, "worker shutting down"
	}
}

func (w *Worker) handleEnvelope(ctx context.Context, srcRelay *client.RelayClient, env *protocol.Envelope) {
	key, ok := w.keys[env.To]
	if !ok {
		log.Printf("[mb-worker] ignoring envelope for unconfigured queue %q", env.To)
		return
	}

	msg, err := crypto.Open(key, env.To, env, w.replay, time.Now())
	if err != nil {
		log.Printf("[mb-worker] rejected envelope on queue %q: %v", env.To, err)
		return
	}

	if len(w.cfg.AllowedFrom) > 0 && !slices.Contains(w.cfg.AllowedFrom, msg.From) {
		log.Printf("[mb-worker] rejected unauthorized sender %q (id=%s)", msg.From, msg.ID)
		return
	}

	log.Printf("[mb-worker] accepted id=%s queue=%s from=%s kind=%s", msg.ID, env.To, msg.From, msg.Kind)

	var replyBody any
	var postReply func()
	switch msg.Kind {
	case "ping":
		// Always bypass execution slots so liveness & resource checks never starve.
		replyBody = w.handlePing()
	case "guard":
		// Zero-fork in-process rescue control plane: always bypass execution slots and resource gates.
		replyBody, postReply = w.handleGuard(msg.Body)
	case "test_status":
		// Fast-lane control plane: always bypass execution slots.
		replyBody = w.handleTestStatus(msg.Body)
	case "test_cancel":
		// Fast-lane control plane: always bypass execution slots so running tests can be interrupted immediately.
		replyBody = w.handleTestCancel(msg.Body)
	case "test_run":
		if !w.cfg.EnableTestConsumer {
			replyBody = w.handleTestRun(ctx, msg.Body)
		} else if release, busyMsg := w.acquireSlot(ctx, extractWeight(msg.Body)); busyMsg != "" {
			var probe struct {
				JobID    string `json:"job_id"`
				Filename string `json:"filename"`
				SHA256   string `json:"sha256"`
			}
			_ = json.Unmarshal(msg.Body, &probe)
			replyBody = protocol.TestRunResponse{
				OK:       false,
				JobID:    probe.JobID,
				Node:     w.cfg.NodeName,
				Filename: probe.Filename,
				SHA256:   probe.SHA256,
				Status:   "busy",
				ExitCode: 429,
				Error:    busyMsg,
			}
		} else {
			defer release()
			replyBody = w.handleTestRun(ctx, msg.Body)
		}
	case "exec":
		if release, busyMsg := w.acquireSlot(ctx, extractWeight(msg.Body)); busyMsg != "" {
			replyBody = protocol.ExecResponse{
				OK:       false,
				Node:     w.cfg.NodeName,
				ExitCode: 429,
				Error:    busyMsg,
			}
		} else {
			defer release()
			replyBody = w.handleExec(ctx, msg.Body)
		}
	case "batch":
		if release, busyMsg := w.acquireSlot(ctx, extractWeight(msg.Body)); busyMsg != "" {
			replyBody = protocol.BatchResponse{
				OK:    false,
				Node:  w.cfg.NodeName,
				Error: busyMsg,
			}
		} else {
			defer release()
			replyBody = w.handleBatch(ctx, msg.Body)
		}
	case "http_local":
		if release, busyMsg := w.acquireSlot(ctx, "normal"); busyMsg != "" {
			replyBody = protocol.HTTPLocalResponse{
				OK:         false,
				Node:       w.cfg.NodeName,
				StatusCode: 429,
				Error:      busyMsg,
			}
		} else {
			defer release()
			replyBody = w.handleHTTPLocal(ctx, msg.Body)
		}
	case "file_put":
		if release, busyMsg := w.acquireSlot(ctx, "normal"); busyMsg != "" {
			replyBody = protocol.FilePutResponse{
				OK:    false,
				Node:  w.cfg.NodeName,
				Error: busyMsg,
			}
		} else {
			defer release()
			replyBody = w.handleFilePut(msg.Body)
		}
	case "file_get":
		if release, busyMsg := w.acquireSlot(ctx, "normal"); busyMsg != "" {
			replyBody = protocol.FileGetResponse{
				OK:    false,
				Node:  w.cfg.NodeName,
				Error: busyMsg,
			}
		} else {
			defer release()
			replyBody = w.handleFileGet(msg.Body)
		}
	case "upgrade":
		if release, busyMsg := w.acquireSlot(ctx, "normal"); busyMsg != "" {
			replyBody = protocol.UpgradeResponse{
				OK:    false,
				Node:  w.cfg.NodeName,
				Error: busyMsg,
			}
		} else {
			defer release()
			replyBody, postReply = w.handleUpgrade(ctx, msg.Body)
		}
	default:
		replyBody = map[string]any{"ok": false, "node": w.cfg.NodeName, "error": "unsupported kind: " + msg.Kind}
	}

	if msg.ReplyTo == "" || msg.ReplyKey == "" {
		return
	}
	replyKey, err := base64.StdEncoding.DecodeString(msg.ReplyKey)
	if err != nil || len(replyKey) != crypto.KeySize {
		log.Printf("[mb-worker] invalid reply_key for id=%s", msg.ID)
		return
	}
	if err := w.sendReply(ctx, srcRelay, msg.ReplyTo, replyKey, replyBody); err != nil {
		log.Printf("[mb-worker] failed to send reply for id=%s to %s: %v", msg.ID, msg.ReplyTo, err)
	}
	if postReply != nil {
		postReply()
	}
}

func (w *Worker) sendReply(ctx context.Context, dstRelay *client.RelayClient, replyTo string, replyKey []byte, body any) error {
	rawBody, err := json.Marshal(body)
	if err != nil {
		return err
	}
	id, err := crypto.RandomHex(12)
	if err != nil {
		return err
	}
	now := time.Now()
	replyMsg := &protocol.Message{
		ID:   id,
		TS:   now.Unix(),
		Exp:  now.Add(120 * time.Second).Unix(),
		From: w.cfg.NodeName,
		Kind: "reply",
		Body: rawBody,
	}
	env, err := crypto.Seal(replyKey, replyTo, 120, replyMsg)
	if err != nil {
		return err
	}
	return dstRelay.Send(ctx, env)
}

func (w *Worker) handlePing() protocol.PingResponse {
	hn, _ := os.Hostname()
	snap := w.sampleResources()
	resp := protocol.PingResponse{
		OK:                 true,
		Node:               w.cfg.NodeName,
		Version:            version.String(),
		Hostname:           hn,
		OS:                 runtime.GOOS,
		Arch:               runtime.GOARCH,
		DefaultShell:       w.cfg.DefaultShell,
		AvailableShells:    w.cfg.AvailableShells,
		DefaultCwd:         w.cfg.DefaultCwd,
		Queues:             w.queueNames,
		UptimeSec:          int64(time.Since(w.startedAt).Seconds()),
		Concurrency:        w.cfg.Concurrency,
		ActiveTasks:        int(w.activeTasks.Load()),
		EnableTestConsumer: w.cfg.EnableTestConsumer,
	}
	if snap.Valid {
		resp.MemUsedPct = float64(int(snap.MemUsedPct*10+0.5)) / 10.0
		resp.MemAvailMB = snap.MemAvailMB
		resp.Load1 = float64(int(snap.Load1*100+0.5)) / 100.0
	}
	if snap.PidsValid {
		resp.PidsCurrent = snap.PidsCurrent
		resp.PidsMax = snap.PidsMax
		resp.PidsUsedPct = float64(int(snap.PidsUsedPct*10+0.5)) / 10.0
	}
	return resp
}

func (w *Worker) handleExec(ctx context.Context, raw json.RawMessage) protocol.ExecResponse {
	start := time.Now()
	var req protocol.ExecRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return protocol.ExecResponse{OK: false, Node: w.cfg.NodeName, ExitCode: 1, Error: "invalid exec request: " + err.Error()}
	}
	shell := strings.TrimSpace(req.Shell)
	if shell == "" {
		shell = w.cfg.DefaultShell
	}
	if len(w.cfg.AvailableShells) > 0 && !slices.Contains(w.cfg.AvailableShells, shell) {
		return protocol.ExecResponse{
			OK:       false,
			Node:     w.cfg.NodeName,
			Shell:    shell,
			ExitCode: 400,
			Error:    fmt.Sprintf("shell %q not allowed; allowed=%v", shell, w.cfg.AvailableShells),
		}
	}
	cwd := strings.TrimSpace(req.Cwd)
	if cwd == "" {
		cwd = w.cfg.DefaultCwd
	}
	timeout := 90 * time.Second
	if req.Timeout > 0 {
		timeout = time.Duration(req.Timeout) * time.Second
	}

	rc, out, err := RunShell(ctx, shell, req.Cmd, cwd, w.cfg.GitBashExe, timeout)
	resp := protocol.ExecResponse{
		OK:         err == nil && rc == 0,
		Node:       w.cfg.NodeName,
		Shell:      shell,
		Cwd:        cwd,
		ExitCode:   rc,
		Output:     out,
		DurationMs: time.Since(start).Milliseconds(),
	}
	if err != nil {
		resp.Error = err.Error()
	}
	return resp
}

func (w *Worker) handleBatch(ctx context.Context, raw json.RawMessage) protocol.BatchResponse {
	start := time.Now()
	var req protocol.BatchRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return protocol.BatchResponse{OK: false, Node: w.cfg.NodeName, Error: "invalid batch request: " + err.Error()}
	}
	if len(req.Steps) == 0 {
		return protocol.BatchResponse{OK: false, Node: w.cfg.NodeName, Error: "batch requires at least one step"}
	}
	if len(req.Steps) > maxBatchSteps {
		return protocol.BatchResponse{OK: false, Node: w.cfg.NodeName, Error: fmt.Sprintf("too many steps (%d > max %d)", len(req.Steps), maxBatchSteps)}
	}

	batchTimeout := 180 * time.Second
	if req.Timeout > 0 {
		batchTimeout = time.Duration(req.Timeout) * time.Second
		if batchTimeout < 10*time.Second {
			batchTimeout = 10 * time.Second
		}
		if batchTimeout > 600*time.Second {
			batchTimeout = 600 * time.Second
		}
	}
	batchCtx, cancel := context.WithTimeout(ctx, batchTimeout)
	defer cancel()

	defaultCap := defaultBatchStepMaxBytes
	if req.MaxBytes > 0 {
		defaultCap = req.MaxBytes
	}

	results := make([]protocol.BatchStepResult, 0, len(req.Steps))
	remainingBudget := maxBatchTotalOutputBytes
	allOK := true
	stoppedEarly := false

	for i, step := range req.Steps {
		stepName := strings.TrimSpace(step.Name)
		if stepName == "" {
			stepName = fmt.Sprintf("step-%d", i+1)
		}
		if batchCtx.Err() != nil {
			allOK = false
			stoppedEarly = true
			results = append(results, protocol.BatchStepResult{
				Index:    i,
				Name:     stepName,
				OK:       false,
				ExitCode: 124,
				Error:    "batch timeout exceeded",
			})
			break
		}

		shell := strings.TrimSpace(step.Shell)
		if shell == "" {
			shell = strings.TrimSpace(req.Shell)
		}
		if shell == "" {
			shell = w.cfg.DefaultShell
		}
		cwd := strings.TrimSpace(step.Cwd)
		if cwd == "" {
			cwd = strings.TrimSpace(req.Cwd)
		}
		if cwd == "" {
			cwd = w.cfg.DefaultCwd
		}

		if len(w.cfg.AvailableShells) > 0 && !slices.Contains(w.cfg.AvailableShells, shell) {
			allOK = false
			results = append(results, protocol.BatchStepResult{
				Index:    i,
				Name:     stepName,
				Shell:    shell,
				Cwd:      cwd,
				OK:       false,
				ExitCode: 400,
				Error:    fmt.Sprintf("shell %q not allowed; allowed=%v", shell, w.cfg.AvailableShells),
			})
			if req.StopOnError {
				stoppedEarly = true
				break
			}
			continue
		}

		stepTimeout := 60 * time.Second
		if step.Timeout > 0 {
			stepTimeout = time.Duration(step.Timeout) * time.Second
		}
		if deadline, ok := batchCtx.Deadline(); ok {
			if rem := time.Until(deadline); rem > 0 && rem < stepTimeout {
				stepTimeout = rem
			}
		}

		stepCap := defaultCap
		if step.MaxBytes > 0 {
			stepCap = step.MaxBytes
		}
		if stepCap < minBatchStepMaxBytes {
			stepCap = minBatchStepMaxBytes
		}
		if stepCap > MaxOutputBytes {
			stepCap = MaxOutputBytes
		}

		stepStart := time.Now()
		effectiveCap := stepCap
		budgetExhausted := false
		if remainingBudget <= 0 {
			budgetExhausted = true
			effectiveCap = minBatchStepMaxBytes
		} else if effectiveCap > remainingBudget {
			effectiveCap = remainingBudget
		}

		rc, out, truncated, err := RunShellLimited(batchCtx, shell, step.Cmd, cwd, w.cfg.GitBashExe, stepTimeout, effectiveCap)
		if budgetExhausted && out != "" {
			out = "[batch output budget exhausted]"
			truncated = true
		} else {
			remainingBudget -= len(out)
			if remainingBudget < 0 {
				remainingBudget = 0
			}
		}

		stepOK := err == nil && rc == 0
		res := protocol.BatchStepResult{
			Index:      i,
			Name:       stepName,
			Shell:      shell,
			Cwd:        cwd,
			OK:         stepOK,
			ExitCode:   rc,
			Output:     out,
			Truncated:  truncated,
			DurationMs: time.Since(stepStart).Milliseconds(),
		}
		if err != nil {
			res.Error = err.Error()
		}
		results = append(results, res)

		if !stepOK {
			allOK = false
			if req.StopOnError {
				stoppedEarly = true
				break
			}
		}
	}

	return protocol.BatchResponse{
		OK:           allOK,
		Node:         w.cfg.NodeName,
		StoppedEarly: stoppedEarly,
		Results:      results,
		DurationMs:   time.Since(start).Milliseconds(),
	}
}

func (w *Worker) handleHTTPLocal(ctx context.Context, raw json.RawMessage) protocol.HTTPLocalResponse {
	start := time.Now()
	var req protocol.HTTPLocalRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return protocol.HTTPLocalResponse{OK: false, Node: w.cfg.NodeName, Error: "invalid http_local request: " + err.Error()}
	}
	base, ok := w.cfg.LocalHTTPAllowlist[req.Service]
	if !ok || strings.TrimSpace(base) == "" {
		return protocol.HTTPLocalResponse{OK: false, Node: w.cfg.NodeName, StatusCode: 403, Error: "service not in local_http_allowlist: " + req.Service}
	}
	path := req.Path
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = http.MethodGet
	}
	timeout := 45 * time.Second
	if req.Timeout > 0 && req.Timeout <= 300 {
		timeout = time.Duration(req.Timeout) * time.Second
	}
	callCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	targetURL := strings.TrimRight(base, "/") + path
	httpReq, err := http.NewRequestWithContext(callCtx, method, targetURL, bytes.NewBufferString(req.Body))
	if err != nil {
		return protocol.HTTPLocalResponse{OK: false, Node: w.cfg.NodeName, Error: err.Error()}
	}
	for k, v := range req.Headers {
		httpReq.Header.Set(k, v)
	}
	if req.Body != "" && httpReq.Header.Get("Content-Type") == "" {
		httpReq.Header.Set("Content-Type", "application/json; charset=utf-8")
	}

	httpResp, err := w.localHTTP.Do(httpReq)
	if err != nil {
		return protocol.HTTPLocalResponse{OK: false, Node: w.cfg.NodeName, StatusCode: 502, Error: err.Error(), DurationMs: time.Since(start).Milliseconds()}
	}
	defer httpResp.Body.Close()

	bodyBytes, _ := io.ReadAll(io.LimitReader(httpResp.Body, MaxOutputBytes))
	return protocol.HTTPLocalResponse{
		OK:         httpResp.StatusCode >= 200 && httpResp.StatusCode < 400,
		Node:       w.cfg.NodeName,
		StatusCode: httpResp.StatusCode,
		Body:       string(bodyBytes),
		DurationMs: time.Since(start).Milliseconds(),
	}
}
