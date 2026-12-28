package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nieyuanhong/mb/internal/protocol"
)

const (
	defaultTestBindingFile = ".mb-test-binding.json"
	defaultTestDir         = "tests/rightnow"
	testReportsSubdir      = ".reports"
	maxTestSyncParallel    = 4
)

var (
	supportedTestExts = []string{".py", ".ps1", ".cmd", ".sh"}
	nonSafeJobIDChars = regexp.MustCompile(`[^A-Za-z0-9._-]+`)
)

// TestBinding persists the one-time project-to-pool binding so the LLM never
// specifies target devices when dropping scripts into tests/rightnow/.
type TestBinding struct {
	Pool           string            `json:"pool"`
	Dir            string            `json:"dir"`
	LocalDir       string            `json:"local_dir,omitempty"`
	Channels       map[string]string `json:"channels,omitempty"`
	DefaultTimeout int               `json:"default_timeout,omitempty"`
	DefaultWeight  string            `json:"default_weight,omitempty"`
	BoundAt        string            `json:"bound_at,omitempty"`
}

type localTestScript struct {
	JobID      string
	Filename   string
	Path       string
	SHA256     string
	Content    []byte
	ReportPath string
	HasReport  bool
	Running    bool
	Report     *protocol.TestRunResponse
}

func testUsage() {
	fmt.Fprintf(os.Stderr, `mb test - Decoupled Producer-Consumer Temporary Test Channel

Usage:
  mb test bind   -pool <queue|local> [-dir tests/rightnow] [-add-channel <node|dir=pool>] [-remove-channel <dir|pool>] [-timeout 60] [-weight normal] [-no-ping]
                 Bind current project to a default pool and optional extra device channels (writes .mb-test-binding.json)
  mb test watch  [-daemon] [-status] [-restart] [-single] [-scan-ms 150] [-timeout 60] [-weight normal] [-idle 15m]
                 Global single-daemon watcher for all bound projects (auto-registered via bind), or -single for current project only
  mb test wait   [-timeout 60] [-weight normal] [-force] [-json]
                 Idempotently reconcile tests/rightnow/ -> bound pool and write .reports/<job_id>.log (never pass script filenames)
  mb test status [-job <id>] [-local-only] [-json]
                 Inspect local test scripts/reports plus live remote jobs on the bound pool
  mb test cancel <job_id> [-json]
                 Send a fast-lane cancellation signal to interrupt a running test job immediately

Workflow:
  1. Bind once per project:    mb test bind -pool pool:windows-sandbox
  2. Drop test script(s):      write tests/rightnow/check_foo.py (or .ps1 / .cmd / .sh)
  3. Wait for report(s):       mb test wait
  4. Read incremental report:  cat tests/rightnow/.reports/<job_id>.log (legacy .json also supported)
`)
}

func cmdTest(args []string) {
	if len(args) < 1 {
		testUsage()
		os.Exit(2)
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "bind":
		cmdTestBind(rest)
	case "watch":
		cmdTestWatch(rest)
	case "wait", "sync", "run":
		cmdTestWait(rest)
	case "status":
		cmdTestStatus(rest)
	case "cancel":
		cmdTestCancel(rest)
	case "-h", "--help", "help":
		testUsage()
	default:
		fmt.Fprintf(os.Stderr, "unknown mb test subcommand: %s\n", sub)
		testUsage()
		os.Exit(2)
	}
}

func findBindingFile(explicit string) (string, string, error) {
	if strings.TrimSpace(explicit) != "" {
		abs, err := filepath.Abs(explicit)
		if err != nil {
			return "", "", err
		}
		if _, err := os.Stat(abs); err != nil {
			return "", "", err
		}
		return abs, filepath.Dir(abs), nil
	}
	cwd, err := os.Getwd()
	if err != nil {
		return "", "", err
	}
	dir := cwd
	for {
		cand := filepath.Join(dir, defaultTestBindingFile)
		if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			return cand, dir, nil
		}
		if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
			break
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return "", "", fmt.Errorf("missing %s in current project; ask the user which pool to bind and run: mb test bind -pool <queue>", defaultTestBindingFile)
}

func loadTestBinding(explicit string) (TestBinding, string, string, error) {
	path, rootDir, err := findBindingFile(explicit)
	if err != nil {
		return TestBinding{}, "", "", err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return TestBinding{}, "", "", fmt.Errorf("read %s: %w", path, err)
	}
	var b TestBinding
	if err := json.Unmarshal(raw, &b); err != nil {
		return TestBinding{}, "", "", fmt.Errorf("parse %s: %w", path, err)
	}
	b.Pool = strings.TrimSpace(b.Pool)
	if b.Pool == "" {
		return TestBinding{}, "", "", fmt.Errorf("invalid %s: empty pool; re-run mb test bind -pool <queue>", path)
	}
	if strings.TrimSpace(b.Dir) == "" {
		b.Dir = defaultTestDir
	}
	if b.DefaultTimeout <= 0 {
		b.DefaultTimeout = clampTestTimeout(b.Pool, 0)
	}
	if strings.TrimSpace(b.DefaultWeight) == "" {
		b.DefaultWeight = "normal"
	}
	return b, rootDir, path, nil
}

func resolveTestDir(rootDir, configuredDir string) string {
	if filepath.IsAbs(configuredDir) {
		return configuredDir
	}
	return filepath.Join(rootDir, configuredDir)
}

const (
	maxTestStemLen     = 180
	preserveStemSuffix = 16
)

func computeTestStem(filename string) string {
	base := strings.TrimSuffix(filename, filepath.Ext(filename))
	stem := nonSafeJobIDChars.ReplaceAllString(base, "-")
	stem = strings.Trim(stem, "-._")
	if stem == "" {
		stem = "test"
	}
	if len(stem) > maxTestStemLen {
		headLen := maxTestStemLen - preserveStemSuffix - 2
		stem = stem[:headLen] + "--" + stem[len(stem)-preserveStemSuffix:]
	}
	return stem
}

// latestLogSymlinkPath returns the canonical .reports/<stem>.log symlink path
// shared by both symlink creation and paired TTL GC.
func latestLogSymlinkPath(reportsDir, filename string) string {
	return filepath.Join(reportsDir, computeTestStem(filename)+".log")
}

func computeTestJobID(filename, shaHex string) string {
	stem := computeTestStem(filename)
	short := shaHex
	if len(short) > 8 {
		short = short[:8]
	}
	return stem + "-" + short
}

func scanLocalTestScripts(testDir string) ([]localTestScript, error) {
	entries, err := os.ReadDir(testDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	reportsDir := filepath.Join(testDir, testReportsSubdir)
	var scripts []localTestScript
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		name := ent.Name()
		if strings.HasPrefix(name, ".") {
			continue
		}
		ext := strings.ToLower(filepath.Ext(name))
		if !slices.Contains(supportedTestExts, ext) {
			continue
		}
		fullPath := filepath.Join(testDir, name)
		content, err := os.ReadFile(fullPath)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", fullPath, err)
		}
		sum := sha256.Sum256(content)
		shaHex := hex.EncodeToString(sum[:])
		jobID := computeTestJobID(name, shaHex)
		repPath, rep, hasRep := readCompletedReport(reportsDir, jobID, shaHex)

		item := localTestScript{
			JobID:      jobID,
			Filename:   name,
			Path:       fullPath,
			SHA256:     shaHex,
			Content:    content,
			ReportPath: repPath,
			HasReport:  hasRep,
			Report:     rep,
		}
		if !hasRep && hasInProgressLog(reportsDir, jobID) {
			item.Running = true
		}
		scripts = append(scripts, item)
	}
	return scripts, nil
}

func writeReportAtomic(reportPath string, resp protocol.TestRunResponse) error {
	if err := os.MkdirAll(filepath.Dir(reportPath), 0755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(resp, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	tmp := reportPath + ".tmp"
	if err := os.WriteFile(tmp, raw, 0644); err != nil {
		return err
	}
	return os.Rename(tmp, reportPath)
}

func parseChannelSpec(spec string) (string, string, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return "", "", fmt.Errorf("empty channel spec")
	}
	if idx := strings.Index(spec, "="); idx > 0 {
		dir := filepath.ToSlash(filepath.Clean(strings.TrimSpace(spec[:idx])))
		pool := strings.TrimSpace(spec[idx+1:])
		if dir == "" || dir == "." || pool == "" {
			return "", "", fmt.Errorf("invalid channel spec %q (expected dir=pool)", spec)
		}
		return dir, pool, nil
	}
	// Bare device/pool name (e.g. "plyfs-lab" or "pool:windows-sandbox") -> "tests/<name>".
	label := strings.TrimPrefix(spec, "pool:")
	label = nonSafeJobIDChars.ReplaceAllString(label, "-")
	label = strings.Trim(label, "-.")
	if label == "" {
		return "", "", fmt.Errorf("invalid channel name %q", spec)
	}
	return "tests/" + label, spec, nil
}

func cmdTestBind(args []string) {
	fs := flag.NewFlagSet("test bind", flag.ExitOnError)
	pool := fs.String("pool", "", "Target consumer pool or node queue (e.g. pool:windows-sandbox)")
	dir := fs.String("dir", defaultTestDir, "Project-local temporary test script directory")
	addChannel := fs.String("add-channel", "", "Add an extra device channel (<node> -> tests/<node>, or <dir>=<pool>)")
	removeChannel := fs.String("remove-channel", "", "Remove an extra device channel by dir or pool name")
	timeoutSec := fs.Int("timeout", 60, "Default per-script timeout seconds (1..120)")
	weight := fs.String("weight", "normal", "Default task weight (light|normal|heavy)")
	bindingFile := fs.String("file", defaultTestBindingFile, "Binding file path")
	noPing := fs.Bool("no-ping", false, "Skip live ping probe of the target pool")
	keyHex := fs.String("key", "", "Optional explicit 64-hex queue key")
	relayURL := fs.String("relay", "", "Override relay URL (single endpoint)")
	token := fs.String("token", "", "Override MB_INGRESS_TOKEN")
	_ = fs.Parse(args)

	var b TestBinding
	if existing, _, _, bErr := loadTestBinding(*bindingFile); bErr == nil {
		b = existing
	}

	targetPool := strings.TrimSpace(*pool)
	if targetPool == "" && strings.TrimSpace(*addChannel) == "" && strings.TrimSpace(*removeChannel) == "" {
		fatal(fmt.Errorf("usage: mb test bind -pool <queue> [-dir tests/rightnow] [-add-channel <node|dir=pool>]"))
	}
	if targetPool != "" {
		if *timeoutSec < 1 {
			*timeoutSec = 1
		}
		*timeoutSec = clampTestTimeout(targetPool, *timeoutSec)
		b.Pool = targetPool
		b.Dir = strings.TrimSpace(*dir)
		if b.Dir == "" {
			b.Dir = defaultTestDir
		}
		b.DefaultTimeout = *timeoutSec
		b.DefaultWeight = strings.TrimSpace(*weight)
		b.BoundAt = time.Now().UTC().Format(time.RFC3339)
	} else {
		if b.Pool == "" {
			fatal(fmt.Errorf("no existing %s found; specify -pool <queue> first", *bindingFile))
		}
		targetPool = b.Pool
	}

	if rm := strings.TrimSpace(*removeChannel); rm != "" && len(b.Channels) > 0 {
		rmClean := filepath.ToSlash(filepath.Clean(rm))
		for k, v := range b.Channels {
			if filepath.ToSlash(filepath.Clean(k)) == rmClean || strings.TrimSpace(v) == rm {
				delete(b.Channels, k)
			}
		}
		if len(b.Channels) == 0 {
			b.Channels = nil
		}
	}
	if add := strings.TrimSpace(*addChannel); add != "" {
		chDir, chPool, err := parseChannelSpec(add)
		if err != nil {
			fatal(err)
		}
		if b.Channels == nil {
			b.Channels = make(map[string]string)
		}
		b.Channels[chDir] = chPool
	}

	raw, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		fatal(err)
	}
	raw = append(raw, '\n')
	if err := os.WriteFile(*bindingFile, raw, 0644); err != nil {
		fatal(fmt.Errorf("write %s: %w", *bindingFile, err))
	}

	rootDir := filepath.Dir(*bindingFile)
	testDir := resolveTestDir(rootDir, b.Dir)
	if err := os.MkdirAll(filepath.Join(testDir, testReportsSubdir), 0755); err != nil {
		fatal(fmt.Errorf("create %s: %w", testDir, err))
	}
	for chDir := range b.Channels {
		absCh := resolveTestDir(rootDir, chDir)
		if err := os.MkdirAll(filepath.Join(absCh, testReportsSubdir), 0755); err != nil {
			fatal(fmt.Errorf("create %s: %w", absCh, err))
		}
	}

	out := map[string]any{
		"ok":           true,
		"binding_file": *bindingFile,
		"binding":      b,
		"test_dir":     b.Dir,
		"reports_dir":  filepath.Join(b.Dir, testReportsSubdir),
	}
	if cfgDir, cfgErr := resolveWatchConfigDir(); cfgErr == nil {
		if regPath, regErr := registerWatchProject(cfgDir, rootDir); regErr == nil {
			out["registered"] = true
			out["registry_file"] = regPath
		}
	}

	if isLocalTestPool(targetPool) {
		out["mode"] = "local"
	} else if !*noPing {
		key, err := resolveQueueKey(targetPool, *keyHex)
		if err != nil {
			out["probe_warning"] = err.Error()
		} else {
			sc := buildSmartClient(*relayURL, *token)
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			reply, route, err := sc.RoundTrip(ctx, key, targetPool, defaultSenderID(), "ping", map[string]any{}, 30, 15*time.Second)
			if err != nil {
				out["probe_warning"] = fmt.Sprintf("pool %q did not respond to ping: %v", targetPool, err)
			} else {
				var pr protocol.PingResponse
				_ = json.Unmarshal(reply.Body, &pr)
				out["probe"] = map[string]any{
					"route":                route,
					"node":                 pr.Node,
					"os":                   pr.OS,
					"version":              pr.Version,
					"enable_test_consumer": pr.EnableTestConsumer,
					"concurrency":          pr.Concurrency,
					"mem_used_pct":         pr.MemUsedPct,
					"mem_avail_mb":         pr.MemAvailMB,
				}
				if !pr.EnableTestConsumer {
					out["probe_warning"] = fmt.Sprintf("node %q responded but has enable_test_consumer=false; set \"enable_test_consumer\": true in worker.json to accept test scripts", pr.Node)
				}
			}
		}
	}

	printJSON(out)
}

func cmdTestWait(args []string) {
	fs := flag.NewFlagSet("test wait", flag.ExitOnError)
	bindingFile := fs.String("file", "", "Optional explicit binding file path")
	timeoutSec := fs.Int("timeout", 0, "Override per-script timeout seconds (1..120)")
	weight := fs.String("weight", "", "Override task weight (light|normal|heavy)")
	force := fs.Bool("force", false, "Re-run even if a matching report already exists")
	asJSON := fs.Bool("json", false, "Print full JSON output")
	keyHex := fs.String("key", "", "Optional explicit 64-hex queue key")
	relayURL := fs.String("relay", "", "Override relay URL (single endpoint)")
	token := fs.String("token", "", "Override MB_INGRESS_TOKEN")
	_ = fs.Parse(args)

	targetFilter := ""
	if fs.NArg() > 0 {
		targetFilter = strings.TrimSpace(fs.Arg(0))
	}

	b, rootDir, _, err := loadTestBinding(*bindingFile)
	if err != nil {
		fatal(err)
	}
	testDir := resolveTestDir(rootDir, b.Dir)
	scripts, err := scanLocalTestScripts(testDir)
	if err != nil {
		fatal(err)
	}

	var selected []localTestScript
	for _, s := range scripts {
		if targetFilter == "" || s.JobID == targetFilter || s.Filename == targetFilter {
			selected = append(selected, s)
		}
	}
	if len(selected) == 0 {
		if targetFilter != "" {
			fatal(fmt.Errorf("no test script matching %q in %s", targetFilter, b.Dir))
		}
		if *asJSON {
			printJSON(map[string]any{"ok": true, "pool": b.Pool, "dir": b.Dir, "results": []any{}})
		} else {
			fmt.Printf("No test scripts found in %s\n", b.Dir)
		}
		return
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

	var pendingIdx []int
	for i, s := range selected {
		if *force || !s.HasReport {
			pendingIdx = append(pendingIdx, i)
		}
	}

	reportsDir := filepath.Join(testDir, testReportsSubdir)

	// If a live watcher is active (_state.json heartbeat fresh) and not -force,
	// let the watcher finish in-flight jobs by waiting for .reports/<job_id>.log (or legacy .json).
	if len(pendingIdx) > 0 && !*force {
		cfgDir, _ := resolveWatchConfigDir()
		if isAnyWatcherFreshForDir(cfgDir, testDir, time.Now().UnixMilli()) {
			waitDeadline := time.Now().Add(time.Duration(effTimeout+25) * time.Second)
			for len(pendingIdx) > 0 && time.Now().Before(waitDeadline) {
				var stillPending []int
				for _, idx := range pendingIdx {
					s := selected[idx]
					if repPath, rep, ok := readCompletedReport(reportsDir, s.JobID, s.SHA256); ok {
						selected[idx].ReportPath = repPath
						selected[idx].Report = rep
						selected[idx].HasReport = true
						continue
					}
					stillPending = append(stillPending, idx)
				}
				pendingIdx = stillPending
				if len(pendingIdx) == 0 {
					break
				}
				// If watcher heartbeat went stale, fall back immediately to direct dispatch.
				if !isAnyWatcherFreshForDir(cfgDir, testDir, time.Now().UnixMilli()) {
					break
				}
				time.Sleep(50 * time.Millisecond)
			}
		}
	}

	if len(pendingIdx) > 0 {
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
		sem := make(chan struct{}, maxTestSyncParallel)
		var wg sync.WaitGroup
		var mu sync.Mutex

		for _, idx := range pendingIdx {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()

				s := selected[i]
				req := protocol.TestRunRequest{
					JobID:      s.JobID,
					Filename:   s.Filename,
					ContentB64: base64.StdEncoding.EncodeToString(s.Content),
					SHA256:     s.SHA256,
					Timeout:    effTimeout,
					Weight:     effWeight,
				}
				logPath := filepath.Join(reportsDir, s.JobID+".log")
				resp := dispatchFn(context.Background(), req, logPath)
				if resp.JobID == "" {
					resp.JobID = s.JobID
				}
				if resp.SHA256 == "" {
					resp.SHA256 = s.SHA256
				}
				if resp.Filename == "" {
					resp.Filename = s.Filename
				}
				// Persist report for terminal outcomes (skip caching transient busy/transport errors so retry works).
				if resp.Status != "busy" && resp.Status != "error" && !hasCompletedLogFile(logPath, s.JobID, s.SHA256) {
					_ = writeLogReportAtomic(logPath, b.Pool, resp)
				}
				mu.Lock()
				selected[i].ReportPath = logPath
				selected[i].Report = &resp
				selected[i].HasReport = true
				mu.Unlock()
			}(idx)
		}
		wg.Wait()
	}

	allOK := true
	results := make([]protocol.TestRunResponse, 0, len(selected))
	for _, s := range selected {
		if s.Report != nil {
			results = append(results, *s.Report)
			if !s.Report.OK {
				allOK = false
			}
		}
	}

	if *asJSON {
		printJSON(map[string]any{
			"ok":      allOK,
			"pool":    b.Pool,
			"dir":     b.Dir,
			"results": results,
		})
		if !allOK {
			os.Exit(1)
		}
		return
	}

	for _, s := range selected {
		r := s.Report
		if r == nil {
			continue
		}
		fmt.Printf("=== %s (%s) status=%s exit=%d node=%s duration=%dms ===\n",
			r.JobID, r.Filename, r.Status, r.ExitCode, r.Node, r.DurationMs)
		if r.Output != "" {
			fmt.Println(strings.TrimRight(r.Output, "\n"))
		}
		if r.Error != "" {
			fmt.Fprintln(os.Stderr, "ERROR:", r.Error)
		}
		relRep, err := filepath.Rel(rootDir, s.ReportPath)
		if err != nil {
			relRep = s.ReportPath
		}
		fmt.Printf("report: %s\n", filepath.ToSlash(relRep))
	}
	if !allOK {
		os.Exit(1)
	}
}

func cmdTestStatus(args []string) {
	fs := flag.NewFlagSet("test status", flag.ExitOnError)
	bindingFile := fs.String("file", "", "Optional explicit binding file path")
	jobID := fs.String("job", "", "Optional job_id filter")
	localOnly := fs.Bool("local-only", false, "Inspect local scripts/reports without querying remote pool")
	asJSON := fs.Bool("json", false, "Print raw JSON")
	keyHex := fs.String("key", "", "Optional explicit 64-hex queue key")
	relayURL := fs.String("relay", "", "Override relay URL (single endpoint)")
	token := fs.String("token", "", "Override MB_INGRESS_TOKEN")
	_ = fs.Parse(args)

	b, rootDir, _, err := loadTestBinding(*bindingFile)
	if err != nil {
		fatal(err)
	}
	testDir := resolveTestDir(rootDir, b.Dir)
	scripts, err := scanLocalTestScripts(testDir)
	if err != nil {
		fatal(err)
	}

	type localRow struct {
		JobID      string `json:"job_id"`
		Filename   string `json:"filename"`
		SHA256     string `json:"sha256"`
		State      string `json:"state"`
		ExitCode   int    `json:"exit_code,omitempty"`
		Node       string `json:"node,omitempty"`
		DurationMs int64  `json:"duration_ms,omitempty"`
		Report     string `json:"report,omitempty"`
	}
	var locals []localRow
	for _, s := range scripts {
		if *jobID != "" && s.JobID != *jobID {
			continue
		}
		row := localRow{
			JobID:    s.JobID,
			Filename: s.Filename,
			SHA256:   s.SHA256,
			State:    "pending",
		}
		if s.HasReport && s.Report != nil {
			row.State = s.Report.Status
			row.ExitCode = s.Report.ExitCode
			row.Node = s.Report.Node
			row.DurationMs = s.Report.DurationMs
			relRep, err := filepath.Rel(rootDir, s.ReportPath)
			if err != nil {
				relRep = s.ReportPath
			}
			row.Report = filepath.ToSlash(relRep)
		} else if s.Running {
			row.State = "running"
			relRep, err := filepath.Rel(rootDir, s.ReportPath)
			if err != nil {
				relRep = s.ReportPath
			}
			row.Report = filepath.ToSlash(relRep)
		}
		locals = append(locals, row)
	}

	var remoteResp *protocol.TestStatusResponse
	var remoteErr string
	localMode := isLocalTestPool(b.Pool)
	if !*localOnly && !localMode {
		key, err := resolveQueueKey(b.Pool, *keyHex)
		if err != nil {
			remoteErr = err.Error()
		} else {
			sc := buildSmartClient(*relayURL, *token)
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			reply, _, err := sc.RoundTrip(ctx, key, b.Pool, defaultSenderID(), "test_status", protocol.TestStatusRequest{JobID: *jobID}, 30, 12*time.Second)
			if err != nil {
				remoteErr = err.Error()
			} else {
				var tr protocol.TestStatusResponse
				if err := json.Unmarshal(reply.Body, &tr); err != nil {
					remoteErr = err.Error()
				} else {
					remoteResp = &tr
				}
			}
		}
	}

	out := map[string]any{
		"ok":    true,
		"pool":  b.Pool,
		"dir":   b.Dir,
		"local": locals,
	}
	if localMode {
		out["mode"] = "local"
	}
	if ws, wsErr := readWatchState(testDir); wsErr == nil && isWatchStateFresh(ws, time.Now().UnixMilli()) {
		out["watcher"] = ws
	} else if cfgDir, cfgErr := resolveWatchConfigDir(); cfgErr == nil {
		if gst, gErr := readGlobalWatchState(cfgDir); gErr == nil && isGlobalWatchStateFresh(gst, time.Now().UnixMilli()) {
			out["global_watcher"] = gst
		}
	}
	if remoteResp != nil {
		out["remote"] = remoteResp
	}
	if remoteErr != "" {
		out["remote_warning"] = remoteErr
	}

	if *asJSON {
		printJSON(out)
		return
	}

	fmt.Printf("Bound pool: %s  (dir: %s)\n", b.Pool, b.Dir)
	if len(locals) == 0 {
		fmt.Println("Local scripts: (none)")
	} else {
		fmt.Println("Local scripts:")
		for _, r := range locals {
			if r.State == "pending" {
				fmt.Printf("  - %-36s %-24s [pending]  (run: mb test wait %s)\n", r.JobID, r.Filename, r.JobID)
			} else if r.State == "running" {
				fmt.Printf("  - %-36s %-24s [running]  %s\n", r.JobID, r.Filename, r.Report)
			} else {
				fmt.Printf("  - %-36s %-24s [%s exit=%d node=%s %dms] %s\n", r.JobID, r.Filename, r.State, r.ExitCode, r.Node, r.DurationMs, r.Report)
			}
		}
	}
	if remoteResp != nil {
		fmt.Printf("Remote node=%s enable_test_consumer=%v jobs=%d\n", remoteResp.Node, remoteResp.EnableTestConsumer, len(remoteResp.Jobs))
		for _, j := range remoteResp.Jobs {
			fmt.Printf("  - %-36s [%s exit=%d %dms]\n", j.JobID, j.Status, j.ExitCode, j.DurationMs)
		}
	} else if remoteErr != "" {
		fmt.Fprintf(os.Stderr, "Remote query warning: %s\n", remoteErr)
	}
}

func cmdTestCancel(args []string) {
	fs := flag.NewFlagSet("test cancel", flag.ExitOnError)
	bindingFile := fs.String("file", "", "Optional explicit binding file path")
	asJSON := fs.Bool("json", false, "Print raw JSON")
	keyHex := fs.String("key", "", "Optional explicit 64-hex queue key")
	relayURL := fs.String("relay", "", "Override relay URL (single endpoint)")
	token := fs.String("token", "", "Override MB_INGRESS_TOKEN")
	_ = fs.Parse(args)

	if fs.NArg() < 1 || strings.TrimSpace(fs.Arg(0)) == "" {
		fatal(fmt.Errorf("usage: mb test cancel <job_id>"))
	}
	jobID := strings.TrimSpace(fs.Arg(0))

	b, _, _, err := loadTestBinding(*bindingFile)
	if err != nil {
		fatal(err)
	}
	if isLocalTestPool(b.Pool) {
		resp := protocol.TestCancelResponse{
			OK:        false,
			JobID:     jobID,
			Node:      "local",
			Cancelled: false,
			Message:   "local pool runs scripts ephemerally; cancel is only supported for remote worker pools",
		}
		if *asJSON {
			printJSON(resp)
		} else {
			fmt.Printf("node=%s job_id=%s cancelled=%v message=%s\n", resp.Node, resp.JobID, resp.Cancelled, resp.Message)
		}
		os.Exit(1)
	}
	key, err := resolveQueueKey(b.Pool, *keyHex)
	if err != nil {
		fatal(err)
	}
	sc := buildSmartClient(*relayURL, *token)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	reply, _, err := sc.RoundTrip(ctx, key, b.Pool, defaultSenderID(), "test_cancel", protocol.TestCancelRequest{JobID: jobID}, 30, 12*time.Second)
	if err != nil {
		fatal(err)
	}
	var resp protocol.TestCancelResponse
	if err := json.Unmarshal(reply.Body, &resp); err != nil {
		fatal(err)
	}
	if *asJSON {
		printJSON(resp)
	} else {
		fmt.Printf("node=%s job_id=%s cancelled=%v message=%s\n", resp.Node, resp.JobID, resp.Cancelled, resp.Message)
	}
	if !resp.OK {
		os.Exit(1)
	}
}
