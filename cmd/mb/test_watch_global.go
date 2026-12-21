package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/nieyuanhong/mb/internal/preset"
	"github.com/nieyuanhong/mb/internal/protocol"
	"github.com/nieyuanhong/mb/internal/version"
)

const (
	watchRegistryFilename    = "watch-registry.json"
	globalWatchStateFilename = "watch-state.json"
	globalWatchLogFilename   = "watch.log"
	maxGlobalWatchParallel   = 8
)

// WatchRegistry stores registered project root directories watched by the global daemon.
type WatchRegistry struct {
	Projects []string `json:"projects"`
}

// GlobalWatchedProject summarizes one project actively monitored by the global watcher.
type GlobalWatchedProject struct {
	RootDir      string `json:"root_dir"`
	Pool         string `json:"pool"`
	Dir          string `json:"dir"`
	TestDir      string `json:"test_dir"`
	LocalDir     string `json:"local_dir,omitempty"`
	LocalTestDir string `json:"local_test_dir,omitempty"`
}

// GlobalWatchState is persisted atomically to ~/.config/mb/watch-state.json,
// unifying daemon liveness, registered projects, and active in-flight jobs in one file.
type GlobalWatchState struct {
	PID             int                           `json:"pid"`
	Version         string                        `json:"version,omitempty"`
	ReportFormat    string                        `json:"report_format,omitempty"`
	Mode            string                        `json:"mode"`
	ScanMs          int                           `json:"scan_ms"`
	StartedAtUnixMs int64                         `json:"started_at_unix_ms,omitempty"`
	HeartbeatUnixMs int64                         `json:"heartbeat_unix_ms"`
	Draining        bool                          `json:"draining,omitempty"`
	Projects        []GlobalWatchedProject        `json:"projects"`
	Active          map[string]TestWatchActiveJob `json:"active"`
}

func resolveWatchConfigDir() (string, error) {
	return preset.ResolveConfigDir("")
}

func watchRegistryPath(cfgDir string) string {
	return filepath.Join(cfgDir, watchRegistryFilename)
}

func globalWatchStatePath(cfgDir string) string {
	return filepath.Join(cfgDir, globalWatchStateFilename)
}

func loadWatchRegistry(cfgDir string) ([]string, error) {
	raw, err := os.ReadFile(watchRegistryPath(cfgDir))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var reg WatchRegistry
	if err := json.Unmarshal(raw, &reg); err != nil {
		return nil, err
	}
	seen := make(map[string]struct{}, len(reg.Projects))
	out := make([]string, 0, len(reg.Projects))
	for _, p := range reg.Projects {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		clean := filepath.Clean(p)
		if _, ok := seen[clean]; !ok {
			seen[clean] = struct{}{}
			out = append(out, clean)
		}
	}
	sort.Strings(out)
	return out, nil
}

func saveWatchRegistryAtomic(cfgDir string, projects []string) error {
	if err := os.MkdirAll(cfgDir, 0755); err != nil {
		return err
	}
	seen := make(map[string]struct{}, len(projects))
	cleanList := make([]string, 0, len(projects))
	for _, p := range projects {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		c := filepath.Clean(p)
		if _, ok := seen[c]; !ok {
			seen[c] = struct{}{}
			cleanList = append(cleanList, c)
		}
	}
	sort.Strings(cleanList)
	raw, err := json.MarshalIndent(WatchRegistry{Projects: cleanList}, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	p := watchRegistryPath(cfgDir)
	tmp := fmt.Sprintf("%s.%d.tmp", p, os.Getpid())
	if err := os.WriteFile(tmp, raw, 0644); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

func registerWatchProject(cfgDir, rootDir string) (string, error) {
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return "", err
	}
	absRoot = filepath.Clean(absRoot)
	existing, err := loadWatchRegistry(cfgDir)
	if err != nil {
		existing = nil
	}
	if !slices.Contains(existing, absRoot) {
		existing = append(existing, absRoot)
		if err := saveWatchRegistryAtomic(cfgDir, existing); err != nil {
			return "", err
		}
	}
	return watchRegistryPath(cfgDir), nil
}

func readGlobalWatchState(cfgDir string) (*GlobalWatchState, error) {
	raw, err := os.ReadFile(globalWatchStatePath(cfgDir))
	if err != nil {
		return nil, err
	}
	var st GlobalWatchState
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, err
	}
	if st.Active == nil {
		st.Active = map[string]TestWatchActiveJob{}
	}
	return &st, nil
}

func isGlobalWatchStateFresh(st *GlobalWatchState, nowMs int64) bool {
	if st == nil || st.HeartbeatUnixMs <= 0 {
		return false
	}
	return nowMs-st.HeartbeatUnixMs < watchFreshnessWindowMs
}

func isGlobalWatchingDir(st *GlobalWatchState, testDir string) bool {
	if st == nil {
		return false
	}
	target := filepath.Clean(testDir)
	if abs, err := filepath.Abs(target); err == nil {
		target = filepath.Clean(abs)
	}
	matchDir := func(d string) bool {
		if d == "" {
			return false
		}
		cand := filepath.Clean(d)
		if abs, err := filepath.Abs(cand); err == nil {
			cand = filepath.Clean(abs)
		}
		return cand == target
	}
	for _, p := range st.Projects {
		if matchDir(p.TestDir) || matchDir(p.LocalTestDir) {
			return true
		}
	}
	return false
}

func isAnyWatcherFreshForDir(cfgDir, testDir string, nowMs int64) bool {
	if ws, err := readWatchState(testDir); err == nil && isWatchStateFresh(ws, nowMs) {
		return true
	}
	if cfgDir != "" {
		if gst, err := readGlobalWatchState(cfgDir); err == nil && isGlobalWatchStateFresh(gst, nowMs) && isGlobalWatchingDir(gst, testDir) {
			return true
		}
	}
	return false
}

func writeGlobalWatchStateAtomic(cfgDir string, st GlobalWatchState) error {
	if err := os.MkdirAll(cfgDir, 0755); err != nil {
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
	p := globalWatchStatePath(cfgDir)
	tmp := fmt.Sprintf("%s.%d.tmp", p, os.Getpid())
	if err := os.WriteFile(tmp, raw, 0644); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

func cleanupOwnGlobalWatchState(cfgDir string) {
	st, err := readGlobalWatchState(cfgDir)
	if err == nil && st.PID == os.Getpid() {
		_ = os.Remove(globalWatchStatePath(cfgDir))
	}
}

type watchedChannel struct {
	pool       string
	relDir     string
	testDir    string
	effTimeout int
	effWeight  string
	keyPrefix  string
	dispatchFn testDispatchFunc
	seen       map[string]fileStabilityEntry
	completed  map[string]bool
	retries    map[string]retryRecord
}

type watchedProjectRuntime struct {
	rootDir        string
	bindingPath    string
	bindingModUnix int64
	binding        TestBinding
	primary        *watchedChannel
	companion      *watchedChannel // optional parallel local channel (tests/local) for remote-bound projects
}

type globalDispatchFactory func(rootDir string, b TestBinding, effTimeout int) (testDispatchFunc, error)

type globalTestWatcher struct {
	cfgDir          string
	scanMs          int
	heartbeatMs     int
	timeoutOverride int
	weightOverride  string
	idleTimeout     time.Duration
	dispatchFactory globalDispatchFactory

	regModUnix int64
	regLoaded  bool
	projects   map[string]*watchedProjectRuntime

	startedAtUnixMs int64
	binWatcher      *binaryChangeWatcher
	reloadCh        <-chan os.Signal

	mu         sync.Mutex
	draining   bool
	active     map[string]TestWatchActiveJob
	lastActive time.Time
	sem        chan struct{}
	wg         sync.WaitGroup
}

func (gw *globalTestWatcher) syncRegistry() {
	regPath := watchRegistryPath(gw.cfgDir)
	st, err := os.Stat(regPath)
	regChanged := !gw.regLoaded
	if err == nil {
		mod := st.ModTime().UnixNano()
		if mod != gw.regModUnix {
			regChanged = true
			gw.regModUnix = mod
		}
	} else if os.IsNotExist(err) {
		if gw.regModUnix != 0 {
			regChanged = true
			gw.regModUnix = 0
		}
	}

	if regChanged {
		gw.regLoaded = true
		roots, _ := loadWatchRegistry(gw.cfgDir)
		desired := make(map[string]struct{}, len(roots))
		validRoots := make([]string, 0, len(roots))
		pruned := false

		for _, root := range roots {
			bindingPath := filepath.Join(root, defaultTestBindingFile)
			if _, sErr := os.Stat(bindingPath); sErr != nil {
				pruned = true
				continue
			}
			desired[root] = struct{}{}
			validRoots = append(validRoots, root)
			gw.mu.Lock()
			_, exists := gw.projects[root]
			gw.mu.Unlock()
			if !exists {
				if rt, ok := gw.loadProjectRuntime(root, bindingPath); ok {
					gw.mu.Lock()
					gw.projects[root] = rt
					gw.mu.Unlock()
				}
			}
		}
		gw.mu.Lock()
		for root := range gw.projects {
			if _, ok := desired[root]; !ok {
				delete(gw.projects, root)
			}
		}
		gw.mu.Unlock()
		if pruned {
			_ = saveWatchRegistryAtomic(gw.cfgDir, validRoots)
			if st2, err2 := os.Stat(regPath); err2 == nil {
				gw.regModUnix = st2.ModTime().UnixNano()
			}
		}
	}

	// Check for updated .mb-test-binding.json in active projects (e.g. re-bound pool or dir).
	gw.mu.Lock()
	snap := make([]*watchedProjectRuntime, 0, len(gw.projects))
	for _, rt := range gw.projects {
		snap = append(snap, rt)
	}
	gw.mu.Unlock()
	for _, rt := range snap {
		bst, err := os.Stat(rt.bindingPath)
		if err != nil {
			gw.mu.Lock()
			delete(gw.projects, rt.rootDir)
			gw.mu.Unlock()
			continue
		}
		mod := bst.ModTime().UnixNano()
		if mod != rt.bindingModUnix {
			if updated, ok := gw.loadProjectRuntime(rt.rootDir, rt.bindingPath); ok {
				gw.mu.Lock()
				gw.projects[rt.rootDir] = updated
				gw.mu.Unlock()
			}
		}
	}
}

func (gw *globalTestWatcher) loadProjectRuntime(rootDir, bindingPath string) (*watchedProjectRuntime, bool) {
	b, _, _, err := loadTestBinding(bindingPath)
	if err != nil {
		return nil, false
	}
	effTimeout := b.DefaultTimeout
	if gw.timeoutOverride > 0 {
		effTimeout = gw.timeoutOverride
	}
	effTimeout = clampTestTimeout(b.Pool, effTimeout)

	effWeight := b.DefaultWeight
	if strings.TrimSpace(gw.weightOverride) != "" {
		effWeight = strings.TrimSpace(gw.weightOverride)
	}
	fn, err := gw.dispatchFactory(rootDir, b, effTimeout)
	if err != nil {
		return nil, false
	}
	var mod int64
	if st, sErr := os.Stat(bindingPath); sErr == nil {
		mod = st.ModTime().UnixNano()
	}
	testDir := resolveTestDir(rootDir, b.Dir)
	repoBase := filepath.Base(rootDir)

	primary := &watchedChannel{
		pool:       b.Pool,
		relDir:     b.Dir,
		testDir:    testDir,
		effTimeout: effTimeout,
		effWeight:  effWeight,
		keyPrefix:  repoBase + "/",
		dispatchFn: fn,
		seen:       make(map[string]fileStabilityEntry),
		completed:  make(map[string]bool),
		retries:    make(map[string]retryRecord),
	}

	var companion *watchedChannel
	if localRel, localAbs := resolveCompanionLocalDir(rootDir, testDir, b.Pool, b.LocalDir); localAbs != "" {
		localTimeout := clampTestTimeout("local", gw.timeoutOverride)
		companion = &watchedChannel{
			pool:       "local",
			relDir:     localRel,
			testDir:    localAbs,
			effTimeout: localTimeout,
			effWeight:  effWeight,
			keyPrefix:  repoBase + "/local/",
			dispatchFn: func(ctx context.Context, req protocol.TestRunRequest, logPath string) protocol.TestRunResponse {
				return runLocalTestScriptStream(ctx, rootDir, req, logPath)
			},
			seen:      make(map[string]fileStabilityEntry),
			completed: make(map[string]bool),
			retries:   make(map[string]retryRecord),
		}
	}

	return &watchedProjectRuntime{
		rootDir:        rootDir,
		bindingPath:    bindingPath,
		bindingModUnix: mod,
		binding:        b,
		primary:        primary,
		companion:      companion,
	}, true
}

func (gw *globalTestWatcher) snapshotState() GlobalWatchState {
	gw.mu.Lock()
	defer gw.mu.Unlock()
	activeCopy := make(map[string]TestWatchActiveJob, len(gw.active))
	for k, v := range gw.active {
		activeCopy[k] = v
	}
	projs := make([]GlobalWatchedProject, 0, len(gw.projects))
	for _, rt := range gw.projects {
		item := GlobalWatchedProject{
			RootDir: rt.rootDir,
			Pool:    rt.primary.pool,
			Dir:     rt.primary.relDir,
			TestDir: rt.primary.testDir,
		}
		if rt.companion != nil {
			item.LocalDir = rt.companion.relDir
			item.LocalTestDir = rt.companion.testDir
		}
		projs = append(projs, item)
	}
	sort.Slice(projs, func(i, j int) bool { return projs[i].RootDir < projs[j].RootDir })
	return GlobalWatchState{
		PID:             os.Getpid(),
		Version:         version.Version,
		ReportFormat:    watchReportFormatNotice,
		Mode:            "global",
		ScanMs:          gw.scanMs,
		StartedAtUnixMs: gw.startedAtUnixMs,
		HeartbeatUnixMs: time.Now().UnixMilli(),
		Draining:        gw.draining,
		Projects:        projs,
		Active:          activeCopy,
	}
}

func (gw *globalTestWatcher) flushState() {
	_ = writeGlobalWatchStateAtomic(gw.cfgDir, gw.snapshotState())
}

func (gw *globalTestWatcher) scanOnce(ctx context.Context) {
	gw.syncRegistry()
	gw.mu.Lock()
	rts := make([]*watchedProjectRuntime, 0, len(gw.projects))
	for _, rt := range gw.projects {
		rts = append(rts, rt)
	}
	gw.mu.Unlock()
	for _, rt := range rts {
		gw.scanChannel(ctx, rt.primary)
		if rt.companion != nil {
			gw.scanChannel(ctx, rt.companion)
		}
	}
}

func (gw *globalTestWatcher) scanChannel(ctx context.Context, ch *watchedChannel) {
	entries, err := os.ReadDir(ch.testDir)
	if err != nil {
		return
	}
	present := make(map[string]struct{}, len(entries))
	reportsDir := filepath.Join(ch.testDir, testReportsSubdir)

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

		prev, ok := ch.seen[name]
		modUnix := info.ModTime().UnixNano()
		if !ok || prev.size != info.Size() || prev.modUnix != modUnix {
			ch.seen[name] = fileStabilityEntry{size: info.Size(), modUnix: modUnix, stable: false}
			continue
		}
		if !prev.stable {
			prev.stable = true
			ch.seen[name] = prev
		}

		fullPath := filepath.Join(ch.testDir, name)
		content, err := os.ReadFile(fullPath)
		if err != nil || len(content) == 0 {
			continue
		}
		sum := sha256.Sum256(content)
		shaHex := hex.EncodeToString(sum[:])
		jobID := computeTestJobID(name, shaHex)
		if _, _, ok := readCompletedReport(reportsDir, jobID, shaHex); ok {
			continue
		}
		reportPath := filepath.Join(reportsDir, jobID+".log")

		activeKey := ch.keyPrefix + jobID
		gw.mu.Lock()
		if _, running := gw.active[activeKey]; running || ch.completed[jobID] {
			gw.mu.Unlock()
			continue
		}
		if rr, hasRetry := ch.retries[jobID]; hasRetry {
			if rr.count >= maxTransientRetries || time.Now().Before(rr.nextTry) {
				gw.mu.Unlock()
				continue
			}
		}
		gw.active[activeKey] = TestWatchActiveJob{
			Filename:  name,
			SHA256:    shaHex,
			StartedAt: time.Now().Unix(),
		}
		gw.lastActive = time.Now()
		gw.mu.Unlock()

		gw.flushState()
		gw.wg.Add(1)
		go gw.runChannelJob(ctx, ch, activeKey, jobID, name, shaHex, content, reportPath)
	}

	for name := range ch.seen {
		if _, ok := present[name]; !ok {
			delete(ch.seen, name)
		}
	}
}

func (gw *globalTestWatcher) runChannelJob(ctx context.Context, ch *watchedChannel, activeKey, jobID, filename, shaHex string, content []byte, reportPath string) {
	defer gw.wg.Done()
	select {
	case gw.sem <- struct{}{}:
		defer func() { <-gw.sem }()
	case <-ctx.Done():
		gw.mu.Lock()
		delete(gw.active, activeKey)
		gw.mu.Unlock()
		gw.flushState()
		return
	}

	req := protocol.TestRunRequest{
		JobID:      jobID,
		Filename:   filename,
		ContentB64: base64.StdEncoding.EncodeToString(content),
		SHA256:     shaHex,
		Timeout:    ch.effTimeout,
		Weight:     ch.effWeight,
	}
	resp := ch.dispatchFn(ctx, req, reportPath)
	if resp.JobID == "" {
		resp.JobID = jobID
	}
	if resp.SHA256 == "" {
		resp.SHA256 = shaHex
	}
	if resp.Filename == "" {
		resp.Filename = filename
	}

	gw.mu.Lock()
	if resp.Status == "busy" || resp.Status == "error" {
		rr := ch.retries[jobID]
		rr.count++
		rr.nextTry = time.Now().Add(transientRetryCooldown)
		ch.retries[jobID] = rr
		if rr.count >= maxTransientRetries && !hasCompletedLogFile(reportPath, jobID, shaHex) {
			_ = writeLogReportAtomic(reportPath, ch.pool, resp)
		}
	} else {
		delete(ch.retries, jobID)
		if !hasCompletedLogFile(reportPath, jobID, shaHex) {
			_ = writeLogReportAtomic(reportPath, ch.pool, resp)
		}
		ch.completed[jobID] = true
	}
	delete(gw.active, activeKey)
	gw.lastActive = time.Now()
	gw.mu.Unlock()

	gw.flushState()
}

func (gw *globalTestWatcher) activeCount() int {
	gw.mu.Lock()
	defer gw.mu.Unlock()
	return len(gw.active)
}

func (gw *globalTestWatcher) beginDrain(reason string) bool {
	gw.mu.Lock()
	already := gw.draining
	gw.draining = true
	active := len(gw.active)
	gw.mu.Unlock()
	if !already {
		fmt.Fprintf(os.Stderr, "[mb test watch global] pid=%d reload requested (%s); draining active=%d\n",
			os.Getpid(), reason, active)
		gw.flushState()
	}
	return active == 0
}

func (gw *globalTestWatcher) isDraining() bool {
	gw.mu.Lock()
	defer gw.mu.Unlock()
	return gw.draining
}

func (gw *globalTestWatcher) Run(ctx context.Context) (shouldReload bool) {
	gw.startedAtUnixMs = time.Now().UnixMilli()
	gw.lastActive = time.Now()
	gw.syncRegistry()
	gw.flushState()
	defer func() {
		gw.wg.Wait()
		if !shouldReload {
			cleanupOwnGlobalWatchState(gw.cfgDir)
		}
	}()

	scanTicker := time.NewTicker(time.Duration(gw.scanMs) * time.Millisecond)
	defer scanTicker.Stop()
	hbTicker := time.NewTicker(time.Duration(gw.heartbeatMs) * time.Millisecond)
	defer hbTicker.Stop()

	gw.scanOnce(ctx)

	for {
		select {
		case <-ctx.Done():
			return false
		case <-gw.reloadCh:
			if gw.beginDrain("SIGHUP") {
				return true
			}
		case <-scanTicker.C:
			if gw.isDraining() {
				if gw.activeCount() == 0 {
					return true
				}
				continue
			}
			gw.scanOnce(ctx)
		case <-hbTicker.C:
			if !gw.isDraining() && gw.binWatcher != nil && gw.binWatcher.Check() {
				if gw.beginDrain("binary_updated") {
					return true
				}
			}
			gw.flushState()
			if gw.isDraining() {
				if gw.activeCount() == 0 {
					return true
				}
				continue
			}
			if gw.idleTimeout > 0 {
				gw.mu.Lock()
				idle := len(gw.active) == 0 && time.Since(gw.lastActive) >= gw.idleTimeout
				gw.mu.Unlock()
				if idle {
					return false
				}
			}
		}
	}
}
