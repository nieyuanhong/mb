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
	asyncHistoryFilename     = "async-history.jsonl"
	asyncHistoryMaxEntries   = 50
	maxGlobalWatchParallel   = 8
	maxGlobalAsyncParallel   = 4
	maxPidBackpressureRetry  = 12
)

// dirNotifyEvent carries an inotify directory wakeup and whether the event
// was a completed write/rename (IN_CLOSE_WRITE / IN_MOVED_TO) eligible for 0ms dispatch.
type dirNotifyEvent struct {
	Dir       string
	Immediate bool
}

// AsyncJobReceipt records the terminal state of a local # mb:async=true job in ~/.config/mb/async-history.jsonl.
type AsyncJobReceipt struct {
	JobID      string `json:"job_id"`
	Key        string `json:"key"`
	Filename   string `json:"filename"`
	OK         bool   `json:"ok"`
	Status     string `json:"status"`
	ExitCode   int    `json:"exit_code"`
	DurationMs int64  `json:"duration_ms"`
	Error      string `json:"error,omitempty"`
	ReportPath string `json:"report_path"`
	FinishedAt int64  `json:"finished_at"`
}

func appendAsyncHistory(cfgDir string, rec AsyncJobReceipt) {
	if cfgDir == "" {
		return
	}
	if err := os.MkdirAll(cfgDir, 0755); err != nil {
		return
	}
	line, err := json.Marshal(rec)
	if err != nil {
		return
	}
	p := filepath.Join(cfgDir, asyncHistoryFilename)
	var lines []string
	if raw, err := os.ReadFile(p); err == nil {
		for _, l := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
			if strings.TrimSpace(l) != "" {
				lines = append(lines, l)
			}
		}
	}
	lines = append(lines, string(line))
	if len(lines) > asyncHistoryMaxEntries {
		lines = lines[len(lines)-asyncHistoryMaxEntries:]
	}
	out := strings.Join(lines, "\n") + "\n"
	tmp := fmt.Sprintf("%s.%d.tmp", p, os.Getpid())
	if err := os.WriteFile(tmp, []byte(out), 0644); err != nil {
		return
	}
	_ = os.Rename(tmp, p)
}

// WatchRegistry stores registered project root directories watched by the global daemon.
type WatchRegistry struct {
	Projects []string `json:"projects"`
}

// GlobalWatchedChannel describes an additional per-device channel configured on a project.
type GlobalWatchedChannel struct {
	Pool    string `json:"pool"`
	Dir     string `json:"dir"`
	TestDir string `json:"test_dir"`
}

// GlobalWatchedProject summarizes one project actively monitored by the global watcher.
type GlobalWatchedProject struct {
	RootDir        string                 `json:"root_dir"`
	Status         string                 `json:"status,omitempty"`
	DegradedReason string                 `json:"degraded_reason,omitempty"`
	Pool           string                 `json:"pool,omitempty"`
	Dir            string                 `json:"dir,omitempty"`
	TestDir        string                 `json:"test_dir,omitempty"`
	LocalDir       string                 `json:"local_dir,omitempty"`
	LocalTestDir   string                 `json:"local_test_dir,omitempty"`
	ExtraChannels  []GlobalWatchedChannel `json:"extra_channels,omitempty"`
}

// GlobalWatchState is persisted atomically to ~/.config/mb/watch-state.json,
// unifying daemon liveness, registered projects, and active in-flight jobs in one file.
type GlobalWatchState struct {
	PID             int                           `json:"pid"`
	Version         string                        `json:"version,omitempty"`
	ReportFormat    string                        `json:"report_format,omitempty"`
	Mode            string                        `json:"mode"`
	Inotify         bool                          `json:"inotify,omitempty"`
	ScanMs          int                           `json:"scan_ms"`
	EffectiveScanMs int                           `json:"effective_scan_ms,omitempty"`
	StartedAtUnixMs int64                         `json:"started_at_unix_ms,omitempty"`
	HeartbeatUnixMs int64                         `json:"heartbeat_unix_ms"`
	Draining        bool                          `json:"draining,omitempty"`
	PidsCurrent     int64                         `json:"pids_current,omitempty"`
	PidsMax         int64                         `json:"pids_max,omitempty"`
	PidsUsedPct     float64                       `json:"pids_used_pct,omitempty"`
	MaxPidsPct      float64                       `json:"max_pids_pct,omitempty"`
	HardPidsPct     float64                       `json:"hard_pids_pct,omitempty"`
	ReapedCount      int64                         `json:"reaped_count,omitempty"`
	ZombiesReaped    int64                         `json:"zombies_reaped,omitempty"`
	ZombiePPID1Count int64                         `json:"zombie_ppid1_count,omitempty"`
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
		for _, ec := range p.ExtraChannels {
			if matchDir(ec.TestDir) {
				return true
			}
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
	companion      *watchedChannel   // optional parallel local channel (tests/local) for remote-bound projects
	extras         []*watchedChannel // optional extra per-device channels (e.g. tests/plyfs-lab -> plyfs-lab)
}

func (rt *watchedProjectRuntime) allChannels() []*watchedChannel {
	out := make([]*watchedChannel, 0, 2+len(rt.extras))
	if rt.primary != nil {
		out = append(out, rt.primary)
	}
	if rt.companion != nil {
		out = append(out, rt.companion)
	}
	out = append(out, rt.extras...)
	return out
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

	regModUnix      int64
	regLoaded       bool
	registeredRoots []string
	projects        map[string]*watchedProjectRuntime
	degraded        map[string]string

	startedAtUnixMs int64
	effectiveScanMs int
	useInotify      bool
	notifier        *dirNotifier
	binWatcher      *binaryChangeWatcher
	reloadCh        <-chan os.Signal
	reapCh          <-chan os.Signal
	localGuard      *localJobGuard

	mu         sync.Mutex
	draining   bool
	active     map[string]TestWatchActiveJob
	lastActive time.Time
	startupHorizon time.Duration
	gcTTL          time.Duration
	lastGCTime       time.Time
	ledger           *completedLedger
	bindingSnapshots map[string]TestBinding
	lastHealAttempt  map[string]time.Time
	slotFreed      chan struct{}
	sem            chan struct{}
	asyncSem       chan struct{}
	wg             sync.WaitGroup
}

func diagnoseMissingBinding(rootDir, bindingPath string) string {
	info, err := os.Stat(rootDir)
	if err != nil {
		if os.IsNotExist(err) {
			return "dir_not_found"
		}
		return "unreadable_dir"
	}
	if !info.IsDir() {
		return "not_a_directory"
	}
	entries, err := os.ReadDir(rootDir)
	if err == nil && len(entries) == 0 {
		return "unmounted_or_empty"
	}
	if _, bErr := os.Stat(bindingPath); bErr != nil {
		return "missing_binding_file"
	}
	return "invalid_binding"
}

func (gw *globalTestWatcher) syncNotifierDirs() {
	if gw.notifier == nil {
		return
	}
	gw.mu.Lock()
	dirs := make([]string, 0, len(gw.projects)*2)
	for _, rt := range gw.projects {
		for _, ch := range rt.allChannels() {
			dirs = append(dirs, ch.testDir)
		}
	}
	gw.mu.Unlock()
	gw.notifier.SyncDirs(dirs)
}

func (gw *globalTestWatcher) markDegraded(root, reason string) {
	gw.mu.Lock()
	if gw.degraded == nil {
		gw.degraded = make(map[string]string)
	}
	delete(gw.projects, root)
	prev, existed := gw.degraded[root]
	gw.degraded[root] = reason
	gw.mu.Unlock()
	if !existed || prev != reason {
		fmt.Fprintf(os.Stderr, "[mb test watch global] project degraded: %s (reason=%s); kept in registry for auto-recovery\n", root, reason)
	}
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

	if gw.bindingSnapshots == nil {
		gw.bindingSnapshots = loadWatchBindingsCache(gw.cfgDir)
	}
	if regChanged {
		gw.regLoaded = true
		roots, _ := loadWatchRegistry(gw.cfgDir)
		gw.registeredRoots = roots
		desired := make(map[string]struct{}, len(roots))
		for _, root := range roots {
			desired[root] = struct{}{}
		}
		gw.mu.Lock()
		for root := range gw.projects {
			if _, ok := desired[root]; !ok {
				delete(gw.projects, root)
			}
		}
		for root := range gw.degraded {
			if _, ok := desired[root]; !ok {
				delete(gw.degraded, root)
			}
		}
		gw.mu.Unlock()
	}

	// Evaluate every registered root without ever pruning watch-registry.json.
	// Temporarily unreadable or unmounted FUSE/CoW worktrees enter degraded state
	// and automatically recover as soon as .mb-test-binding.json becomes readable again.
	for _, root := range gw.registeredRoots {
		bindingPath := filepath.Join(root, defaultTestBindingFile)
		bst, sErr := os.Stat(bindingPath)
		if sErr != nil {
			reason := diagnoseMissingBinding(root, bindingPath)
			if reason == "missing_binding_file" && gw.tryAutoHealMissingBinding(root, bindingPath) {
				bst, sErr = os.Stat(bindingPath)
			}
			if sErr != nil {
				gw.markDegraded(root, reason)
				continue
			}
		}
		mod := bst.ModTime().UnixNano()
		gw.mu.Lock()
		existing, exists := gw.projects[root]
		_, wasDegraded := gw.degraded[root]
		gw.mu.Unlock()
		if exists && existing.bindingModUnix == mod {
			continue
		}
		if rt, ok := gw.loadProjectRuntime(root, bindingPath); ok {
			needSaveCache := false
			gw.mu.Lock()
			gw.projects[root] = rt
			delete(gw.degraded, root)
			if gw.bindingSnapshots == nil {
				gw.bindingSnapshots = make(map[string]TestBinding)
			}
			if prev, had := gw.bindingSnapshots[root]; !had || !testBindingsEqual(prev, rt.binding) {
				gw.bindingSnapshots[root] = rt.binding
				needSaveCache = true
			}
			snapCopy := make(map[string]TestBinding, len(gw.bindingSnapshots))
			for k, v := range gw.bindingSnapshots {
				snapCopy[k] = v
			}
			gw.mu.Unlock()
			if needSaveCache && gw.cfgDir != "" {
				_ = saveWatchBindingsCacheAtomic(gw.cfgDir, snapCopy)
			}
			if wasDegraded {
				fmt.Fprintf(os.Stderr, "[mb test watch global] project recovered: %s (pool=%s dir=%s)\n", root, rt.primary.pool, rt.primary.relDir)
			}
		} else {
			gw.markDegraded(root, "invalid_binding")
		}
	}

	gw.syncNotifierDirs()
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
				return runLocalTestScriptWithGuard(ctx, rootDir, req, logPath, gw.localGuard)
			},
			seen:      make(map[string]fileStabilityEntry),
			completed: make(map[string]bool),
			retries:   make(map[string]retryRecord),
		}
	}

	var extras []*watchedChannel
	if len(b.Channels) > 0 {
		seenDirs := map[string]struct{}{
			filepath.Clean(primary.testDir): {},
		}
		if companion != nil {
			seenDirs[filepath.Clean(companion.testDir)] = struct{}{}
		}
		chKeys := make([]string, 0, len(b.Channels))
		for k := range b.Channels {
			chKeys = append(chKeys, k)
		}
		sort.Strings(chKeys)
		for _, relDir := range chKeys {
			chPool := strings.TrimSpace(b.Channels[relDir])
			relClean := filepath.ToSlash(filepath.Clean(strings.TrimSpace(relDir)))
			if chPool == "" || relClean == "" || relClean == "." {
				continue
			}
			chAbs := resolveTestDir(rootDir, relClean)
			if _, dup := seenDirs[filepath.Clean(chAbs)]; dup {
				continue
			}
			chTimeout := clampTestTimeout(chPool, effTimeout)
			chBinding := TestBinding{
				Pool:           chPool,
				Dir:            relClean,
				DefaultTimeout: chTimeout,
				DefaultWeight:  effWeight,
			}
			chDispatch, chErr := gw.dispatchFactory(rootDir, chBinding, chTimeout)
			if chErr != nil {
				continue
			}
			seenDirs[filepath.Clean(chAbs)] = struct{}{}
			chLabel := filepath.Base(relClean)
			extras = append(extras, &watchedChannel{
				pool:       chPool,
				relDir:     relClean,
				testDir:    chAbs,
				effTimeout: chTimeout,
				effWeight:  effWeight,
				keyPrefix:  filepath.Base(rootDir) + "/" + chLabel + "/",
				dispatchFn: chDispatch,
				seen:       make(map[string]fileStabilityEntry),
				completed:  make(map[string]bool),
				retries:    make(map[string]retryRecord),
			})
		}
	}

	return &watchedProjectRuntime{
		rootDir:        rootDir,
		bindingPath:    bindingPath,
		bindingModUnix: mod,
		binding:        b,
		primary:        primary,
		companion:      companion,
		extras:         extras,
	}, true
}

func (gw *globalTestWatcher) snapshotState() GlobalWatchState {
	gw.mu.Lock()
	defer gw.mu.Unlock()
	activeCopy := make(map[string]TestWatchActiveJob, len(gw.active))
	for k, v := range gw.active {
		activeCopy[k] = v
	}
	projs := make([]GlobalWatchedProject, 0, len(gw.projects)+len(gw.degraded))
	for _, rt := range gw.projects {
		item := GlobalWatchedProject{
			RootDir: rt.rootDir,
			Status:  "active",
			Pool:    rt.primary.pool,
			Dir:     rt.primary.relDir,
			TestDir: rt.primary.testDir,
		}
		if rt.companion != nil {
			item.LocalDir = rt.companion.relDir
			item.LocalTestDir = rt.companion.testDir
		}
		if len(rt.extras) > 0 {
			item.ExtraChannels = make([]GlobalWatchedChannel, 0, len(rt.extras))
			for _, ex := range rt.extras {
				item.ExtraChannels = append(item.ExtraChannels, GlobalWatchedChannel{
					Pool:    ex.pool,
					Dir:     ex.relDir,
					TestDir: ex.testDir,
				})
			}
		}
		projs = append(projs, item)
	}
	for root, reason := range gw.degraded {
		projs = append(projs, GlobalWatchedProject{
			RootDir:        root,
			Status:         "degraded",
			DegradedReason: reason,
		})
	}
	sort.Slice(projs, func(i, j int) bool { return projs[i].RootDir < projs[j].RootDir })
	effScan := gw.effectiveScanMs
	if effScan <= 0 {
		effScan = gw.scanMs
	}
	st := GlobalWatchState{
		PID:             os.Getpid(),
		Version:         version.Version,
		ReportFormat:    watchReportFormatNotice,
		Mode:            "global",
		Inotify:         gw.useInotify,
		ScanMs:          gw.scanMs,
		EffectiveScanMs: effScan,
		StartedAtUnixMs: gw.startedAtUnixMs,
		HeartbeatUnixMs: time.Now().UnixMilli(),
		Draining:        gw.draining,
		Projects:        projs,
		Active:          activeCopy,
	}
	if gw.localGuard != nil {
		snap := gw.localGuard.sample()
		if snap.PidsValid {
			st.PidsCurrent = snap.PidsCurrent
			st.PidsMax = snap.PidsMax
			st.PidsUsedPct = float64(int(snap.PidsUsedPct*10+0.5)) / 10.0
		}
		st.MaxPidsPct = gw.localGuard.maxPidsPct
		st.HardPidsPct = gw.localGuard.hardPidsPct
		st.ReapedCount = gw.localGuard.ReapedCount()
		st.ZombiesReaped = gw.localGuard.ZombiesReaped()
		st.ZombiePPID1Count = gw.localGuard.ZombiePPID1Count()
	}
	return st
}

func (gw *globalTestWatcher) flushState() {
	_ = writeGlobalWatchStateAtomic(gw.cfgDir, gw.snapshotState())
}

func (gw *globalTestWatcher) scanOnce(ctx context.Context) bool {
	gw.mu.Lock()
	rts := make([]*watchedProjectRuntime, 0, len(gw.projects))
	for _, rt := range gw.projects {
		rts = append(rts, rt)
	}
	gw.mu.Unlock()
	hasPending := false
	for _, rt := range rts {
		for _, ch := range rt.allChannels() {
			if gw.scanChannel(ctx, ch, false) {
				hasPending = true
			}
		}
	}
	return hasPending
}

func (gw *globalTestWatcher) scanDirEvent(ctx context.Context, ev dirNotifyEvent) bool {
	if ev.Dir == "" {
		gw.syncNotifierDirs()
		return gw.scanOnce(ctx)
	}
	clean := filepath.Clean(ev.Dir)
	gw.mu.Lock()
	var matched []*watchedChannel
	parentHit := false
	for _, rt := range gw.projects {
		for _, ch := range rt.allChannels() {
			chDir := filepath.Clean(ch.testDir)
			if chDir == clean {
				matched = append(matched, ch)
			} else if filepath.Dir(chDir) == clean {
				matched = append(matched, ch)
				parentHit = true
			}
		}
	}
	gw.mu.Unlock()
	if parentHit {
		gw.syncNotifierDirs()
	}
	if len(matched) == 0 {
		return gw.scanOnce(ctx)
	}
	hasPending := false
	for _, ch := range matched {
		if gw.scanChannel(ctx, ch, ev.Immediate) {
			hasPending = true
		}
	}
	return hasPending
}

func (gw *globalTestWatcher) notifySlotFreed() {
	if gw.slotFreed == nil {
		return
	}
	select {
	case gw.slotFreed <- struct{}{}:
	default:
	}
}

func (gw *globalTestWatcher) runChannelGC() {
	if gw.gcTTL <= 0 && gw.cfgDir == "" {
		return
	}
	now := time.Now()
	totalScripts, totalSymlinks := 0, 0
	for _, rt := range gw.projects {
		for _, ch := range rt.allChannels() {
			reportsDir := filepath.Join(ch.testDir, testReportsSubdir)
			rs, rl := gcExpiredChannelFiles(ch.testDir, reportsDir, gw.ledger, gw.gcTTL, now)
			totalScripts += rs
			totalSymlinks += rl
		}
	}
	gw.lastGCTime = now
	if totalScripts > 0 || totalSymlinks > 0 {
		fmt.Fprintf(os.Stderr, "[mb test watch global] gc cleaned expired_scripts=%d dangling_symlinks=%d\n",
			totalScripts, totalSymlinks)
	}
}

func (gw *globalTestWatcher) scanChannel(ctx context.Context, ch *watchedChannel, immediate bool) bool {
	entries, err := os.ReadDir(ch.testDir)
	if err != nil {
		return false
	}
	present := make(map[string]struct{}, len(entries))
	reportsDir := filepath.Join(ch.testDir, testReportsSubdir)
	hasPending := false
	skippedHistorical := 0

	var startupCutoff time.Time
	if gw.startupHorizon > 0 && gw.startedAtUnixMs > 0 {
		startupCutoff = time.UnixMilli(gw.startedAtUnixMs).Add(-gw.startupHorizon)
	}

	type scanCandidate struct {
		name    string
		modUnix int64
	}
	var candidates []scanCandidate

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
		if !ok && !startupCutoff.IsZero() && info.ModTime().Before(startupCutoff) {
			// Cold-start historical cutoff: mark pre-existing old scripts done without replaying.
			ch.seen[name] = fileStabilityEntry{size: info.Size(), modUnix: modUnix, stable: true, done: true}
			skippedHistorical++
			continue
		}
		if !ok || prev.size != info.Size() || prev.modUnix != modUnix {
			if !immediate {
				ch.seen[name] = fileStabilityEntry{size: info.Size(), modUnix: modUnix, stable: false, done: false}
				hasPending = true
				continue
			}
			prev = fileStabilityEntry{size: info.Size(), modUnix: modUnix, stable: true, done: false}
			ch.seen[name] = prev
		}
		if prev.done {
			continue
		}
		if !prev.stable {
			prev.stable = true
			ch.seen[name] = prev
		}
		candidates = append(candidates, scanCandidate{name: name, modUnix: modUnix})
	}

	if skippedHistorical > 0 {
		fmt.Fprintf(os.Stderr, "[mb test watch global] startup-horizon skipped %d historical script(s) in %s\n",
			skippedHistorical, ch.testDir)
	}

	// Newest-first (LIFO) scheduling so freshly written scripts are never starved by backlog.
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].modUnix != candidates[j].modUnix {
			return candidates[i].modUnix > candidates[j].modUnix
		}
		return candidates[i].name > candidates[j].name
	})

	dispatched := 0
	for _, cand := range candidates {
		if gw.isDraining() {
			break
		}
		name := cand.name
		prev := ch.seen[name]

		fullPath := filepath.Join(ch.testDir, name)
		content, err := os.ReadFile(fullPath)
		if err != nil || len(content) == 0 {
			continue
		}
		sum := sha256.Sum256(content)
		shaHex := hex.EncodeToString(sum[:])
		jobID := computeTestJobID(name, shaHex)

		if (gw.ledger != nil && gw.ledger.Has(jobID, shaHex)) || func() bool {
			_, _, ok := readCompletedReport(reportsDir, jobID, shaHex)
			return ok
		}() {
			prev.done = true
			ch.seen[name] = prev
			continue
		}
		reportPath := filepath.Join(reportsDir, jobID+".log")

		activeKey := ch.keyPrefix + jobID
		gw.mu.Lock()
		if _, running := gw.active[activeKey]; running {
			gw.mu.Unlock()
			continue
		}
		if ch.completed[jobID] {
			gw.mu.Unlock()
			prev.done = true
			ch.seen[name] = prev
			continue
		}
		if rr, hasRetry := ch.retries[jobID]; hasRetry {
			limit := maxTransientRetries
			if isLocalTestPool(ch.pool) {
				limit = maxPidBackpressureRetry
			}
			if rr.count >= limit || time.Now().Before(rr.nextTry) {
				gw.mu.Unlock()
				continue
			}
		}
		gw.mu.Unlock()

		_, isAsync := parseLocalScriptDirectives(content)
		isLocalAsync := isLocalTestPool(ch.pool) && isAsync
		slotSem := gw.sem
		if isLocalAsync && gw.asyncSem != nil {
			slotSem = gw.asyncSem
		}

		// Non-blocking slot acquisition BEFORE adding to gw.active or gw.wg:
		// keeps active strictly bounded (<= sem+asyncSem), avoids state thrashing,
		// preserves newest-first priority on slot release, and makes -restart drain instant.
		select {
		case slotSem <- struct{}{}:
		default:
			hasPending = true
			continue
		}

		gw.mu.Lock()
		if gw.draining {
			gw.mu.Unlock()
			<-slotSem
			break
		}
		if _, running := gw.active[activeKey]; running || ch.completed[jobID] {
			gw.mu.Unlock()
			<-slotSem
			continue
		}
		gw.active[activeKey] = TestWatchActiveJob{
			Filename:  name,
			SHA256:    shaHex,
			StartedAt: time.Now().Unix(),
			Async:     isLocalAsync,
		}
		gw.lastActive = time.Now()
		gw.mu.Unlock()

		dispatched++
		gw.wg.Add(1)
		go gw.runChannelJob(ctx, ch, activeKey, jobID, name, shaHex, content, reportPath, slotSem)
	}

	if dispatched > 0 {
		gw.flushState()
	}

	for name := range ch.seen {
		if _, ok := present[name]; !ok {
			delete(ch.seen, name)
		}
	}
	return hasPending
}

func (gw *globalTestWatcher) runChannelJob(ctx context.Context, ch *watchedChannel, activeKey, jobID, filename, shaHex string, content []byte, reportPath string, slotSem chan struct{}) {
	defer gw.wg.Done()
	defer func() {
		<-slotSem
		gw.notifySlotFreed()
	}()
	_, isAsync := parseLocalScriptDirectives(content)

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
		limit := maxTransientRetries
		if isLocalTestPool(ch.pool) && resp.Status == "busy" {
			limit = maxPidBackpressureRetry
		}
		if rr.count >= limit && !hasCompletedLogFile(reportPath, jobID, shaHex) {
			_ = writeLogReportAtomic(reportPath, ch.pool, resp)
		}
	} else {
		delete(ch.retries, jobID)
		if !hasCompletedLogFile(reportPath, jobID, shaHex) {
			_ = writeLogReportAtomic(reportPath, ch.pool, resp)
		}
		ch.completed[jobID] = true
		if gw.ledger != nil {
			gw.ledger.Record(jobID, shaHex, resp.FinishedAt)
		}
	}
	terminal := !(resp.Status == "busy" || resp.Status == "error") || (ch.retries[jobID].count >= maxPidBackpressureRetry)
	if isLocalTestPool(ch.pool) && isAsync && terminal {
		appendAsyncHistory(gw.cfgDir, AsyncJobReceipt{
			JobID:      resp.JobID,
			Key:        activeKey,
			Filename:   resp.Filename,
			OK:         resp.OK,
			Status:     resp.Status,
			ExitCode:   resp.ExitCode,
			DurationMs: resp.DurationMs,
			Error:      resp.Error,
			ReportPath: reportPath,
			FinishedAt: resp.FinishedAt,
		})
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

func (gw *globalTestWatcher) computeEffectiveScanMs() int {
	base := gw.scanMs
	if base < minWatchScanMs {
		base = defaultWatchScanMs
	}
	if gw.useInotify {
		// Inotify handles instant wakeups (<5ms); with done-file caching, a 250ms fallback sweep
		// keeps idle CPU <0.5% while capping worst-case FUSE missed-event latency to 250ms.
		if base < 250 {
			return 250
		}
		return base
	}
	// Adaptive floor when polling many projects without inotify.
	if len(gw.registeredRoots) >= 4 && base < 100 {
		return 100
	}
	return base
}

func (gw *globalTestWatcher) Run(ctx context.Context) (shouldReload bool) {
	if err := enableChildSubreaper(); err != nil {
		fmt.Fprintf(os.Stderr, "[mb test watch global] warn: enableChildSubreaper: %v\n", err)
	}
	startLockedPID1Monitor(ctx, gw.localGuard)
	gw.startedAtUnixMs = time.Now().UnixMilli()
	gw.lastActive = time.Now()
	if gw.degraded == nil {
		gw.degraded = make(map[string]string)
	}
	if gw.asyncSem == nil {
		gw.asyncSem = make(chan struct{}, maxGlobalAsyncParallel)
	}
	if gw.slotFreed == nil {
		gw.slotFreed = make(chan struct{}, 1)
	}
	if gw.startupHorizon == 0 {
		gw.startupHorizon = resolveStartupHorizon()
	}
	if gw.gcTTL == 0 {
		gw.gcTTL = resolveWatchGCTTL()
	}
	if gw.ledger == nil {
		gw.ledger = newCompletedLedger(gw.cfgDir)
	}
	gw.notifier, gw.useInotify = newDirNotifier()
	defer func() {
		if gw.notifier != nil {
			gw.notifier.Close()
		}
	}()

	gw.syncRegistry()
	gw.runChannelGC()
	gw.effectiveScanMs = gw.computeEffectiveScanMs()
	gw.flushState()
	defer func() {
		gw.wg.Wait()
		if !shouldReload {
			cleanupOwnGlobalWatchState(gw.cfgDir)
		}
	}()

	scanTicker := time.NewTicker(time.Duration(gw.effectiveScanMs) * time.Millisecond)
	defer scanTicker.Stop()
	hbTicker := time.NewTicker(time.Duration(gw.heartbeatMs) * time.Millisecond)
	defer hbTicker.Stop()

	pendingTimer := time.NewTimer(time.Hour)
	pendingTimer.Stop()
	defer pendingTimer.Stop()
	armPending := func(hasPending bool) {
		if !hasPending {
			return
		}
		if !pendingTimer.Stop() {
			select {
			case <-pendingTimer.C:
			default:
			}
		}
		pendingTimer.Reset(25 * time.Millisecond)
	}

	armPending(gw.scanOnce(ctx))

	var notifyCh <-chan dirNotifyEvent
	if gw.notifier != nil {
		notifyCh = gw.notifier.Events()
	}

	for {
		select {
		case <-ctx.Done():
			return false
		case <-gw.reloadCh:
			if gw.beginDrain("SIGHUP") {
				return true
			}
		case <-gw.reapCh:
			if gw.localGuard != nil {
				gw.localGuard.ReapVictim("signal_usr1", time.Now())
				gw.flushState()
			}
		case evDir := <-notifyCh:
			if gw.isDraining() {
				if gw.activeCount() == 0 {
					return true
				}
				continue
			}
			armPending(gw.scanDirEvent(ctx, evDir))
		case <-gw.slotFreed:
			if gw.isDraining() {
				if gw.activeCount() == 0 {
					return true
				}
				continue
			}
			armPending(gw.scanOnce(ctx))
		case <-pendingTimer.C:
			if gw.isDraining() {
				if gw.activeCount() == 0 {
					return true
				}
				continue
			}
			armPending(gw.scanOnce(ctx))
		case <-scanTicker.C:
			if gw.isDraining() {
				if gw.activeCount() == 0 {
					return true
				}
				continue
			}
			armPending(gw.scanOnce(ctx))
		case <-hbTicker.C:
			if gw.localGuard != nil {
				gw.localGuard.CheckHeartbeatPressure(time.Now())
			}
			if !gw.isDraining() {
				gw.syncRegistry()
				if time.Since(gw.lastGCTime) >= time.Hour {
					gw.runChannelGC()
				}
				if nextScan := gw.computeEffectiveScanMs(); nextScan != gw.effectiveScanMs {
					gw.effectiveScanMs = nextScan
					scanTicker.Reset(time.Duration(nextScan) * time.Millisecond)
				}
				if gw.binWatcher != nil && gw.binWatcher.Check() {
					if gw.beginDrain("binary_updated") {
						return true
					}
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
