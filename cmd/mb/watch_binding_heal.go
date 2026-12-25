package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const watchBindingsCacheFilename = "watch-bindings-cache.json"

type watchBindingsCache struct {
	Bindings map[string]TestBinding `json:"bindings"`
}

func watchBindingsCachePath(cfgDir string) string {
	return filepath.Join(cfgDir, watchBindingsCacheFilename)
}

func loadWatchBindingsCache(cfgDir string) map[string]TestBinding {
	if cfgDir == "" {
		return map[string]TestBinding{}
	}
	raw, err := os.ReadFile(watchBindingsCachePath(cfgDir))
	if err != nil {
		return map[string]TestBinding{}
	}
	var c watchBindingsCache
	if err := json.Unmarshal(raw, &c); err != nil || c.Bindings == nil {
		return map[string]TestBinding{}
	}
	return c.Bindings
}

func saveWatchBindingsCacheAtomic(cfgDir string, bindings map[string]TestBinding) error {
	if cfgDir == "" {
		return nil
	}
	if err := os.MkdirAll(cfgDir, 0755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(watchBindingsCache{Bindings: bindings}, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	p := watchBindingsCachePath(cfgDir)
	tmp := fmt.Sprintf("%s.%d.tmp", p, os.Getpid())
	if err := os.WriteFile(tmp, raw, 0644); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

func testBindingsEqual(a, b TestBinding) bool {
	if a.Pool != b.Pool || a.Dir != b.Dir || a.LocalDir != b.LocalDir ||
		a.DefaultTimeout != b.DefaultTimeout || a.DefaultWeight != b.DefaultWeight ||
		len(a.Channels) != len(b.Channels) {
		return false
	}
	for k, v := range a.Channels {
		if b.Channels[k] != v {
			return false
		}
	}
	return true
}

func ensureGitExcludeEntries(rootDir string, entries []string) {
	dotGit := filepath.Join(rootDir, ".git")
	st, err := os.Stat(dotGit)
	if err != nil {
		return
	}
	gitDir := dotGit
	if !st.IsDir() {
		raw, err := os.ReadFile(dotGit)
		if err != nil {
			return
		}
		line := strings.TrimSpace(string(raw))
		if !strings.HasPrefix(line, "gitdir:") {
			return
		}
		target := strings.TrimSpace(strings.TrimPrefix(line, "gitdir:"))
		if !filepath.IsAbs(target) {
			target = filepath.Join(rootDir, target)
		}
		gitDir = filepath.Clean(target)
	}
	excludePath := filepath.Join(gitDir, "info", "exclude")
	if err := os.MkdirAll(filepath.Dir(excludePath), 0755); err != nil {
		return
	}
	existing := ""
	if raw, err := os.ReadFile(excludePath); err == nil {
		existing = string(raw)
	}
	lineSet := make(map[string]struct{})
	for _, l := range strings.Split(existing, "\n") {
		lineSet[strings.TrimSpace(l)] = struct{}{}
	}
	var toAdd []string
	for _, e := range entries {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		if _, ok := lineSet[e]; !ok {
			toAdd = append(toAdd, e)
			lineSet[e] = struct{}{}
		}
	}
	if len(toAdd) == 0 {
		return
	}
	var sb strings.Builder
	sb.WriteString(existing)
	if len(existing) > 0 && !strings.HasSuffix(existing, "\n") {
		sb.WriteString("\n")
	}
	for _, e := range toAdd {
		sb.WriteString(e)
		sb.WriteString("\n")
	}
	_ = os.WriteFile(excludePath, []byte(sb.String()), 0644)
}

// tryAutoHealMissingBinding safely restores .mb-test-binding.json from the watcher's
// cached snapshot ONLY when rootDir is a non-empty git repository (.git exists)
// and rate-limiting allows a heal attempt. Fail-closed on unmounted/non-git dirs.
func (gw *globalTestWatcher) tryAutoHealMissingBinding(rootDir, bindingPath string) bool {
	gw.mu.Lock()
	snap, ok := gw.bindingSnapshots[rootDir]
	if gw.lastHealAttempt == nil {
		gw.lastHealAttempt = make(map[string]time.Time)
	}
	lastTry := gw.lastHealAttempt[rootDir]
	gw.mu.Unlock()

	if !ok || strings.TrimSpace(snap.Pool) == "" || strings.TrimSpace(snap.Dir) == "" {
		return false
	}
	if !lastTry.IsZero() && time.Since(lastTry) < 30*time.Second {
		return false
	}
	// Fail-closed gate: require .git (file or dir) to prove this is an actual cloned repo/worktree
	if _, err := os.Stat(filepath.Join(rootDir, ".git")); err != nil {
		return false
	}

	gw.mu.Lock()
	gw.lastHealAttempt[rootDir] = time.Now()
	gw.mu.Unlock()

	raw, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return false
	}
	raw = append(raw, '\n')
	tmp := fmt.Sprintf("%s.%d.tmp", bindingPath, os.Getpid())
	if err := os.WriteFile(tmp, raw, 0644); err != nil {
		return false
	}
	if err := os.Rename(tmp, bindingPath); err != nil {
		_ = os.Remove(tmp)
		return false
	}

	excludes := []string{defaultTestBindingFile, "tests/local/", "tests/rightnow/"}
	for relDir := range snap.Channels {
		d := strings.TrimRight(filepath.ToSlash(strings.TrimSpace(relDir)), "/")
		if d != "" {
			excludes = append(excludes, d+"/")
		}
	}
	ensureGitExcludeEntries(rootDir, excludes)
	fmt.Fprintf(os.Stderr, "[mb test watch global] auto-healed missing_binding_file: %s (pool=%s dir=%s)\n", rootDir, snap.Pool, snap.Dir)
	return true
}
