package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGlobalWatcherAutoHealsMissingBindingAfterReclone(t *testing.T) {
	cfgDir := t.TempDir()
	projDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(projDir, ".git", "info"), 0755); err != nil {
		t.Fatal(err)
	}
	binding := TestBinding{
		Pool:           "ii",
		Dir:            "tests/rightnow",
		DefaultTimeout: 90,
		Channels:       map[string]string{"tests/work": "work"},
	}
	if err := writeTestBinding(projDir, binding); err != nil {
		t.Fatal(err)
	}
	if _, err := registerWatchProject(cfgDir, projDir); err != nil {
		t.Fatal(err)
	}

	gw := &globalTestWatcher{
		cfgDir:          cfgDir,
		projects:        make(map[string]*watchedProjectRuntime),
		degraded:        make(map[string]string),
		dispatchFactory: func(rootDir string, b TestBinding, effTimeout int) (testDispatchFunc, error) { return nil, nil },
	}
	gw.syncRegistry()

	if _, active := gw.projects[projDir]; !active {
		t.Fatalf("expected project active initially")
	}
	// Verify snapshot was persisted to watch-bindings-cache.json
	cached := loadWatchBindingsCache(cfgDir)
	if cached[projDir].Pool != "ii" {
		t.Fatalf("expected cached binding pool=ii, got %+v", cached[projDir])
	}

	// Simulate fresh re-clone: remove .mb-test-binding.json while .git remains
	bindingPath := filepath.Join(projDir, defaultTestBindingFile)
	if err := os.Remove(bindingPath); err != nil {
		t.Fatal(err)
	}
	gw.syncRegistry()

	// Must have auto-healed back to active!
	if _, active := gw.projects[projDir]; !active {
		t.Fatalf("expected project to auto-heal back to active, degraded=%+v", gw.degraded)
	}
	if _, err := os.Stat(bindingPath); err != nil {
		t.Fatalf("expected .mb-test-binding.json recreated, err=%v", err)
	}
	excludeRaw, err := os.ReadFile(filepath.Join(projDir, ".git", "info", "exclude"))
	if err != nil {
		t.Fatalf("expected .git/info/exclude created, err=%v", err)
	}
	exc := string(excludeRaw)
	for _, want := range []string{".mb-test-binding.json", "tests/local/", "tests/rightnow/", "tests/work/"} {
		if !strings.Contains(exc, want) {
			t.Fatalf("expected %q in .git/info/exclude, got:\n%s", want, exc)
		}
	}
}

func TestGlobalWatcherDoesNotAutoHealWithoutGitDir(t *testing.T) {
	cfgDir := t.TempDir()
	projDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(projDir, ".git"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(projDir, "README.md"), []byte("hi"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := writeTestBinding(projDir, TestBinding{Pool: "ii", Dir: "tests/rightnow"}); err != nil {
		t.Fatal(err)
	}
	if _, err := registerWatchProject(cfgDir, projDir); err != nil {
		t.Fatal(err)
	}

	gw := &globalTestWatcher{
		cfgDir:          cfgDir,
		projects:        make(map[string]*watchedProjectRuntime),
		degraded:        make(map[string]string),
		dispatchFactory: func(rootDir string, b TestBinding, effTimeout int) (testDispatchFunc, error) { return nil, nil },
	}
	gw.syncRegistry()

	// Remove BOTH .mb-test-binding.json AND .git -> fail-closed: must NOT recreate binding!
	bindingPath := filepath.Join(projDir, defaultTestBindingFile)
	_ = os.Remove(bindingPath)
	_ = os.RemoveAll(filepath.Join(projDir, ".git"))
	gw.syncRegistry()

	if _, err := os.Stat(bindingPath); !os.IsNotExist(err) {
		t.Fatalf("fail-closed violated: .mb-test-binding.json recreated without .git")
	}
	if gw.degraded[projDir] != "missing_binding_file" {
		t.Fatalf("expected degraded(missing_binding_file), got %q", gw.degraded[projDir])
	}
}
