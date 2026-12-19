package preset

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func writeExecScript(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0755); err != nil {
		t.Fatalf("write script %s: %v", name, err)
	}
	return p
}

func runGit(t *testing.T, cwd string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = cwd
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=Test",
		"GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=Test",
		"GIT_COMMITTER_EMAIL=test@example.com",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
}

func TestPresetPositiveSuite(t *testing.T) {
	cfgDir := t.TempDir()
	binDir := t.TempDir()

	// 1. ping
	pingScript := writeExecScript(t, binDir, "ping.sh", "#!/bin/sh\necho pong\n")
	if _, err := Approve(cfgDir, ApproveOptions{Name: "ping", ScriptPath: pingScript, TimeoutSec: 10, Enabled: true}); err != nil {
		t.Fatalf("approve ping: %v", err)
	}
	res, err := Run(context.Background(), cfgDir, "ping", nil)
	if err != nil || res.Status != "ok" || res.ExitCode != 0 || res.Tail != "pong" {
		t.Fatalf("ping failed: res=%+v err=%v", res, err)
	}

	// 2. status
	statusScript := writeExecScript(t, binDir, "status.sh", "#!/bin/sh\necho status=healthy\n")
	if _, err := Approve(cfgDir, ApproveOptions{Name: "status", ScriptPath: statusScript, TimeoutSec: 10, Enabled: true}); err != nil {
		t.Fatalf("approve status: %v", err)
	}
	res, err = Run(context.Background(), cfgDir, "status", nil)
	if err != nil || res.Status != "ok" || !strings.Contains(res.Tail, "status=healthy") {
		t.Fatalf("status failed: res=%+v err=%v", res, err)
	}

	// 3. git-status (no-arg) against temp repo
	workRepo := t.TempDir()
	runGit(t, workRepo, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(workRepo, "a.txt"), []byte("v1\n"), 0644); err != nil {
		t.Fatal(err)
	}
	runGit(t, workRepo, "add", "a.txt")
	runGit(t, workRepo, "commit", "-m", "init")

	gitStatusScript := writeExecScript(t, binDir, "git-status.sh", "#!/bin/sh\nexec git status -sb\n")
	if _, err := Approve(cfgDir, ApproveOptions{Name: "git-status", ScriptPath: gitStatusScript, Cwd: workRepo, TimeoutSec: 10, Enabled: true}); err != nil {
		t.Fatalf("approve git-status: %v", err)
	}
	res, err = Run(context.Background(), cfgDir, "git-status", nil)
	if err != nil || res.Status != "ok" || !strings.Contains(res.Tail, "main") {
		t.Fatalf("git-status failed: res=%+v err=%v", res, err)
	}

	// 4. script-with-arg (args_regex allowed, simulating cargo-test target filter)
	argScript := writeExecScript(t, binDir, "cargo-test.sh", "#!/bin/sh\necho \"running:$1\"\n")
	if _, err := Approve(cfgDir, ApproveOptions{
		Name:       "cargo-test",
		ScriptPath: argScript,
		TimeoutSec: 10,
		ArgsRegex:  `^[a-zA-Z0-9_:-]+$`,
		Enabled:    true,
	}); err != nil {
		t.Fatalf("approve cargo-test: %v", err)
	}
	res, err = Run(context.Background(), cfgDir, "cargo-test", []string{"preset::smoke_test"})
	if err != nil || res.Status != "ok" || res.Tail != "running:preset::smoke_test" {
		t.Fatalf("cargo-test failed: res=%+v err=%v", res, err)
	}

	// 5. local git-pull-ff against temp bare repo
	bareDir := filepath.Join(t.TempDir(), "remote.git")
	runGit(t, t.TempDir(), "init", "--bare", "-b", "main", bareDir)
	cloneA := t.TempDir()
	runGit(t, cloneA, "clone", bareDir, ".")
	runGit(t, cloneA, "checkout", "-B", "main")
	if err := os.WriteFile(filepath.Join(cloneA, "file.txt"), []byte("one\n"), 0644); err != nil {
		t.Fatal(err)
	}
	runGit(t, cloneA, "add", "file.txt")
	runGit(t, cloneA, "commit", "-m", "one")
	runGit(t, cloneA, "push", "-u", "origin", "main")

	cloneB := t.TempDir()
	runGit(t, cloneB, "clone", bareDir, ".")

	// Push new commit from cloneA
	if err := os.WriteFile(filepath.Join(cloneA, "file.txt"), []byte("two\n"), 0644); err != nil {
		t.Fatal(err)
	}
	runGit(t, cloneA, "add", "file.txt")
	runGit(t, cloneA, "commit", "-m", "two")
	runGit(t, cloneA, "push", "origin", "main")

	pullScript := writeExecScript(t, binDir, "git-pull-ff.sh", "#!/bin/sh\nexec git pull --ff-only\n")
	if _, err := Approve(cfgDir, ApproveOptions{Name: "git-pull-ff", ScriptPath: pullScript, Cwd: cloneB, TimeoutSec: 15, Enabled: true}); err != nil {
		t.Fatalf("approve git-pull-ff: %v", err)
	}
	res, err = Run(context.Background(), cfgDir, "git-pull-ff", nil)
	if err != nil || res.Status != "ok" {
		t.Fatalf("git-pull-ff failed: res=%+v err=%v", res, err)
	}
	got, _ := os.ReadFile(filepath.Join(cloneB, "file.txt"))
	if strings.TrimSpace(string(got)) != "two" {
		t.Fatalf("expected cloneB file.txt to be updated to 'two', got %q", string(got))
	}

	// 6. list + log
	items, err := List(cfgDir)
	if err != nil || len(items) != 5 {
		t.Fatalf("expected 5 presets, got %d (err=%v)", len(items), err)
	}
	logRes, err := ReadLog(cfgDir, res.JobID, 0)
	if err != nil || logRes.JobID != res.JobID || logRes.Content == "" {
		t.Fatalf("ReadLog failed: logRes=%+v err=%v", logRes, err)
	}
}

func TestPresetNegativeBoundaries(t *testing.T) {
	cfgDir := t.TempDir()
	binDir := t.TempDir()

	// 1. Disabled preset
	sDisabled := writeExecScript(t, binDir, "disabled.sh", "#!/bin/sh\necho hi\n")
	if _, err := Approve(cfgDir, ApproveOptions{Name: "disabled", ScriptPath: sDisabled, TimeoutSec: 10, Enabled: false}); err != nil {
		t.Fatal(err)
	}
	res, err := Run(context.Background(), cfgDir, "disabled", nil)
	if err == nil || ErrorCode(err) != ErrCodeDisabled || res.ErrorCode != ErrCodeDisabled {
		t.Fatalf("expected disabled error, got res=%+v err=%v", res, err)
	}

	// 2. 1-byte tampered script rejected by sha256
	sTamper := writeExecScript(t, binDir, "tamper.sh", "#!/bin/sh\necho ok1\n")
	if _, err := Approve(cfgDir, ApproveOptions{Name: "tamper", ScriptPath: sTamper, TimeoutSec: 10, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sTamper, []byte("#!/bin/sh\necho ok2\n"), 0755); err != nil {
		t.Fatal(err)
	}
	res, err = Run(context.Background(), cfgDir, "tamper", nil)
	if err == nil || ErrorCode(err) != ErrCodeSHA256Mismatch || res.ErrorCode != ErrCodeSHA256Mismatch {
		t.Fatalf("expected sha256_mismatch, got res=%+v err=%v", res, err)
	}

	// 3. Invalid arg rejected by args_regex (and no-arg preset rejects args)
	sArg := writeExecScript(t, binDir, "argcheck.sh", "#!/bin/sh\necho \"$1\"\n")
	if _, err := Approve(cfgDir, ApproveOptions{Name: "argcheck", ScriptPath: sArg, TimeoutSec: 10, ArgsRegex: `^[a-z0-9_-]+$`, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	res, err = Run(context.Background(), cfgDir, "argcheck", []string{"bad;rm -rf /"})
	if err == nil || ErrorCode(err) != ErrCodeInvalidArg || res.ErrorCode != ErrCodeInvalidArg {
		t.Fatalf("expected invalid_arg for regex mismatch, got res=%+v err=%v", res, err)
	}
	sNoArg := writeExecScript(t, binDir, "noarg.sh", "#!/bin/sh\necho ok\n")
	if _, err := Approve(cfgDir, ApproveOptions{Name: "noarg", ScriptPath: sNoArg, TimeoutSec: 10, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	res, err = Run(context.Background(), cfgDir, "noarg", []string{"unexpected"})
	if err == nil || ErrorCode(err) != ErrCodeInvalidArg || res.ErrorCode != ErrCodeInvalidArg {
		t.Fatalf("expected invalid_arg for unexpected arg, got res=%+v err=%v", res, err)
	}

	// 4. Hung script killed by timeout
	sHang := writeExecScript(t, binDir, "hang.sh", "#!/bin/sh\necho starting\nsleep 30\necho done\n")
	if _, err := Approve(cfgDir, ApproveOptions{Name: "hang", ScriptPath: sHang, TimeoutSec: 1, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	res, err = Run(context.Background(), cfgDir, "hang", nil)
	if err == nil || ErrorCode(err) != ErrCodeTimeout || res.ErrorCode != ErrCodeTimeout || res.ExitCode != 124 {
		t.Fatalf("expected timeout (exit 124), got res=%+v err=%v", res, err)
	}
	if time.Since(t0) > 6*time.Second {
		t.Fatalf("timeout took too long: %v", time.Since(t0))
	}

	// 5. Concurrent lock conflict returns busy
	sSlow := writeExecScript(t, binDir, "slow.sh", "#!/bin/sh\nsleep 2\necho finished\n")
	if _, err := Approve(cfgDir, ApproveOptions{Name: "slow", ScriptPath: sSlow, TimeoutSec: 10, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = Run(context.Background(), cfgDir, "slow", nil)
	}()
	time.Sleep(150 * time.Millisecond)
	busyRes, busyErr := Run(context.Background(), cfgDir, "slow", nil)
	if busyErr == nil || ErrorCode(busyErr) != ErrCodeBusy || busyRes.ErrorCode != ErrCodeBusy {
		t.Fatalf("expected busy, got res=%+v err=%v", busyRes, busyErr)
	}
	wg.Wait()

	// 6. >30-line output truncated with full log preserved at log_path
	sMany := writeExecScript(t, binDir, "many.sh", "#!/bin/sh\ni=1\nwhile [ $i -le 45 ]; do echo \"line-$i\"; i=$((i+1)); done\n")
	if _, err := Approve(cfgDir, ApproveOptions{Name: "many", ScriptPath: sMany, TimeoutSec: 10, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	manyRes, err := Run(context.Background(), cfgDir, "many", nil)
	if err != nil || manyRes.Status != "ok" {
		t.Fatalf("many failed: res=%+v err=%v", manyRes, err)
	}
	if !manyRes.Truncated || manyRes.TotalLines != 45 {
		t.Fatalf("expected truncated=true total_lines=45, got truncated=%v total=%d", manyRes.Truncated, manyRes.TotalLines)
	}
	tailLines := strings.Split(manyRes.Tail, "\n")
	if len(tailLines) != 30 || tailLines[0] != "line-16" || tailLines[29] != "line-45" {
		t.Fatalf("unexpected tail: len=%d first=%q last=%q", len(tailLines), tailLines[0], tailLines[len(tailLines)-1])
	}
	fullLog, err := ReadLog(cfgDir, manyRes.JobID, 0)
	if err != nil || fullLog.TotalLines != 45 || fullLog.Truncated || !strings.HasPrefix(fullLog.Content, "line-1\n") {
		t.Fatalf("full log not preserved: %+v err=%v", fullLog, err)
	}

	// 7. Path traversal rejected in ReadLog
	if _, err := ReadLog(cfgDir, "../presets", 0); err == nil || ErrorCode(err) != ErrCodeInvalidInput {
		t.Fatalf("expected invalid_input for traversal job_id, got %v", err)
	}
}

func TestResolveConfigDir(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("MB_CONFIG_DIR", tmp)
	got, err := ResolveConfigDir("")
	if err != nil || got != tmp {
		t.Fatalf("expected env dir %q, got %q (err=%v)", tmp, got, err)
	}
	override := t.TempDir()
	got, err = ResolveConfigDir(override)
	if err != nil || got != override {
		t.Fatalf("expected explicit dir %q, got %q (err=%v)", override, got, err)
	}
}
