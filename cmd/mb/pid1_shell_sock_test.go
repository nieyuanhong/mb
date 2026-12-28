//go:build linux

package main

import (
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nieyuanhong/mb/internal/worker"
)

func TestShellSockAutoResetLifecycle(t *testing.T) {
	tmp := t.TempDir()
	sockPath := filepath.Join(tmp, "shell.sock")

	signaled := 0
	now := time.Unix(1700000000, 0)

	cb := newPID1CircuitBreaker()
	cb.procRoot = setupFakeProc1(t, "shell_wrapper.p", "00000001000044ea")
	cb.stateFile = filepath.Join(tmp, "reset.state")
	cb.disableFile = filepath.Join(tmp, "reset.disable")
	cb.shellSockPath = sockPath
	cb.shellSockStrikes = 2
	cb.autoReset = true
	cb.drainFUSE = func() int { return 0 }
	cb.signalPID1 = func() error {
		signaled++
		return nil
	}
	cb.nowFn = func() time.Time { return now }

	snap := worker.ResourceSnapshot{PidsValid: true, PidsCurrent: 60, PidsMax: 9435, PidsUsedPct: 0.6}

	// 1. Fail-closed: if socket was never observed, missing socket must NEVER trigger reset
	if trig, reason := cb.EvaluateShellSockTick(snap); trig || reason != "never_seen" {
		t.Fatalf("expected never_seen without trigger, got trig=%v reason=%q", trig, reason)
	}

	// 2. A regular file at sockPath is NOT a valid Unix socket
	if err := os.WriteFile(sockPath, []byte("not-a-socket"), 0644); err != nil {
		t.Fatal(err)
	}
	if trig, reason := cb.EvaluateShellSockTick(snap); trig || reason != "never_seen" {
		t.Fatalf("regular file must not count as valid socket, got trig=%v reason=%q", trig, reason)
	}
	_ = os.Remove(sockPath)

	// 3. Create a real Unix domain socket -> baseline latches shellSockSeen=true
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("net.Listen unix: %v", err)
	}
	defer ln.Close()
	if trig, reason := cb.EvaluateShellSockTick(snap); trig || reason != "ok" {
		t.Fatalf("expected ok for healthy unix socket, got trig=%v reason=%q", trig, reason)
	}

	// 4. Simulate accidental unlink of /tmp/shell.sock while listener stays alive
	if err := os.Remove(sockPath); err != nil {
		t.Fatal(err)
	}
	// Strike 1: debounced, no reset yet
	if trig, reason := cb.EvaluateShellSockTick(snap); trig || reason != "shell_sock_missing_strike_1_of_2" {
		t.Fatalf("expected strike 1/2, got trig=%v reason=%q", trig, reason)
	}
	if signaled != 0 {
		t.Fatalf("expected 0 signals on strike 1, got %d", signaled)
	}

	// Strike 2: triggers L4 reset & persists cooldown state
	if trig, reason := cb.EvaluateShellSockTick(snap); !trig || reason != "triggered" {
		t.Fatalf("expected triggered on strike 2, got trig=%v reason=%q", trig, reason)
	}
	if signaled != 1 {
		t.Fatalf("expected 1 SIGTERM signal, got %d", signaled)
	}

	// 5. Subsequent tick within cooldown must be blocked by L4 cooldown gate
	now = now.Add(10 * time.Second)
	if trig, reason := cb.EvaluateShellSockTick(snap); trig || reason != "cooldown" {
		t.Fatalf("expected cooldown block after reset, got trig=%v reason=%q", trig, reason)
	}
	if signaled != 1 {
		t.Fatalf("expected still 1 signal during cooldown, got %d", signaled)
	}
}
