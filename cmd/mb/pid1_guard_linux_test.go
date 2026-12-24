//go:build linux

package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nieyuanhong/mb/internal/worker"
)

func setupFakeProc1(t *testing.T, comm, sigCgtHex string) string {
	t.Helper()
	procRoot := t.TempDir()
	p1 := filepath.Join(procRoot, "1")
	if err := os.MkdirAll(p1, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(p1, "comm"), []byte(comm+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	status := "Name:\t" + comm + "\nState:\tS (sleeping)\nSigIgn:\t0000000001001000\nSigCgt:\t" + sigCgtHex + "\n"
	if err := os.WriteFile(filepath.Join(p1, "status"), []byte(status), 0644); err != nil {
		t.Fatal(err)
	}
	return procRoot
}

func TestPID1InspectTargetSafety(t *testing.T) {
	// Valid sandbox shell_wrapper.p with SIGTERM (0x4000) in SigCgt.
	cb := newPID1CircuitBreaker()
	cb.procRoot = setupFakeProc1(t, "shell_wrapper.p", "00000001000044ea")
	comm, sigOK, safe := cb.inspectPID1()
	if comm != "shell_wrapper.p" || !sigOK || !safe {
		t.Fatalf("expected safe target, got comm=%q sigOK=%v safe=%v", comm, sigOK, safe)
	}

	// Missing SIGTERM bit in SigCgt -> must block!
	cb.procRoot = setupFakeProc1(t, "shell_wrapper.p", "00000001000004ea")
	_, sigOK, safe = cb.inspectPID1()
	if sigOK || safe {
		t.Fatalf("expected block when SIGTERM not caught, got sigOK=%v safe=%v", sigOK, safe)
	}

	// Real init / systemd -> must block even if allowedComm is overridden!
	cb.allowedComm = "systemd"
	cb.procRoot = setupFakeProc1(t, "systemd", "00000001000044ea")
	_, _, safe = cb.inspectPID1()
	if safe {
		t.Fatalf("expected systemd to be unconditionally denied")
	}
}

func TestPID1CircuitBreakerFailClosedOnEmptyOrCorruptState(t *testing.T) {
	dir := t.TempDir()
	stateFile := filepath.Join(dir, "reset.state")
	// Empty 0-byte state file MUST be treated as corrupt (fail-closed).
	if err := os.WriteFile(stateFile, []byte{}, 0644); err != nil {
		t.Fatal(err)
	}

	signaled := false
	cb := newPID1CircuitBreaker()
	cb.procRoot = setupFakeProc1(t, "shell_wrapper.p", "00000001000044ea")
	cb.stateFile = stateFile
	cb.disableFile = filepath.Join(dir, "reset.disable")
	cb.autoReset = true
	cb.drainFUSE = func() int { return 0 }
	cb.signalPID1 = func() error { signaled = true; return nil }

	snap := worker.ResourceSnapshot{PidsValid: true, PidsCurrent: 9000, PidsMax: 9435, PidsUsedPct: 95.4}
	triggered, reason := cb.AttemptReset("auto", snap, 8500)
	if triggered || signaled || reason != "state_file_corrupt" {
		t.Fatalf("expected fail-closed on empty state file, got triggered=%v signaled=%v reason=%q", triggered, signaled, reason)
	}

	// Corrupt garbage content -> fail-closed.
	if err := os.WriteFile(stateFile, []byte("not-a-valid-state\n"), 0644); err != nil {
		t.Fatal(err)
	}
	triggered, reason = cb.AttemptReset("auto", snap, 8500)
	if triggered || signaled || reason != "state_file_corrupt" {
		t.Fatalf("expected fail-closed on corrupt state file, got triggered=%v signaled=%v reason=%q", triggered, signaled, reason)
	}
}

func TestPID1CircuitBreakerStrikesCooldownAndHourlyCap(t *testing.T) {
	dir := t.TempDir()
	now := time.Unix(1700000000, 0)
	drained := 0
	signals := 0

	cb := newPID1CircuitBreaker()
	cb.procRoot = setupFakeProc1(t, "shell_wrapper.p", "00000001000044ea")
	cb.stateFile = filepath.Join(dir, "reset.state")
	cb.disableFile = filepath.Join(dir, "reset.disable")
	cb.autoReset = true
	cb.requiredStrikes = 2
	cb.cooldownSec = 1800
	cb.maxPerHour = 2
	cb.nowFn = func() time.Time { return now }
	cb.drainFUSE = func() int { drained++; return 1 }
	cb.signalPID1 = func() error { signals++; return nil }

	snap := worker.ResourceSnapshot{PidsValid: true, PidsCurrent: 8600, PidsMax: 9435, PidsUsedPct: 91.1}

	// Strike 1: should not trigger yet.
	triggered, reason := cb.EvaluateAutoTick(snap, 8200)
	if triggered || signals != 0 || reason != "strike_1_of_2" {
		t.Fatalf("strike 1 unexpected: triggered=%v signals=%d reason=%q", triggered, signals, reason)
	}

	// Strike 2 (non-decreasing zombies): should drain FUSE and signal PID 1.
	triggered, reason = cb.EvaluateAutoTick(snap, 8200)
	if !triggered || signals != 1 || drained != 1 || reason != "triggered" {
		t.Fatalf("strike 2 expected trigger: triggered=%v signals=%d drained=%d reason=%q", triggered, signals, drained, reason)
	}

	// Immediately again (inside 1800s cooldown): must be blocked.
	now = now.Add(10 * time.Minute)
	triggered, reason = cb.EvaluateAutoTick(snap, 8300)
	if triggered || signals != 1 || reason != "cooldown" {
		t.Fatalf("expected cooldown block, got triggered=%v signals=%d reason=%q", triggered, signals, reason)
	}

	// Advance past cooldown (31 min): 2nd reset within same hour succeeds.
	now = now.Add(21 * time.Minute)
	triggered, reason = cb.EvaluateAutoTick(snap, 8300)
	if !triggered || signals != 2 || reason != "triggered" {
		t.Fatalf("expected 2nd trigger after cooldown, got triggered=%v signals=%d reason=%q", triggered, signals, reason)
	}

	// Advance past cooldown again (still inside 1h rolling window? 31+31=62m -> new window).
	// Test hourly cap explicitly by writing WinCount=2 within current window.
	if err := cb.writeStateAtomic(pid1ResetState{LastEpoch: now.Unix() - 2000, WinStart: now.Unix() - 2500, WinCount: 2}); err != nil {
		t.Fatal(err)
	}
	triggered, reason = cb.AttemptReset("auto", snap, 8300)
	if triggered || reason != "hourly_cap_reached" {
		t.Fatalf("expected hourly cap block, got triggered=%v reason=%q", triggered, reason)
	}

	// Disable file blocks auto reset.
	if err := os.WriteFile(cb.disableFile, []byte("1\n"), 0644); err != nil {
		t.Fatal(err)
	}
	triggered, reason = cb.AttemptReset("auto", snap, 8300)
	if triggered || reason != "disable_file_present" {
		t.Fatalf("expected disable file block, got triggered=%v reason=%q", triggered, reason)
	}
}

func TestScanProcZombiesCountsPPID1(t *testing.T) {
	procRoot := t.TempDir()
	mkProc := func(pid, state, ppid string) {
		dir := filepath.Join(procRoot, pid)
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatal(err)
		}
		content := "Name:\tbash\nState:\t" + state + "\nPPid:\t" + ppid + "\n"
		if err := os.WriteFile(filepath.Join(dir, "status"), []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}
	mkProc("100", "Z (zombie)", "1")
	mkProc("101", "Z (zombie)", "1")
	mkProc("102", "Z (zombie)", "42")
	mkProc("103", "S (sleeping)", "1")

	reaped, totalZ, ppid1Z := scanProcZombies(procRoot, 9999, nil, false)
	if reaped != 0 || totalZ != 3 || ppid1Z != 2 {
		t.Fatalf("expected reaped=0 totalZ=3 ppid1Z=2, got reaped=%d totalZ=%d ppid1Z=%d", reaped, totalZ, ppid1Z)
	}
}
