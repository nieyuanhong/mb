//go:build linux

package worker

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/nieyuanhong/mb/internal/protocol"
)

func setupFakeProc(t *testing.T, pid1Comm string, sigCgtHex string) string {
	t.Helper()
	root := t.TempDir()
	mk := func(pid, comm, stat, status string) {
		dir := filepath.Join(root, pid)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if comm != "" {
			if err := os.WriteFile(filepath.Join(dir, "comm"), []byte(comm+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if stat != "" {
			if err := os.WriteFile(filepath.Join(dir, "stat"), []byte(stat+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if status != "" {
			if err := os.WriteFile(filepath.Join(dir, "status"), []byte(status), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}

	mk("1", pid1Comm, "1 ("+pid1Comm+") S 0 1 1", "Name:\t"+pid1Comm+"\nThreads:\t2\nSigCgt:\t"+sigCgtHex+"\n")
	mk("100", "heavy-app", "100 (heavy-app) S 1 100 100", "Name:\theavy-app\nThreads:\t32\n")
	mk("101", "light-app", "101 (light-app) S 1 101 101", "Name:\tlight-app\nThreads:\t4\n")
	mk("200", "defunct1", "200 (defunct1) Z 1 200 200", "Name:\tdefunct1\nThreads:\t1\n")
	mk("201", "defunct2", "201 (defunct2) Z 100 201 201", "Name:\tdefunct2\nThreads:\t1\n")
	return root
}

func TestHandleGuardStatusAndTopProcs(t *testing.T) {
	procRoot := setupFakeProc(t, "shell_wrapper.p", "00000001000044ea")
	w := &Worker{
		cfg:           Config{NodeName: "spark"},
		guardProcRoot: procRoot,
		resourceSampler: func() ResourceSnapshot {
			return ResourceSnapshot{PidsValid: true, PidsCurrent: 120, PidsMax: 9435, PidsUsedPct: 1.27}
		},
	}

	body, _ := json.Marshal(protocol.GuardRequest{Action: "status"})
	resp, post := w.handleGuard(body)
	if post != nil {
		t.Fatalf("expected nil postReply for status")
	}
	if !resp.OK || resp.ZombiesTotal != 2 || resp.ZombiePPID1 != 1 {
		t.Fatalf("unexpected status resp: %+v", resp)
	}
	if !resp.PID1TargetSafe || resp.PID1Comm != "shell_wrapper.p" || !resp.PID1SigtermOK {
		t.Fatalf("expected safe PID 1, got %+v", resp)
	}
	if len(resp.TopProcs) < 2 || resp.TopProcs[0].PID != 100 || resp.TopProcs[0].Threads != 32 {
		t.Fatalf("expected heavy-app (32 threads) first, got %+v", resp.TopProcs)
	}
}

func TestHandleGuardResetFailClosedOnSystemd(t *testing.T) {
	procRoot := setupFakeProc(t, "systemd", "00000001000044ea")
	w := &Worker{
		cfg:           Config{NodeName: "prod"},
		guardProcRoot: procRoot,
		resourceSampler: func() ResourceSnapshot {
			return ResourceSnapshot{PidsValid: true, PidsCurrent: 50, PidsMax: 1000, PidsUsedPct: 5.0}
		},
	}

	body, _ := json.Marshal(protocol.GuardRequest{Action: "reset"})
	resp, post := w.handleGuard(body)
	if resp.OK || post != nil {
		t.Fatalf("expected fail-closed refusal on systemd, got ok=%v post=%v err=%s", resp.OK, post != nil, resp.Error)
	}
}

func TestHandleGuardKillRefusesSelfAndPID1(t *testing.T) {
	procRoot := setupFakeProc(t, "shell_wrapper.p", "00000001000044ea")
	w := &Worker{
		cfg:           Config{NodeName: "spark"},
		guardProcRoot: procRoot,
		resourceSampler: func() ResourceSnapshot {
			return ResourceSnapshot{}
		},
	}

	for _, badPID := range []int{0, 1, os.Getpid()} {
		body, _ := json.Marshal(protocol.GuardRequest{Action: "kill", PID: badPID, Signal: "KILL"})
		resp, _ := w.handleGuard(body)
		if resp.OK {
			t.Fatalf("expected refusal for pid=%d, got ok=true", badPID)
		}
	}
}

func TestHandleGuardResetDryRunSafe(t *testing.T) {
	procRoot := setupFakeProc(t, "shell_wrapper.p", "00000001000044ea")
	w := &Worker{
		cfg:           Config{NodeName: "spark"},
		guardProcRoot: procRoot,
		resourceSampler: func() ResourceSnapshot {
			return ResourceSnapshot{PidsValid: true, PidsCurrent: 80, PidsMax: 9435, PidsUsedPct: 0.8}
		},
	}

	body, _ := json.Marshal(protocol.GuardRequest{Action: "reset", DryRun: true})
	resp, post := w.handleGuard(body)
	if !resp.OK || resp.Triggered || post != nil {
		t.Fatalf("expected dry-run ok without triggering, got %+v post=%v", resp, post != nil)
	}
}
