//go:build linux

package worker

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/nieyuanhong/mb/internal/protocol"
)

func TestGuardPurgeProtectsInfraAndAncestors(t *testing.T) {
	procRoot := t.TempDir()
	uid := os.Getuid()
	writeFakeProc := func(pid, ppid int, comm, state, cmdline string, procUID int) {
		dir := filepath.Join(procRoot, fmt.Sprintf("%d", pid))
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatal(err)
		}
		stat := fmt.Sprintf("%d (%s) %s %d 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 0 0 0\n", pid, comm, state, ppid)
		status := fmt.Sprintf("Name:\t%s\nState:\t%s\nUid:\t%d\t%d\t%d\t%d\nThreads:\t2\n", comm, state, procUID, procUID, procUID, procUID)
		_ = os.WriteFile(filepath.Join(dir, "stat"), []byte(stat), 0644)
		_ = os.WriteFile(filepath.Join(dir, "status"), []byte(status), 0644)
		_ = os.WriteFile(filepath.Join(dir, "cmdline"), []byte(cmdline), 0644)
	}

	writeFakeProc(1, 0, "shell_wrapper.p", "S", "/bin/shell_wrapper.p", uid)
	writeFakeProc(20, 1, "bash", "S", "bash /home/spark/.local/bin/spark-rescue-worker.sh", uid)
	writeFakeProc(21, 20, "mb-worker", "S", "/home/spark/.local/bin/mb-worker", uid)
	writeFakeProc(22, 21, "sleep", "S", "sleep infinity", uid) // ballast
	writeFakeProc(30, 1, "mb", "S", "mb test watch -daemon", uid)
	writeFakeProc(31, 1, "plyfs-fuse-over", "S", "plyfs-fuse-overlay", uid)
	writeFakeProc(32, 1, "sandbox_bridge_", "S", "sandbox_bridge_daemon", uid)
	writeFakeProc(33, 1, "vmaas_tiered_fs", "S", "vmaas_tiered_fs", uid)
	writeFakeProc(34, 1, "bash", "S", "bash /home/spark/scripts/spark-disk-gc.sh --daemon 900", uid)
	writeFakeProc(40, 1, "cargo", "R", "cargo build --workspace", uid)
	writeFakeProc(41, 40, "rustc", "R", "rustc --crate-name plyx", uid)
	writeFakeProc(50, 1, "root-daemon", "S", "/usr/sbin/sshd", 0)

	ballast := map[int]struct{}{22: {}}
	purged, prot, msg := purgeRunawayProcs(procRoot, 21, uid, ballast, "", true)
	t.Logf("dry-run result: %s", msg)
	if len(purged) != 2 {
		t.Fatalf("expected exactly 2 purge targets (cargo+rustc), got %d: %+v", len(purged), purged)
	}
	if prot < 9 {
		t.Fatalf("expected >= 9 protected infra/ancestor/uid processes, got %d", prot)
	}
	for _, p := range purged {
		if p.PID != 40 && p.PID != 41 {
			t.Fatalf("unexpected protected process targeted: %+v", p)
		}
	}

	// Verify -match cascades to non-protected descendants (cargo -> rustc)
	matchPurged, _, matchMsg := purgeRunawayProcs(procRoot, 21, uid, ballast, "cargo", true)
	t.Logf("match dry-run result: %s", matchMsg)
	if len(matchPurged) != 2 {
		t.Fatalf("expected -match cargo to cascade to cargo+rustc (2 procs), got %d: %+v", len(matchPurged), matchPurged)
	}
}

func TestGuardPurgeRealRunawayForkSubtree(t *testing.T) {
	token := fmt.Sprintf("mb_purge_selftest_%d", time.Now().UnixNano())

	// 1. Start a REAL runaway spawning loop (parent carries token in argv[1]; spawned sleep children do NOT)
	storm := exec.Command("sh", "-c", "while true; do sleep 30 & sleep 0.04; done", "mb-storm", token)
	storm.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := storm.Start(); err != nil {
		t.Fatalf("start storm: %v", err)
	}
	defer func() {
		_ = syscall.Kill(-storm.Process.Pid, syscall.SIGKILL)
		_ = storm.Wait()
	}()

	// 2. Start an UNRELATED survivor process (must NOT be killed by match-scoped purge)
	survivor := exec.Command("sleep", "30")
	if err := survivor.Start(); err != nil {
		t.Fatalf("start survivor: %v", err)
	}
	defer func() {
		_ = survivor.Process.Kill()
		_ = survivor.Wait()
	}()

	// Wait for runaway loop to spawn several children
	time.Sleep(250 * time.Millisecond)

	// 3. Execute zero-fork handleGuard(action="purge", match=token)
	w := &Worker{cfg: Config{NodeName: "test-spark"}}
	raw, _ := json.Marshal(protocol.GuardRequest{
		Action: "purge",
		Match:  token,
	})
	resp, _ := w.handleGuard(raw)
	t.Logf("real purge resp: ok=%v triggered=%v msg=%s", resp.OK, resp.Triggered, resp.Message)
	if !resp.OK || !resp.Triggered {
		t.Fatalf("expected purge ok & triggered, got %+v", resp)
	}
	if len(resp.TopProcs) < 2 {
		t.Fatalf("expected >=2 processes purged (parent + spawned children), got %d: %+v", len(resp.TopProcs), resp.TopProcs)
	}

	// Reap storm parent and confirm ZERO storm-token processes remain alive
	_ = storm.Wait()
	time.Sleep(100 * time.Millisecond)
	remaining, _, _ := purgeRunawayProcs("/proc", os.Getpid(), os.Getuid(), nil, token, true)
	if len(remaining) != 0 {
		t.Fatalf("expected 0 remaining storm processes after purge, got %d: %+v", len(remaining), remaining)
	}

	// Confirm unrelated survivor is STILL alive
	if err := syscall.Kill(survivor.Process.Pid, 0); err != nil {
		t.Fatalf("unrelated survivor process was killed! err=%v", err)
	}
}
