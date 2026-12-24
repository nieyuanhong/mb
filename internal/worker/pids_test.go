//go:build !windows

package worker

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSampleCgroupPidsFrom(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "pids.current"), []byte("5661\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "pids.max"), []byte("9435\n"), 0644); err != nil {
		t.Fatal(err)
	}
	cur, maxVal, pct, ok := SampleCgroupPidsFrom(dir)
	if !ok {
		t.Fatalf("expected ok=true, got false")
	}
	if cur != 5661 || maxVal != 9435 {
		t.Fatalf("unexpected cur/max: %d/%d", cur, maxVal)
	}
	if pct < 59.9 || pct > 60.1 {
		t.Fatalf("expected ~60.0%%, got %.2f%%", pct)
	}

	if err := os.WriteFile(filepath.Join(dir, "pids.max"), []byte("max\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, _, _, ok := SampleCgroupPidsFrom(dir); ok {
		t.Fatalf("expected ok=false for pids.max=max")
	}
}

func TestWorkerMaxPidsPctAdmissionGuard(t *testing.T) {
	w := &Worker{
		cfg: Config{
			NodeName:      "test-node",
			Concurrency:   4,
			MaxMemPct:     90.0,
			MinAvailMemMB: 512,
			MaxPidsPct:    60.0,
		},
		sem:      make(chan struct{}, 4),
		lightSem: make(chan struct{}, 16),
		resourceSampler: func() ResourceSnapshot {
			return ResourceSnapshot{
				Valid:       true,
				MemUsedPct:  30.0,
				MemAvailMB:  4096,
				PidsValid:   true,
				PidsCurrent: 6000,
				PidsMax:     9435,
				PidsUsedPct: 63.6,
			}
		},
	}

	if rel, busy := w.acquireSlot(context.Background(), "normal"); rel != nil || !strings.Contains(busy, "cgroup PID pressure") {
		t.Fatalf("expected normal task rejected on PID pressure, got acquired=%v busy=%q", rel != nil, busy)
	}
	if rel, busy := w.acquireSlot(context.Background(), "heavy"); rel != nil || !strings.Contains(busy, "cgroup PID pressure") {
		t.Fatalf("expected heavy task rejected on PID pressure, got acquired=%v busy=%q", rel != nil, busy)
	}

	rel, busy := w.acquireSlot(context.Background(), "light")
	if rel == nil || busy != "" {
		t.Fatalf("expected light fast-lane task allowed under PID pressure, got busy=%q", busy)
	}
	rel()

	ping := w.handlePing()
	if ping.PidsCurrent != 6000 || ping.PidsMax != 9435 || ping.PidsUsedPct < 63.5 {
		t.Fatalf("expected ping PID telemetry, got %+v", ping)
	}
}

func TestCountPGIDThreadsFromMockProc(t *testing.T) {
	procDir := t.TempDir()
	mkProc := func(pid, stat, status string) {
		pdir := filepath.Join(procDir, pid)
		if err := os.MkdirAll(pdir, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(pdir, "stat"), []byte(stat), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(pdir, "status"), []byte(status), 0644); err != nil {
			t.Fatal(err)
		}
	}
	mkProc("1001", "1001 (my (build) cmd) S 1 1001 1001 0 -1 0\n", "Name:\tbuild\nThreads:\t4\n")
	mkProc("1002", "1002 (rustc) R 1001 1001 1001 0 -1 0\n", "Name:\trustc\nThreads:\t12\n")
	mkProc("2001", "2001 (bash) S 1 2001 2001 0 -1 0\n", "Name:\tbash\nThreads:\t2\n")

	counts := countPGIDThreadsFrom(procDir, map[int]struct{}{1001: {}, 2001: {}})
	if counts[1001] != 16 {
		t.Fatalf("expected pgid 1001 threads=16, got %d", counts[1001])
	}
	if counts[2001] != 2 {
		t.Fatalf("expected pgid 2001 threads=2, got %d", counts[2001])
	}
}
