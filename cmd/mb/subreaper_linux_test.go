//go:build linux

package main

import (
	"os/exec"
	"testing"
	"time"
)

func TestChildSubreaperReapsOrphanGrandchild(t *testing.T) {
	if err := enableChildSubreaper(); err != nil {
		t.Fatalf("enableChildSubreaper failed: %v", err)
	}

	// Spawn a short-lived parent shell that spawns a background grandchild and exits immediately.
	// With PR_SET_CHILD_SUBREAPER active, the grandchild is reparented to this test process.
	cmd := exec.Command("sh", "-c", "(sleep 0.15) &")
	if err := cmd.Run(); err != nil {
		t.Fatalf("parent shell failed: %v", err)
	}

	// Wait briefly for the reparented grandchild to exit and turn into a zombie child of us.
	deadline := time.Now().Add(3 * time.Second)
	totalReaped := 0
	for time.Now().Before(deadline) {
		n := reapOrphanZombies(nil)
		totalReaped += n
		if totalReaped > 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if totalReaped == 0 {
		t.Fatalf("expected subreaper to reap at least 1 orphaned grandchild zombie, got 0")
	}
}
