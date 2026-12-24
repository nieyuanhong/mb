//go:build !linux

package main

import (
	"context"
	"fmt"
)

func startLockedPID1Monitor(ctx context.Context, guard *localJobGuard) {}

func piggybackPIDCheck(subcmd string) {}

func cmdGuardLocal(args []string) {
	fmt.Println("mb guard: local PID 1 cgroup guard is Linux-only (use 'mb guard -to <linux-node> status|kill|release-ballast|reset' for remote rescue)")
}
