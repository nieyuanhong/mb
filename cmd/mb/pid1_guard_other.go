//go:build !linux

package main

import (
	"context"
	"fmt"
)

func startLockedPID1Monitor(ctx context.Context, guard *localJobGuard) {}

func piggybackPIDCheck(subcmd string) {}

func cmdGuard(args []string) {
	fmt.Println("mb guard: PID 1 cgroup guard is only supported on Linux")
}
