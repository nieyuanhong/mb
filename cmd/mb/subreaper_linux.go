//go:build linux

package main

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

const prSetChildSubreaper = 36

// enableChildSubreaper registers this process as a Linux child subreaper so any
// orphaned descendant spawned by local jobs is reparented to mb instead of an
// init/PID 1 wrapper that may not reap zombies.
func enableChildSubreaper() error {
	_, _, errno := syscall.Syscall(syscall.SYS_PRCTL, prSetChildSubreaper, 1, 0)
	if errno != 0 {
		return errno
	}
	return nil
}

// reapOrphanZombies scans /proc without forking for zombie children whose PPid
// is os.Getpid() and skips any PID actively managed by exec.Cmd.Wait (isManaged).
// Reaping by explicit PID avoids racing with Go's os/exec Wait calls.
func reapOrphanZombies(isManaged func(int) bool) int {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return 0
	}
	selfPID := os.Getpid()
	reaped := 0
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 1 || pid == selfPID {
			continue
		}
		if isManaged != nil && isManaged(pid) {
			continue
		}
		ppid, isZombie := readProcPPidAndZombie(filepath.Join("/proc", entry.Name(), "status"))
		if !isZombie || ppid != selfPID {
			continue
		}
		var ws syscall.WaitStatus
		wpid, err := syscall.Wait4(pid, &ws, syscall.WNOHANG, nil)
		if err == nil && wpid == pid {
			reaped++
		}
	}
	return reaped
}

func readProcPPidAndZombie(statusPath string) (ppid int, isZombie bool) {
	raw, err := os.ReadFile(statusPath)
	if err != nil {
		return 0, false
	}
	gotState := false
	gotPPid := false
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "State:") {
			fields := strings.Fields(strings.TrimPrefix(line, "State:"))
			if len(fields) > 0 && fields[0] == "Z" {
				isZombie = true
			}
			gotState = true
		} else if strings.HasPrefix(line, "PPid:") {
			val := strings.TrimSpace(strings.TrimPrefix(line, "PPid:"))
			if v, err := strconv.Atoi(val); err == nil {
				ppid = v
			}
			gotPPid = true
		}
		if gotState && gotPPid {
			break
		}
	}
	return ppid, isZombie
}
