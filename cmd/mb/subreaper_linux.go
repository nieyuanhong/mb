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
	reaped, _, _ := scanAndReapZombies(isManaged)
	return reaped
}

// scanAndReapZombies performs a single zero-fork /proc scan that both reaps
// orphaned zombies reparented to os.Getpid() and counts total + PPID=1 zombies.
func scanAndReapZombies(isManaged func(int) bool) (reaped int, totalZombies int, ppid1Zombies int) {
	return scanProcZombies("/proc", os.Getpid(), isManaged, true)
}

// countZombiesSnapshot performs a read-only zero-fork /proc scan for total and PPID=1 zombies.
func countZombiesSnapshot() (totalZombies int, ppid1Zombies int) {
	_, totalZombies, ppid1Zombies = scanProcZombies("/proc", os.Getpid(), nil, false)
	return totalZombies, ppid1Zombies
}

func scanProcZombies(procRoot string, selfPID int, isManaged func(int) bool, doReap bool) (reaped int, totalZombies int, ppid1Zombies int) {
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return 0, 0, 0
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 1 || pid == selfPID {
			continue
		}
		ppid, isZombie := readProcPPidAndZombie(filepath.Join(procRoot, entry.Name(), "status"))
		if !isZombie {
			continue
		}
		totalZombies++
		if ppid == 1 {
			ppid1Zombies++
			continue
		}
		if !doReap || ppid != selfPID {
			continue
		}
		if isManaged != nil && isManaged(pid) {
			continue
		}
		var ws syscall.WaitStatus
		wpid, err := syscall.Wait4(pid, &ws, syscall.WNOHANG, nil)
		if err == nil && wpid == pid {
			reaped++
		}
	}
	return reaped, totalZombies, ppid1Zombies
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
