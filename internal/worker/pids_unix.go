//go:build !windows

package worker

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// ConfigureLocalCmd configures process-group isolation (Setpgid), WaitDelay,
// and zero-fork process-group SIGKILL cancellation on Unix local test commands.
func ConfigureLocalCmd(c *exec.Cmd) {
	configureCmd(c)
}

// KillProcessGroup sends SIGKILL to the entire process group (-pgid) without forking.
func KillProcessGroup(pgid int) error {
	if pgid <= 0 {
		return nil
	}
	err := syscall.Kill(-pgid, syscall.SIGKILL)
	if errors.Is(err, syscall.ESRCH) {
		return nil
	}
	return err
}

// IsEAGAIN reports whether err wraps syscall.EAGAIN (e.g. fork/exec: resource temporarily unavailable).
func IsEAGAIN(err error) bool {
	return errors.Is(err, syscall.EAGAIN)
}

// CountPGIDThreads sums live thread counts for each requested PGID by reading /proc
// directly with zero subprocess forks.
func CountPGIDThreads(pgids map[int]struct{}) map[int]int {
	return countPGIDThreadsFrom("/proc", pgids)
}

func countPGIDThreadsFrom(procRoot string, pgids map[int]struct{}) map[int]int {
	counts := make(map[int]int, len(pgids))
	if len(pgids) == 0 {
		return counts
	}
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return counts
	}
	for _, entry := range entries {
		name := entry.Name()
		if len(name) == 0 || name[0] < '0' || name[0] > '9' {
			continue
		}
		if _, err := strconv.Atoi(name); err != nil {
			continue
		}
		statRaw, err := os.ReadFile(filepath.Join(procRoot, name, "stat"))
		if err != nil {
			continue
		}
		pgid, ok := parseProcStatPGID(string(statRaw))
		if !ok {
			continue
		}
		if _, wanted := pgids[pgid]; !wanted {
			continue
		}
		threads := 1
		if statusRaw, err := os.ReadFile(filepath.Join(procRoot, name, "status")); err == nil {
			if t := parseProcStatusThreads(string(statusRaw)); t > 0 {
				threads = t
			}
		}
		counts[pgid] += threads
	}
	return counts
}

// parseProcStatPGID extracts field 5 (pgrp) from /proc/<pid>/stat, handling spaces/parens in comm.
func parseProcStatPGID(stat string) (int, bool) {
	idx := strings.LastIndexByte(stat, ')')
	if idx < 0 || idx+2 >= len(stat) {
		return 0, false
	}
	fields := strings.Fields(stat[idx+2:])
	// fields[0]=state (field 3), fields[1]=ppid (field 4), fields[2]=pgrp (field 5)
	if len(fields) < 3 {
		return 0, false
	}
	pgid, err := strconv.Atoi(fields[2])
	if err != nil || pgid <= 0 {
		return 0, false
	}
	return pgid, true
}

func parseProcStatusThreads(status string) int {
	for _, line := range strings.Split(status, "\n") {
		if !strings.HasPrefix(line, "Threads:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 {
			if n, err := strconv.Atoi(fields[1]); err == nil && n > 0 {
				return n
			}
		}
		break
	}
	return 0
}
