//go:build !windows

package worker

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// ResourceSnapshot captures lightweight host memory, load, and cgroup v2 PID watermarks with zero external deps.
type ResourceSnapshot struct {
	MemUsedPct  float64
	MemAvailMB  int64
	Load1       float64
	Valid       bool
	PidsCurrent int64
	PidsMax     int64
	PidsUsedPct float64
	PidsValid   bool
}

// SampleSystemResources returns a zero-fork snapshot of host memory, load, and cgroup v2 PID usage.
func SampleSystemResources() ResourceSnapshot {
	return sampleSystemResources()
}

// SampleCgroupPidsFrom reads pids.current and pids.max from a cgroup v2 directory (zero fork).
// Returns ok=false if pids.max is "max" (unlimited), unreadable, or <= 0.
func SampleCgroupPidsFrom(dir string) (cur, maxVal int64, pct float64, ok bool) {
	if strings.TrimSpace(dir) == "" {
		return 0, 0, 0, false
	}
	rawCur, err := os.ReadFile(filepath.Join(dir, "pids.current"))
	if err != nil {
		return 0, 0, 0, false
	}
	rawMax, err := os.ReadFile(filepath.Join(dir, "pids.max"))
	if err != nil {
		return 0, 0, 0, false
	}
	curStr := strings.TrimSpace(string(rawCur))
	maxStr := strings.TrimSpace(string(rawMax))
	if maxStr == "" || strings.EqualFold(maxStr, "max") {
		return 0, 0, 0, false
	}
	cur, err = strconv.ParseInt(curStr, 10, 64)
	if err != nil || cur < 0 {
		return 0, 0, 0, false
	}
	maxVal, err = strconv.ParseInt(maxStr, 10, 64)
	if err != nil || maxVal <= 0 {
		return 0, 0, 0, false
	}
	pct = float64(cur) * 100.0 / float64(maxVal)
	return cur, maxVal, pct, true
}

func detectCgroupV2Pids() (cur, maxVal int64, pct float64, ok bool) {
	// 1. Resolve current process cgroup v2 path from /proc/self/cgroup (line "0::<rel>")
	//    and walk up parent directories if an inner leaf has pids.max == "max".
	if raw, err := os.ReadFile("/proc/self/cgroup"); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			if !strings.HasPrefix(line, "0::") {
				continue
			}
			rel := strings.TrimSpace(strings.TrimPrefix(line, "0::"))
			rel = strings.TrimPrefix(rel, "/")
			dir := "/sys/fs/cgroup"
			if rel != "" {
				dir = filepath.Join("/sys/fs/cgroup", rel)
			}
			for {
				if c, m, p, valid := SampleCgroupPidsFrom(dir); valid {
					return c, m, p, true
				}
				clean := filepath.Clean(dir)
				if clean == "/sys/fs/cgroup" || clean == "/" || clean == "." {
					break
				}
				dir = filepath.Dir(clean)
			}
		}
	}
	// 2. Fallback to common container workload scope & root cgroup v2.
	for _, dir := range []string{
		"/sys/fs/cgroup/workload.slice/runc-workload.scope",
		"/sys/fs/cgroup",
	} {
		if c, m, p, valid := SampleCgroupPidsFrom(dir); valid {
			return c, m, p, true
		}
	}
	return 0, 0, 0, false
}

func sampleSystemResources() ResourceSnapshot {
	var snap ResourceSnapshot

	if raw, err := os.ReadFile("/proc/meminfo"); err == nil {
		var totalKB, availKB, freeKB, buffersKB, cachedKB int64
		for _, line := range strings.Split(string(raw), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			val, err := strconv.ParseInt(fields[1], 10, 64)
			if err != nil {
				continue
			}
			switch fields[0] {
			case "MemTotal:":
				totalKB = val
			case "MemAvailable:":
				availKB = val
			case "MemFree:":
				freeKB = val
			case "Buffers:":
				buffersKB = val
			case "Cached:":
				cachedKB = val
			}
		}
		if totalKB > 0 {
			if availKB <= 0 {
				availKB = freeKB + buffersKB + cachedKB
			}
			if availKB > totalKB {
				availKB = totalKB
			}
			snap.MemAvailMB = availKB / 1024
			snap.MemUsedPct = float64(totalKB-availKB) * 100.0 / float64(totalKB)
			snap.Valid = true
		}
	}

	if raw, err := os.ReadFile("/proc/loadavg"); err == nil {
		fields := strings.Fields(string(raw))
		if len(fields) >= 1 {
			if l1, err := strconv.ParseFloat(fields[0], 64); err == nil {
				snap.Load1 = l1
			}
		}
	}

	if cur, maxVal, pct, ok := detectCgroupV2Pids(); ok {
		snap.PidsCurrent = cur
		snap.PidsMax = maxVal
		snap.PidsUsedPct = pct
		snap.PidsValid = true
	}

	return snap
}
