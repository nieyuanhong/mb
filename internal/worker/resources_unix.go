//go:build !windows

package worker

import (
	"os"
	"strconv"
	"strings"
)

// ResourceSnapshot captures lightweight host memory and load watermarks with zero external deps.
type ResourceSnapshot struct {
	MemUsedPct float64
	MemAvailMB int64
	Load1      float64
	Valid      bool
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

	return snap
}
