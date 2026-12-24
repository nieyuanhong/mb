//go:build windows

package worker

import (
	"syscall"
	"unsafe"
)

// ResourceSnapshot captures lightweight host memory, load, and cgroup PID watermarks with zero external deps.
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

// SampleSystemResources returns a snapshot of host memory watermarks (cgroup PIDs are N/A on Windows).
func SampleSystemResources() ResourceSnapshot {
	return sampleSystemResources()
}

// SampleCgroupPidsFrom is a no-op on Windows.
func SampleCgroupPidsFrom(dir string) (cur, maxVal int64, pct float64, ok bool) {
	return 0, 0, 0, false
}

type memoryStatusEx struct {
	dwLength                uint32
	dwMemoryLoad            uint32
	ullTotalPhys            uint64
	ullAvailPhys            uint64
	ullTotalPageFile        uint64
	ullAvailPageFile        uint64
	ullTotalVirtual         uint64
	ullAvailVirtual         uint64
	ullAvailExtendedVirtual uint64
}

var (
	modKernel32              = syscall.NewLazyDLL("kernel32.dll")
	procGlobalMemoryStatusEx = modKernel32.NewProc("GlobalMemoryStatusEx")
)

func sampleSystemResources() ResourceSnapshot {
	var st memoryStatusEx
	st.dwLength = uint32(unsafe.Sizeof(st))
	r1, _, _ := procGlobalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&st)))
	if r1 == 0 || st.ullTotalPhys == 0 {
		return ResourceSnapshot{}
	}
	availMB := int64(st.ullAvailPhys / (1024 * 1024))
	usedPct := float64(st.ullTotalPhys-st.ullAvailPhys) * 100.0 / float64(st.ullTotalPhys)
	return ResourceSnapshot{
		MemUsedPct: usedPct,
		MemAvailMB: availMB,
		Valid:      true,
	}
}
