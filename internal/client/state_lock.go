package client

import (
	"os"
	"path/filepath"
	"time"
)

const (
	stateLockWaitMax  = 2 * time.Second
	stateLockStaleAge = 10 * time.Second
)

// withStateLock acquires a short-lived cross-process atomic lock file beside stateFile
// so concurrent mb CLI processes and goroutines never suffer TOCTOU slot overshoot or
// lost-update races on RouteState. Never hold this lock across network I/O.
func withStateLock(stateFile string, fn func()) {
	if stateFile == "" {
		fn()
		return
	}
	_ = os.MkdirAll(filepath.Dir(stateFile), 0o700)
	lockPath := stateFile + ".lock"
	deadline := time.Now().Add(stateLockWaitMax)
	acquired := false

	for time.Now().Before(deadline) {
		f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			_ = f.Close()
			acquired = true
			break
		}
		// Reclaim abandoned lock file left by a crashed process.
		if info, sErr := os.Stat(lockPath); sErr == nil && time.Since(info.ModTime()) > stateLockStaleAge {
			_ = os.Remove(lockPath)
			continue
		}
		time.Sleep(5 * time.Millisecond)
	}
	if acquired {
		defer os.Remove(lockPath)
	}
	fn()
}
