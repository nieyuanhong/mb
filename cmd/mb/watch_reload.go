package main

import (
	"os"
	"strings"
)

type binaryFingerprint struct {
	size    int64
	modUnix int64
	inode   uint64
	dev     uint64
}

type binaryChangeWatcher struct {
	exePath    string
	initial    binaryFingerprint
	hasInitial bool
	pending    binaryFingerprint
	hasPending bool
}

func resolveCurrentExecutablePath() string {
	p, err := os.Executable()
	if err != nil {
		return ""
	}
	// On Linux, /proc/self/exe appends " (deleted)" if the binary was unlinked.
	return strings.TrimSuffix(p, " (deleted)")
}

func statBinaryFingerprint(path string) (binaryFingerprint, bool) {
	if strings.TrimSpace(path) == "" {
		return binaryFingerprint{}, false
	}
	info, err := os.Stat(path)
	if err != nil || !isExecutableFile(info) {
		return binaryFingerprint{}, false
	}
	fp := binaryFingerprint{
		size:    info.Size(),
		modUnix: info.ModTime().UnixNano(),
	}
	fillPlatformFileIdentity(info, &fp)
	return fp, true
}

func newBinaryChangeWatcher(exePath string) *binaryChangeWatcher {
	w := &binaryChangeWatcher{exePath: exePath}
	if fp, ok := statBinaryFingerprint(exePath); ok {
		w.initial = fp
		w.hasInitial = true
	}
	return w
}

// Check returns true once the on-disk executable differs from the startup fingerprint
// and has remained stable across two consecutive polls (preventing mid-copy re-exec).
func (w *binaryChangeWatcher) Check() bool {
	if w == nil || !w.hasInitial {
		return false
	}
	cur, ok := statBinaryFingerprint(w.exePath)
	if !ok {
		w.hasPending = false
		return false
	}
	if cur == w.initial {
		w.hasPending = false
		return false
	}
	if !w.hasPending || w.pending != cur {
		w.pending = cur
		w.hasPending = true
		return false
	}
	return true
}
