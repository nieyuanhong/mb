//go:build !windows

package main

import (
	"os"
	"os/signal"
	"syscall"
)

func fillPlatformFileIdentity(info os.FileInfo, fp *binaryFingerprint) {
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st != nil {
		fp.inode = st.Ino
		fp.dev = uint64(st.Dev)
	}
}

func isExecutableFile(info os.FileInfo) bool {
	return info.Mode().IsRegular() && info.Size() > 0 && info.Mode().Perm()&0111 != 0
}

func registerReloadSignal(ch chan<- os.Signal) {
	signal.Notify(ch, syscall.SIGHUP)
}

func signalWatchReload(pid int) error {
	return syscall.Kill(pid, syscall.SIGHUP)
}

func registerReapSignal(ch chan<- os.Signal) {
	signal.Notify(ch, syscall.SIGUSR1)
}

func signalWatchReap(pid int) error {
	return syscall.Kill(pid, syscall.SIGUSR1)
}

func terminateWatchProcess(pid int) error {
	return syscall.Kill(pid, syscall.SIGTERM)
}

func isProcessAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || err == syscall.EPERM
}

func reexecSelf(exePath string, args []string) error {
	return syscall.Exec(exePath, args, os.Environ())
}
