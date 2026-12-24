//go:build windows

package main

import (
	"errors"
	"os"
	"os/exec"
)

func fillPlatformFileIdentity(info os.FileInfo, fp *binaryFingerprint) {}

func isExecutableFile(info os.FileInfo) bool {
	return info.Mode().IsRegular() && info.Size() > 0
}

func registerReloadSignal(ch chan<- os.Signal) {}

func signalWatchReload(pid int) error {
	return errors.New("SIGHUP reload is not supported on Windows")
}

func registerReapSignal(ch chan<- os.Signal) {}

func signalWatchReap(pid int) error {
	return errors.New("SIGUSR1 reap is not supported on Windows")
}

func terminateWatchProcess(pid int) error {
	p, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	return p.Kill()
}

func isProcessAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	p, err := os.FindProcess(pid)
	return err == nil && p != nil
}

func reexecSelf(exePath string, args []string) error {
	var childArgs []string
	if len(args) > 1 {
		childArgs = args[1:]
	}
	cmd := exec.Command(exePath, childArgs...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	configureDetachedProcess(cmd)
	if err := cmd.Start(); err != nil {
		return err
	}
	_ = cmd.Process.Release()
	return nil
}
