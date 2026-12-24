//go:build windows

package worker

import "os/exec"

// ConfigureLocalCmd applies platform-appropriate process cleanup settings for local test commands.
func ConfigureLocalCmd(c *exec.Cmd) {
	configureCmd(c)
}

// KillProcessGroup is a no-op on Windows (handled by exec.Cmd.Cancel).
func KillProcessGroup(pgid int) error {
	return nil
}

// IsEAGAIN reports false on Windows.
func IsEAGAIN(err error) bool {
	return false
}

// CountPGIDThreads returns an empty map on Windows.
func CountPGIDThreads(pgids map[int]struct{}) map[int]int {
	return map[int]int{}
}
