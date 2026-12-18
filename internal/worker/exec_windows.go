//go:build windows

package worker

import (
	"context"
	"os/exec"
	"strconv"
	"syscall"
	"time"
)

const cmdWaitDelay = 5 * time.Second

// configureCmd hides console windows for spawned shells, terminates the full Windows
// process tree via taskkill /T /F on context cancellation, and sets WaitDelay so
// detached grandchildren holding inherited stdout/stderr handles cannot block c.Run().
func configureCmd(c *exec.Cmd) {
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	c.WaitDelay = cmdWaitDelay
	c.Cancel = func() error {
		if c.Process == nil {
			return nil
		}
		killCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		killCmd := exec.CommandContext(killCtx, "taskkill", "/T", "/F", "/PID", strconv.Itoa(c.Process.Pid))
		killCmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		_ = killCmd.Run()
		return c.Process.Kill()
	}
}
