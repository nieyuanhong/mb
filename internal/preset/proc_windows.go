//go:build windows

package preset

import (
	"context"
	"os/exec"
	"strconv"
	"syscall"
	"time"
)

const cmdWaitDelay = 3 * time.Second

// configureCmd hides child windows and terminates the full Windows process tree on timeout.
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
