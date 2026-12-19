//go:build !windows

package preset

import (
	"os/exec"
	"syscall"
	"time"
)

const cmdWaitDelay = 3 * time.Second

// configureCmd isolates the child in its own process group so timeout kills the entire tree.
func configureCmd(c *exec.Cmd) {
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	c.WaitDelay = cmdWaitDelay
	c.Cancel = func() error {
		if c.Process == nil {
			return nil
		}
		if err := syscall.Kill(-c.Process.Pid, syscall.SIGKILL); err != nil {
			return c.Process.Kill()
		}
		return nil
	}
}
