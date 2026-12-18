//go:build !windows

package worker

import (
	"os/exec"
	"syscall"
	"time"
)

const cmdWaitDelay = 5 * time.Second

// configureCmd isolates the child in its own process group so timeouts terminate
// the entire process tree, and caps post-exit stdio pipe waiting with WaitDelay.
func configureCmd(c *exec.Cmd) {
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	c.WaitDelay = cmdWaitDelay
	c.Cancel = func() error {
		if c.Process == nil {
			return nil
		}
		// Kill entire process group (-pid), falling back to direct process kill.
		if err := syscall.Kill(-c.Process.Pid, syscall.SIGKILL); err != nil {
			return c.Process.Kill()
		}
		return nil
	}
}
