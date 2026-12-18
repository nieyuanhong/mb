package worker

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"
)

const MaxOutputBytes = 64 * 1024 // 64 KiB cap per exec reply

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]byte, b.buf.Len())
	copy(out, b.buf.Bytes())
	return out
}

type denyRule struct {
	name string
	re   *regexp.Regexp
}

var execDenyRules = []denyRule{
	{"rm_root", regexp.MustCompile(`(?:^|[;&|]\s*)rm\s+-[a-zA-Z]*[rR][a-zA-Z]*\s+(?:--no-preserve-root\s+)?/(?:\*|\s|$)`)},
	{"mkfs", regexp.MustCompile(`(?i)(?:^|[;&|]\s*)mkfs(?:\.[a-z0-9]+)?\b`)},
	{"dd_dev", regexp.MustCompile(`(?i)(?:^|[;&|]\s*)dd\b.*\bof=/dev/`)},
	{"format_drive", regexp.MustCompile(`(?i)(?:^|[;&|]\s*)format(?:\.com)?\s+[a-zA-Z]:`)},
	{"power_ctrl", regexp.MustCompile(`(?i)(?:^|[;&|]\s*)(?:shutdown|reboot|poweroff|Stop-Computer|Restart-Computer)\b`)},
	{"remove_item_root", regexp.MustCompile(`(?i)Remove-Item\b.*(?:[a-zA-Z]:\\(?:\*|\s|$|["'])).*-Recurse`)},
	{"reg_delete_system", regexp.MustCompile(`(?i)(?:^|[;&|]\s*)reg\s+delete\s+HKLM\\SYSTEM\b`)},
}

func CheckDenylist(cmd string) string {
	for _, r := range execDenyRules {
		if r.re.MatchString(cmd) {
			return "blocked by denylist rule: " + r.name
		}
	}
	return ""
}

func resolveGitBash(configured string) string {
	candidates := []string{
		configured,
		`C:\Program Files\Git\bin\bash.exe`,
		`C:\Program Files (x86)\Git\bin\bash.exe`,
		`C:\Program Files\Git\bin\bash.exe`,
		`C:\Program Files\Git\usr\bin\bash.exe`,
	}
	for _, c := range candidates {
		if c == "" {
			continue
		}
		if fi, err := os.Stat(c); err == nil && !fi.IsDir() {
			return c
		}
	}
	if p, err := exec.LookPath("bash"); err == nil {
		return p
	}
	return configured
}

// RunShell executes cmd locally under the requested shell, cwd, and timeout with MaxOutputBytes cap.
func RunShell(ctx context.Context, shell, cmdStr, cwd, gitBashExe string, timeout time.Duration) (exitCode int, output string, err error) {
	rc, out, _, runErr := RunShellLimited(ctx, shell, cmdStr, cwd, gitBashExe, timeout, MaxOutputBytes)
	return rc, out, runErr
}

// RunShellLimited executes cmd locally with an explicit output byte cap and reports whether output was truncated.
func RunShellLimited(ctx context.Context, shell, cmdStr, cwd, gitBashExe string, timeout time.Duration, maxOutputBytes int) (exitCode int, output string, truncated bool, err error) {
	if strings.TrimSpace(cmdStr) == "" {
		return 1, "", false, errors.New("empty command")
	}
	if denied := CheckDenylist(cmdStr); denied != "" {
		return 403, "", false, errors.New(denied)
	}
	if timeout < 5*time.Second {
		timeout = 5 * time.Second
	}
	if timeout > 600*time.Second {
		timeout = 600 * time.Second
	}
	if maxOutputBytes <= 0 || maxOutputBytes > MaxOutputBytes {
		maxOutputBytes = MaxOutputBytes
	}

	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var c *exec.Cmd
	if runtime.GOOS == "windows" {
		switch shell {
		case "", "git-bash":
			bashExe := resolveGitBash(gitBashExe)
			if bashExe == "" {
				return 1, "", false, errors.New("git-bash executable not found")
			}
			c = exec.CommandContext(runCtx, bashExe, "-lc", cmdStr)
			if cwd != "" {
				c.Dir = cwd
			}
		case "powershell":
			psScript := "$ProgressPreference = 'SilentlyContinue'; [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); " + cmdStr
			c = exec.CommandContext(runCtx, "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", psScript)
			if cwd != "" {
				c.Dir = cwd
			}
		case "wsl":
			args := []string{}
			if cwd != "" {
				args = append(args, "--cd", cwd)
			}
			args = append(args, "--", "bash", "-lc", cmdStr)
			c = exec.CommandContext(runCtx, "wsl.exe", args...)
		default:
			return 1, "", false, fmt.Errorf("unsupported windows shell: %s", shell)
		}
	} else {
		switch shell {
		case "", "bash":
			c = exec.CommandContext(runCtx, "bash", "-lc", cmdStr)
		case "sh":
			c = exec.CommandContext(runCtx, "sh", "-lc", cmdStr)
		default:
			return 1, "", false, fmt.Errorf("unsupported unix shell: %s", shell)
		}
		if cwd != "" {
			c.Dir = cwd
		}
	}

	configureCmd(c)

	var buf lockedBuffer
	c.Stdout = &buf
	c.Stderr = &buf
	runErr := c.Run()

	outBytes := buf.Bytes()
	if len(outBytes) > maxOutputBytes {
		truncated = true
		outBytes = append([]byte("... [truncated] ...\n"), outBytes[len(outBytes)-maxOutputBytes:]...)
	}
	output = strings.TrimSpace(string(outBytes))

	if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
		return 124, strings.TrimSpace(fmt.Sprintf("[TIMEOUT after %s]\n%s", timeout, output)), truncated, nil
	}
	if errors.Is(runErr, exec.ErrWaitDelay) {
		note := fmt.Sprintf("[note: background child kept stdio open; closed after %s]", cmdWaitDelay)
		if output != "" {
			output = output + "\n" + note
		} else {
			output = note
		}
		if c.ProcessState != nil {
			return c.ProcessState.ExitCode(), output, truncated, nil
		}
		return 0, output, truncated, nil
	}
	if runErr != nil {
		var ee *exec.ExitError
		if errors.As(runErr, &ee) {
			return ee.ExitCode(), output, truncated, nil
		}
		return 1, output, truncated, runErr
	}
	return 0, output, truncated, nil
}
