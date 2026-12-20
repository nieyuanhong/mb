package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/nieyuanhong/mb/internal/protocol"
)

const localTestMaxOutputBytes = 64 * 1024

type localCappedBuf struct {
	buf       bytes.Buffer
	max       int
	truncated bool
}

func (c *localCappedBuf) Write(p []byte) (int, error) {
	origLen := len(p)
	if c.max <= 0 {
		return c.buf.Write(p)
	}
	rem := c.max - c.buf.Len()
	if rem <= 0 {
		c.truncated = true
		return origLen, nil
	}
	if len(p) > rem {
		_, _ = c.buf.Write(p[:rem])
		c.truncated = true
		return origLen, nil
	}
	_, _ = c.buf.Write(p)
	return origLen, nil
}

// isLocalTestPool reports whether the bound pool runs directly on the local host (backup channel).
func isLocalTestPool(pool string) bool {
	p := strings.ToLower(strings.TrimSpace(pool))
	return p == "local" || p == "pool:local"
}

// runLocalTestScript executes a test script locally inside an ephemeral temp directory
// and returns the exact same TestRunResponse format as remote workers.
func runLocalTestScript(ctx context.Context, cwd string, req protocol.TestRunRequest) protocol.TestRunResponse {
	start := time.Now()
	ext := strings.ToLower(filepath.Ext(req.Filename))
	if !slices.Contains(supportedTestExts, ext) {
		return protocol.TestRunResponse{
			OK: false, JobID: req.JobID, Node: "local", Filename: req.Filename, SHA256: req.SHA256,
			Status: "rejected", ExitCode: 400, Error: fmt.Sprintf("unsupported script extension %q", ext),
		}
	}
	content, err := base64.StdEncoding.DecodeString(req.ContentB64)
	if err != nil {
		return protocol.TestRunResponse{
			OK: false, JobID: req.JobID, Node: "local", Filename: req.Filename,
			Status: "rejected", ExitCode: 400, Error: "invalid content_b64: " + err.Error(),
		}
	}
	sum := sha256.Sum256(content)
	actualSHA := hex.EncodeToString(sum[:])
	if req.SHA256 != "" && actualSHA != strings.ToLower(req.SHA256) {
		return protocol.TestRunResponse{
			OK: false, JobID: req.JobID, Node: "local", Filename: req.Filename, SHA256: actualSHA,
			Status: "rejected", ExitCode: 400, Error: "sha256 mismatch",
		}
	}

	timeoutSec := req.Timeout
	if timeoutSec <= 0 {
		timeoutSec = 60
	}
	if timeoutSec > 120 {
		timeoutSec = 120
	}

	tmpDir, err := os.MkdirTemp("", "mb-local-test-"+req.JobID+"-*")
	if err != nil {
		return protocol.TestRunResponse{
			OK: false, JobID: req.JobID, Node: "local", Filename: req.Filename, SHA256: actualSHA,
			Status: "failed", ExitCode: 1, Error: "mkdirtemp: " + err.Error(),
		}
	}
	defer os.RemoveAll(tmpDir)

	scriptPath := filepath.Join(tmpDir, req.Filename)
	mode := os.FileMode(0600)
	if ext == ".sh" {
		mode = 0700
	}
	if err := os.WriteFile(scriptPath, content, mode); err != nil {
		return protocol.TestRunResponse{
			OK: false, JobID: req.JobID, Node: "local", Filename: req.Filename, SHA256: actualSHA,
			Status: "failed", ExitCode: 1, Error: "write temp script: " + err.Error(),
		}
	}

	runCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSec)*time.Second)
	defer cancel()

	cmd, err := buildLocalTestCmd(runCtx, ext, scriptPath, req.Args)
	if err != nil {
		return protocol.TestRunResponse{
			OK: false, JobID: req.JobID, Node: "local", Filename: req.Filename, SHA256: actualSHA,
			Status: "rejected", ExitCode: 400, Error: err.Error(),
		}
	}
	if cwd != "" {
		cmd.Dir = cwd
	}
	outBuf := localCappedBuf{max: localTestMaxOutputBytes}
	cmd.Stdout = &outBuf
	cmd.Stderr = &outBuf

	runErr := cmd.Run()
	finished := time.Now()
	durMs := finished.Sub(start).Milliseconds()

	exitCode := 0
	status := "ok"
	errMsg := ""
	ok := true
	if runErr != nil {
		ok = false
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			status = "timeout"
			exitCode = 124
			errMsg = fmt.Sprintf("timed out after %ds", timeoutSec)
		} else {
			status = "failed"
			var ee *exec.ExitError
			if errors.As(runErr, &ee) {
				exitCode = ee.ExitCode()
			} else {
				exitCode = 1
			}
			errMsg = runErr.Error()
		}
	}

	return protocol.TestRunResponse{
		OK:         ok,
		JobID:      req.JobID,
		Node:       "local",
		Filename:   req.Filename,
		SHA256:     actualSHA,
		Status:     status,
		ExitCode:   exitCode,
		Output:     outBuf.buf.String(),
		Truncated:  outBuf.truncated,
		Error:      errMsg,
		DurationMs: durMs,
		StartedAt:  start.Unix(),
		FinishedAt: finished.Unix(),
	}
}

func buildLocalTestCmd(ctx context.Context, ext, scriptPath string, args []string) (*exec.Cmd, error) {
	switch ext {
	case ".py":
		bin := "python3"
		if runtime.GOOS == "windows" {
			bin = "python"
		}
		return exec.CommandContext(ctx, bin, append([]string{scriptPath}, args...)...), nil
	case ".sh":
		return exec.CommandContext(ctx, "bash", append([]string{scriptPath}, args...)...), nil
	case ".ps1":
		if runtime.GOOS == "windows" {
			return exec.CommandContext(ctx, "powershell.exe", append([]string{"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", scriptPath}, args...)...), nil
		}
		return exec.CommandContext(ctx, "pwsh", append([]string{"-NoProfile", "-File", scriptPath}, args...)...), nil
	case ".cmd":
		if runtime.GOOS != "windows" {
			return nil, fmt.Errorf(".cmd scripts are only supported on windows")
		}
		return exec.CommandContext(ctx, "cmd.exe", append([]string{"/c", scriptPath}, args...)...), nil
	default:
		return nil, fmt.Errorf("unsupported script extension: %s", ext)
	}
}
