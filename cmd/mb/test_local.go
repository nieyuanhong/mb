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
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nieyuanhong/mb/internal/protocol"
	"github.com/nieyuanhong/mb/internal/worker"
)

const (
	localTestMaxOutputBytes     = 4 * 1024 * 1024 // 4 MiB generous cap for local incremental logs
	defaultRemoteTestTimeoutSec = 60
	maxRemoteTestTimeoutSec     = 120
	defaultLocalTestTimeoutSec  = 120
	maxLocalTestTimeoutSec      = 1800
	maxDirectiveScanLines       = 10
	defaultCompanionLocalDir    = "tests/local"
)

// parseLocalScriptDirectives scans the first 10 lines of a local script for lightweight
// comment headers: `# mb:timeout=<sec>` (up to 1800s) and `# mb:async` / `# mb:async=true`.
func parseLocalScriptDirectives(content []byte) (timeoutSec int, async bool) {
	lines := strings.SplitN(string(content), "\n", maxDirectiveScanLines+1)
	if len(lines) > maxDirectiveScanLines {
		lines = lines[:maxDirectiveScanLines]
	}
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		switch {
		case strings.HasPrefix(line, "#"):
			line = strings.TrimSpace(line[1:])
		case strings.HasPrefix(line, "//"):
			line = strings.TrimSpace(line[2:])
		case len(line) >= 4 && strings.EqualFold(line[:4], "rem "):
			line = strings.TrimSpace(line[4:])
		default:
			continue
		}
		if !strings.HasPrefix(strings.ToLower(line), "mb:") {
			continue
		}
		rest := strings.TrimSpace(line[3:])
		for _, tok := range strings.Fields(rest) {
			k, v, hasEq := strings.Cut(tok, "=")
			if !hasEq {
				k, v, hasEq = strings.Cut(tok, ":")
			}
			kl := strings.ToLower(strings.TrimSpace(k))
			vl := strings.ToLower(strings.TrimSpace(v))
			switch kl {
			case "timeout":
				if n, err := strconv.Atoi(vl); err == nil && n > 0 {
					timeoutSec = n
				}
			case "async":
				if !hasEq || vl == "1" || vl == "true" || vl == "yes" || vl == "on" {
					async = true
				} else if vl == "0" || vl == "false" || vl == "no" || vl == "off" {
					async = false
				}
			}
		}
	}
	return timeoutSec, async
}

// clampTestTimeout applies pool-specific default and upper timeout bounds
// (local pool allows up to 1800s for long builds/CI waits; remote pools cap at 120s).
func clampTestTimeout(pool string, timeoutSec int) int {
	if isLocalTestPool(pool) {
		if timeoutSec <= 0 {
			return defaultLocalTestTimeoutSec
		}
		if timeoutSec > maxLocalTestTimeoutSec {
			return maxLocalTestTimeoutSec
		}
		return timeoutSec
	}
	if timeoutSec <= 0 {
		return defaultRemoteTestTimeoutSec
	}
	if timeoutSec > maxRemoteTestTimeoutSec {
		return maxRemoteTestTimeoutSec
	}
	return timeoutSec
}

// resolveCompanionLocalDir returns the companion local channel directory (default "tests/local")
// for projects bound to a remote pool, enabling dual-channel remote + local execution without
// rewriting .mb-test-binding.json. Returns ("", "") if primary is already local or disabled.
func resolveCompanionLocalDir(rootDir, primaryTestDir, pool, configuredLocalDir string) (string, string) {
	if isLocalTestPool(pool) {
		return "", ""
	}
	d := strings.TrimSpace(configuredLocalDir)
	if strings.EqualFold(d, "none") || strings.EqualFold(d, "off") || strings.EqualFold(d, "false") {
		return "", ""
	}
	if d == "" {
		d = defaultCompanionLocalDir
	}
	abs := resolveTestDir(rootDir, d)
	if filepath.Clean(abs) == filepath.Clean(primaryTestDir) {
		return "", ""
	}
	return d, abs
}

type localStreamWriter struct {
	mu        sync.Mutex
	file      *os.File
	buf       bytes.Buffer
	max       int
	written   int
	truncated bool
	lastByte  byte
}

func (w *localStreamWriter) Write(p []byte) (int, error) {
	origLen := len(p)
	if origLen == 0 {
		return 0, nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.max > 0 {
		rem := w.max - w.written
		if rem <= 0 {
			w.truncated = true
			return origLen, nil
		}
		if len(p) > rem {
			p = p[:rem]
			w.truncated = true
		}
	}
	if len(p) > 0 {
		if w.file != nil {
			_, _ = w.file.Write(p)
		}
		_, _ = w.buf.Write(p)
		w.written += len(p)
		w.lastByte = p[len(p)-1]
	}
	return origLen, nil
}

// isLocalTestPool reports whether the bound pool runs directly on the local host (backup channel).
func isLocalTestPool(pool string) bool {
	p := strings.ToLower(strings.TrimSpace(pool))
	return p == "local" || p == "pool:local"
}

// runLocalTestScript executes a test script locally without streaming to a file.
func runLocalTestScript(ctx context.Context, cwd string, req protocol.TestRunRequest) protocol.TestRunResponse {
	return runLocalTestScriptWithGuard(ctx, cwd, req, "", nil)
}

// runLocalTestScriptStream executes a test script locally inside an ephemeral temp directory.
// When logPath is non-empty, it writes MB_JOB_START immediately, streams stdout/stderr live
// to logPath as bytes arrive (enabling incremental view_file tailing), and appends MB_JOB_END on exit.
func runLocalTestScriptStream(ctx context.Context, cwd string, req protocol.TestRunRequest, logPath string) protocol.TestRunResponse {
	return runLocalTestScriptWithGuard(ctx, cwd, req, logPath, nil)
}

// runLocalTestScriptWithGuard runs a local test script with process-group isolation (Setpgid),
// optional cgroup v2 PID admission backpressure, and zero-fork EAGAIN/hard-pressure PGID reaping.
func runLocalTestScriptWithGuard(ctx context.Context, cwd string, req protocol.TestRunRequest, logPath string, guard *localJobGuard) protocol.TestRunResponse {
	start := time.Now()

	var logFile *os.File
	openLog := func(shaHex string) {
		if logPath == "" {
			return
		}
		if err := os.MkdirAll(filepath.Dir(logPath), 0755); err != nil {
			return
		}
		f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
		if err != nil {
			return
		}
		logFile = f
		_, _ = logFile.WriteString(formatLogStartLineWithRoute(req.JobID, req.Filename, shaHex, "local", "local", start.Unix()))
		updateLatestLogSymlink(logPath, req.Filename)
	}
	finishLog := func(resp protocol.TestRunResponse, needNewline bool) protocol.TestRunResponse {
		if resp.Route == "" {
			resp.Route = "local"
		}
		if logFile != nil {
			if needNewline {
				_, _ = logFile.WriteString("\n")
			}
			_, _ = logFile.WriteString(formatLogEndLine(resp))
			_ = logFile.Close()
			logFile = nil
		}
		return resp
	}

	ext := strings.ToLower(filepath.Ext(req.Filename))
	if !slices.Contains(supportedTestExts, ext) {
		openLog(req.SHA256)
		return finishLog(protocol.TestRunResponse{
			OK: false, JobID: req.JobID, Node: "local", Filename: req.Filename, SHA256: req.SHA256,
			Status: "rejected", ExitCode: 400, Error: fmt.Sprintf("unsupported script extension %q", ext),
			StartedAt: start.Unix(), FinishedAt: time.Now().Unix(),
		}, false)
	}
	content, err := base64.StdEncoding.DecodeString(req.ContentB64)
	if err != nil {
		openLog(req.SHA256)
		return finishLog(protocol.TestRunResponse{
			OK: false, JobID: req.JobID, Node: "local", Filename: req.Filename, SHA256: req.SHA256,
			Status: "rejected", ExitCode: 400, Error: "invalid content_b64: " + err.Error(),
			StartedAt: start.Unix(), FinishedAt: time.Now().Unix(),
		}, false)
	}
	sum := sha256.Sum256(content)
	actualSHA := hex.EncodeToString(sum[:])
	if req.SHA256 != "" && actualSHA != strings.ToLower(req.SHA256) {
		openLog(actualSHA)
		return finishLog(protocol.TestRunResponse{
			OK: false, JobID: req.JobID, Node: "local", Filename: req.Filename, SHA256: actualSHA,
			Status: "rejected", ExitCode: 400, Error: "sha256 mismatch",
			StartedAt: start.Unix(), FinishedAt: time.Now().Unix(),
		}, false)
	}

	// Zero-fork PID admission backpressure BEFORE opening log or forking any subprocess.
	if guard != nil {
		if busyMsg := guard.checkAdmission(); busyMsg != "" {
			return protocol.TestRunResponse{
				OK: false, JobID: req.JobID, Node: "local", Filename: req.Filename, SHA256: actualSHA,
				Status: "busy", ExitCode: 429, Error: busyMsg,
				StartedAt: start.Unix(), FinishedAt: time.Now().Unix(),
			}
		}
	}

	openLog(actualSHA)

	effReqTimeout := req.Timeout
	if dirTimeout, _ := parseLocalScriptDirectives(content); dirTimeout > 0 {
		effReqTimeout = dirTimeout
	}
	timeoutSec := clampTestTimeout("local", effReqTimeout)

	tmpDir, err := os.MkdirTemp("", "mb-local-test-"+req.JobID+"-*")
	if err != nil {
		return finishLog(protocol.TestRunResponse{
			OK: false, JobID: req.JobID, Node: "local", Filename: req.Filename, SHA256: actualSHA,
			Status: "failed", ExitCode: 1, Error: "mkdirtemp: " + err.Error(),
			StartedAt: start.Unix(), FinishedAt: time.Now().Unix(),
		}, false)
	}
	defer os.RemoveAll(tmpDir)

	scriptPath := filepath.Join(tmpDir, req.Filename)
	mode := os.FileMode(0600)
	if ext == ".sh" {
		mode = 0700
	}
	if err := os.WriteFile(scriptPath, content, mode); err != nil {
		return finishLog(protocol.TestRunResponse{
			OK: false, JobID: req.JobID, Node: "local", Filename: req.Filename, SHA256: actualSHA,
			Status: "failed", ExitCode: 1, Error: "write temp script: " + err.Error(),
			StartedAt: start.Unix(), FinishedAt: time.Now().Unix(),
		}, false)
	}

	deadline := time.Now().Add(time.Duration(timeoutSec) * time.Second)
	runCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()

	cmd, err := buildLocalTestCmd(runCtx, ext, scriptPath, req.Args)
	if err != nil {
		return finishLog(protocol.TestRunResponse{
			OK: false, JobID: req.JobID, Node: "local", Filename: req.Filename, SHA256: actualSHA,
			Status: "rejected", ExitCode: 400, Error: err.Error(),
			StartedAt: start.Unix(), FinishedAt: time.Now().Unix(),
		}, false)
	}
	if cwd != "" {
		cmd.Dir = cwd
	}
	cmd.Env = sanitizeLocalTestEnv(os.Environ())
	worker.ConfigureLocalCmd(cmd)

	streamW := &localStreamWriter{
		file: logFile,
		max:  localTestMaxOutputBytes,
	}
	cmd.Stdout = streamW
	cmd.Stderr = streamW

	beforePPID1 := 0
	if guard != nil {
		_, beforePPID1 = countZombiesSnapshot()
		guard.startMu.Lock()
	}
	startErr := cmd.Start()
	var tracked *trackedLocalJob
	if startErr == nil && guard != nil && cmd.Process != nil {
		tracked = &trackedLocalJob{
			JobID:     req.JobID,
			Filename:  req.Filename,
			PGID:      cmd.Process.Pid,
			StartedAt: start,
			Deadline:  deadline,
			Cancel:    cancel,
		}
		guard.Register(tracked)
	}
	if guard != nil {
		guard.startMu.Unlock()
	}
	if startErr != nil {
		if worker.IsEAGAIN(startErr) {
			if guard != nil {
				guard.ReapVictim("eagain", time.Now())
			}
			// Close partial log without writing MB_JOB_END so watcher retries cleanly.
			if logFile != nil {
				_ = logFile.Close()
				logFile = nil
			}
			return protocol.TestRunResponse{
				OK: false, JobID: req.JobID, Node: "local", Filename: req.Filename, SHA256: actualSHA,
				Status: "busy", ExitCode: 429, Error: "local busy: fork/exec EAGAIN (cgroup PID pressure): " + startErr.Error(),
				DurationMs: time.Since(start).Milliseconds(),
				StartedAt:  start.Unix(), FinishedAt: time.Now().Unix(),
			}
		}
		return finishLog(protocol.TestRunResponse{
			OK: false, JobID: req.JobID, Node: "local", Filename: req.Filename, SHA256: actualSHA,
			Status: "failed", ExitCode: 1, Error: startErr.Error(),
			DurationMs: time.Since(start).Milliseconds(),
			StartedAt:  start.Unix(), FinishedAt: time.Now().Unix(),
		}, false)
	}
	if tracked != nil {
		defer guard.Unregister(req.JobID)
	}

	runErr := cmd.Wait()
	finished := time.Now()
	if guard != nil {
		_, afterPPID1 := countZombiesSnapshot()
		guard.zombiePPID1.Store(int64(afterPPID1))
		if afterPPID1 > beforePPID1 {
			warnLine := fmt.Sprintf("[mb local guard] WARN: job %s (%s) increased PPID=1 zombies by +%d (%d -> %d)\n", req.JobID, req.Filename, afterPPID1-beforePPID1, beforePPID1, afterPPID1)
			fmt.Fprint(os.Stderr, warnLine)
			if logFile != nil {
				_, _ = logFile.WriteString("\n" + warnLine)
			}
		}
	}
	durMs := finished.Sub(start).Milliseconds()

	exitCode := 0
	status := "ok"
	errMsg := ""
	ok := true
	if tracked != nil && tracked.Reaped.Load() {
		ok = false
		status = "reaped"
		exitCode = 137
		errMsg = fmt.Sprintf("reaped by mb PID guard (%s)", tracked.ReapReason)
	} else if runErr != nil {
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

	streamW.mu.Lock()
	outStr := streamW.buf.String()
	truncated := streamW.truncated
	needNL := streamW.written > 0 && streamW.lastByte != '\n'
	streamW.mu.Unlock()

	return finishLog(protocol.TestRunResponse{
		OK:         ok,
		JobID:      req.JobID,
		Node:       "local",
		Filename:   req.Filename,
		SHA256:     actualSHA,
		Status:     status,
		ExitCode:   exitCode,
		Output:     outStr,
		Truncated:  truncated,
		Error:      errMsg,
		DurationMs: durMs,
		StartedAt:  start.Unix(),
		FinishedAt: finished.Unix(),
	}, needNL)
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

// sanitizeLocalTestEnv strips GH_TOKEN and GITHUB_TOKEN inherited from the mb daemon
// so tests/local/ scripts invoking gh use the user's native ~/.config/gh/hosts.yml
// credentials instead of a scoped mailbox PAT.
func sanitizeLocalTestEnv(env []string) []string {
	out := make([]string, 0, len(env))
	for _, kv := range env {
		k, _, ok := strings.Cut(kv, "=")
		if ok && (strings.EqualFold(k, "GH_TOKEN") || strings.EqualFold(k, "GITHUB_TOKEN")) {
			continue
		}
		out = append(out, kv)
	}
	return out
}
