package worker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nieyuanhong/mb/internal/protocol"
)

const (
	maxTestScriptBytes   = 256 * 1024
	maxTestOutputBytes   = 256 * 1024
	defaultTestTimeout   = 60
	maxTestTimeout       = 120
	maxRecentTestHistory = 64
)

var (
	validTestJobIDRe    = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	validTestFilenameRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
)

func (w *Worker) handleTestRun(ctx context.Context, raw json.RawMessage) protocol.TestRunResponse {
	start := time.Now()
	var req protocol.TestRunRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return protocol.TestRunResponse{
			OK:     false,
			Node:   w.cfg.NodeName,
			Status: "rejected",
			Error:  "invalid test_run request: " + err.Error(),
		}
	}

	if !w.cfg.EnableTestConsumer {
		return protocol.TestRunResponse{
			OK:       false,
			JobID:    req.JobID,
			Node:     w.cfg.NodeName,
			Filename: req.Filename,
			SHA256:   req.SHA256,
			Status:   "rejected",
			ExitCode: 403,
			Error:    "test consumer is disabled on this node (set enable_test_consumer: true in worker.json to opt in)",
		}
	}

	req.JobID = strings.TrimSpace(req.JobID)
	req.Filename = strings.TrimSpace(req.Filename)
	req.SHA256 = strings.ToLower(strings.TrimSpace(req.SHA256))

	if !validTestJobIDRe.MatchString(req.JobID) {
		return protocol.TestRunResponse{
			OK: false, JobID: req.JobID, Node: w.cfg.NodeName, Status: "rejected", ExitCode: 400,
			Error: "invalid job_id (allowed: [A-Za-z0-9._-]{1,64})",
		}
	}
	if !validTestFilenameRe.MatchString(req.Filename) || strings.Contains(req.Filename, "..") {
		return protocol.TestRunResponse{
			OK: false, JobID: req.JobID, Node: w.cfg.NodeName, Filename: req.Filename, Status: "rejected", ExitCode: 400,
			Error: "invalid filename (allowed: [A-Za-z0-9._-]{1,128}, no '..')",
		}
	}

	ext := strings.ToLower(filepath.Ext(req.Filename))
	if !slices.Contains([]string{".py", ".ps1", ".cmd", ".sh"}, ext) {
		return protocol.TestRunResponse{
			OK: false, JobID: req.JobID, Node: w.cfg.NodeName, Filename: req.Filename, Status: "rejected", ExitCode: 400,
			Error: fmt.Sprintf("unsupported script extension %q (allowed: .py, .ps1, .cmd, .sh)", ext),
		}
	}

	content, err := base64.StdEncoding.DecodeString(req.ContentB64)
	if err != nil {
		return protocol.TestRunResponse{
			OK: false, JobID: req.JobID, Node: w.cfg.NodeName, Filename: req.Filename, Status: "rejected", ExitCode: 400,
			Error: "invalid content_b64: " + err.Error(),
		}
	}
	if len(content) == 0 || len(content) > maxTestScriptBytes {
		return protocol.TestRunResponse{
			OK: false, JobID: req.JobID, Node: w.cfg.NodeName, Filename: req.Filename, Status: "rejected", ExitCode: 400,
			Error: fmt.Sprintf("script size %d out of range (1..%d bytes)", len(content), maxTestScriptBytes),
		}
	}

	sum := sha256.Sum256(content)
	actualSHA := hex.EncodeToString(sum[:])
	if req.SHA256 == "" || actualSHA != req.SHA256 {
		return protocol.TestRunResponse{
			OK: false, JobID: req.JobID, Node: w.cfg.NodeName, Filename: req.Filename, SHA256: actualSHA, Status: "rejected", ExitCode: 400,
			Error: fmt.Sprintf("sha256 mismatch: expected %q, got %q", req.SHA256, actualSHA),
		}
	}

	timeoutSec := req.Timeout
	if timeoutSec <= 0 {
		timeoutSec = defaultTestTimeout
	}
	if timeoutSec > maxTestTimeout {
		timeoutSec = maxTestTimeout
	}

	tmpDir, err := os.MkdirTemp("", "mb-test-"+req.JobID+"-*")
	if err != nil {
		return protocol.TestRunResponse{
			OK: false, JobID: req.JobID, Node: w.cfg.NodeName, Filename: req.Filename, SHA256: actualSHA, Status: "failed", ExitCode: 1,
			Error: "mkdirtemp failed: " + err.Error(),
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
			OK: false, JobID: req.JobID, Node: w.cfg.NodeName, Filename: req.Filename, SHA256: actualSHA, Status: "failed", ExitCode: 1,
			Error: "write temp script failed: " + err.Error(),
		}
	}

	runCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSec)*time.Second)
	defer cancel()

	var outBuf cappedBuffer
	outBuf.max = maxTestOutputBytes

	// Track active job for fast-lane status queries, incremental log tailing, and real-time cancellation.
	cancelledByUser := false
	cancelWrapper := func() {
		cancelledByUser = true
		cancel()
	}
	w.recordTestStart(req.JobID, req.Filename, actualSHA, start.Unix(), cancelWrapper, &outBuf)

	cmd, err := buildTestCmd(runCtx, ext, scriptPath, req.Args)
	if err != nil {
		w.recordTestFinish(req.JobID, "rejected", 400, time.Now().Unix(), time.Since(start).Milliseconds(), err.Error())
		return protocol.TestRunResponse{
			OK: false, JobID: req.JobID, Node: w.cfg.NodeName, Filename: req.Filename, SHA256: actualSHA,
			Status: "rejected", ExitCode: 400, Error: err.Error(),
			StartedAt: start.Unix(), FinishedAt: time.Now().Unix(), DurationMs: time.Since(start).Milliseconds(),
		}
	}

	if w.cfg.DefaultCwd != "" {
		if st, stErr := os.Stat(w.cfg.DefaultCwd); stErr == nil && st.IsDir() {
			cmd.Dir = w.cfg.DefaultCwd
		}
	}
	cmd.Stdout = &outBuf
	cmd.Stderr = &outBuf
	configureCmd(cmd)

	runErr := cmd.Run()
	finishedAt := time.Now()
	durMs := finishedAt.Sub(start).Milliseconds()

	exitCode := 0
	status := "ok"
	errMsg := ""
	ok := true

	if runErr != nil {
		ok = false
		if cancelledByUser {
			status = "cancelled"
			exitCode = 130
			errMsg = "cancelled by test_cancel"
		} else if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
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

	w.recordTestFinish(req.JobID, status, exitCode, finishedAt.Unix(), durMs, errMsg)

	return protocol.TestRunResponse{
		OK:         ok,
		JobID:      req.JobID,
		Node:       w.cfg.NodeName,
		Filename:   req.Filename,
		SHA256:     actualSHA,
		Status:     status,
		ExitCode:   exitCode,
		Output:     outBuf.String(),
		Truncated:  outBuf.Truncated(),
		Error:      errMsg,
		DurationMs: durMs,
		StartedAt:  start.Unix(),
		FinishedAt: finishedAt.Unix(),
	}
}

func buildTestCmd(ctx context.Context, ext, scriptPath string, args []string) (*exec.Cmd, error) {
	switch ext {
	case ".py":
		bin := "python3"
		if runtime.GOOS == "windows" {
			bin = "python"
		}
		argv := append([]string{scriptPath}, args...)
		return exec.CommandContext(ctx, bin, argv...), nil
	case ".ps1":
		if runtime.GOOS == "windows" {
			argv := append([]string{"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", scriptPath}, args...)
			return exec.CommandContext(ctx, "powershell.exe", argv...), nil
		}
		argv := append([]string{"-NoProfile", "-File", scriptPath}, args...)
		return exec.CommandContext(ctx, "pwsh", argv...), nil
	case ".cmd":
		if runtime.GOOS != "windows" {
			return nil, fmt.Errorf(".cmd scripts are only supported on windows workers")
		}
		argv := append([]string{"/c", scriptPath}, args...)
		return exec.CommandContext(ctx, "cmd.exe", argv...), nil
	case ".sh":
		argv := append([]string{scriptPath}, args...)
		return exec.CommandContext(ctx, "bash", argv...), nil
	default:
		return nil, fmt.Errorf("unsupported script extension: %s", ext)
	}
}

func (w *Worker) recordTestStart(jobID, filename, sha string, startedAt int64, cancel func(), outBuf *cappedBuffer) {
	w.testMu.Lock()
	defer w.testMu.Unlock()
	if w.activeTests == nil {
		w.activeTests = make(map[string]context.CancelFunc)
	}
	if w.activeLogs == nil {
		w.activeLogs = make(map[string]*cappedBuffer)
	}
	if w.recentTests == nil {
		w.recentTests = make(map[string]protocol.TestJobSummary)
	}
	w.activeTests[jobID] = cancel
	if outBuf != nil {
		w.activeLogs[jobID] = outBuf
	}
	w.recentTests[jobID] = protocol.TestJobSummary{
		JobID:     jobID,
		Filename:  filename,
		SHA256:    sha,
		Status:    "running",
		StartedAt: startedAt,
	}
}

func (w *Worker) recordTestFinish(jobID, status string, exitCode int, finishedAt, durationMs int64, errMsg string) {
	w.testMu.Lock()
	defer w.testMu.Unlock()
	delete(w.activeTests, jobID)
	delete(w.activeLogs, jobID)
	if w.recentTests == nil {
		w.recentTests = make(map[string]protocol.TestJobSummary)
	}
	s := w.recentTests[jobID]
	s.JobID = jobID
	s.Status = status
	s.ExitCode = exitCode
	s.FinishedAt = finishedAt
	s.DurationMs = durationMs
	s.Error = errMsg
	w.recentTests[jobID] = s

	// Bound history size cleanly.
	if len(w.recentTests) > maxRecentTestHistory {
		var oldestID string
		var oldestTS int64 = 1<<62 - 1
		for id, item := range w.recentTests {
			if item.Status == "running" {
				continue
			}
			ts := item.FinishedAt
			if ts == 0 {
				ts = item.StartedAt
			}
			if ts < oldestTS {
				oldestTS = ts
				oldestID = id
			}
		}
		if oldestID != "" {
			delete(w.recentTests, oldestID)
		}
	}
}

func (w *Worker) handleTestStatus(raw json.RawMessage) protocol.TestStatusResponse {
	var req protocol.TestStatusRequest
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &req)
	}
	w.testMu.Lock()
	defer w.testMu.Unlock()

	var jobs []protocol.TestJobSummary
	if req.JobID != "" {
		if j, ok := w.recentTests[req.JobID]; ok {
			if req.IncludeLog {
				if buf := w.activeLogs[req.JobID]; buf != nil {
					chunk, nextOff, total := buf.ReadFrom(req.LogOffset, 32*1024)
					j.LogChunk = chunk
					j.LogOffset = nextOff
					j.LogTotal = total
				}
			}
			jobs = append(jobs, j)
		}
	} else {
		for _, j := range w.recentTests {
			jobs = append(jobs, j)
		}
		slices.SortFunc(jobs, func(a, b protocol.TestJobSummary) int {
			if a.StartedAt != b.StartedAt {
				if a.StartedAt > b.StartedAt {
					return -1
				}
				return 1
			}
			return strings.Compare(a.JobID, b.JobID)
		})
	}
	return protocol.TestStatusResponse{
		OK:                 true,
		Node:               w.cfg.NodeName,
		EnableTestConsumer: w.cfg.EnableTestConsumer,
		Jobs:               jobs,
	}
}

func (w *Worker) handleTestCancel(raw json.RawMessage) protocol.TestCancelResponse {
	var req protocol.TestCancelRequest
	if err := json.Unmarshal(raw, &req); err != nil || strings.TrimSpace(req.JobID) == "" {
		return protocol.TestCancelResponse{
			OK:    false,
			Node:  w.cfg.NodeName,
			Error: "job_id is required",
		}
	}
	jobID := strings.TrimSpace(req.JobID)
	w.testMu.Lock()
	cancel, ok := w.activeTests[jobID]
	w.testMu.Unlock()
	if !ok {
		return protocol.TestCancelResponse{
			OK:        true,
			Node:      w.cfg.NodeName,
			JobID:     jobID,
			Cancelled: false,
			Message:   "job not currently running on this node",
		}
	}
	cancel()
	return protocol.TestCancelResponse{
		OK:        true,
		Node:      w.cfg.NodeName,
		JobID:     jobID,
		Cancelled: true,
		Message:   "cancellation signal delivered",
	}
}

type cappedBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	max       int
	truncated bool
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	origLen := len(p)
	c.mu.Lock()
	defer c.mu.Unlock()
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

func (c *cappedBuffer) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buf.String()
}

func (c *cappedBuffer) Truncated() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.truncated
}

func (c *cappedBuffer) ReadFrom(offset, maxBytes int) (string, int, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	data := c.buf.Bytes()
	total := len(data)
	if offset < 0 {
		offset = 0
	}
	if offset >= total {
		return "", total, total
	}
	end := total
	if maxBytes > 0 && end-offset > maxBytes {
		end = offset + maxBytes
	}
	return string(data[offset:end]), end, total
}
