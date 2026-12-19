package preset

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// ApproveOptions configures approving/updating a preset in presets.toml.
type ApproveOptions struct {
	Name       string
	ScriptPath string
	Cwd        string
	TimeoutSec int
	ArgsRegex  string
	Enabled    bool
}

// RunResult is the compact summary returned by Run.
type RunResult struct {
	Status     string `json:"status"`
	ErrorCode  string `json:"error_code,omitempty"`
	Error      string `json:"error,omitempty"`
	JobID      string `json:"job_id,omitempty"`
	Name       string `json:"name"`
	ExitCode   int    `json:"exit_code"`
	DurationMs int64  `json:"duration_ms"`
	LogPath    string `json:"log_path,omitempty"`
	TotalLines int    `json:"total_lines,omitempty"`
	Truncated  bool   `json:"truncated,omitempty"`
	Tail       string `json:"tail,omitempty"`
}

// LogResult represents the output of ReadLog.
type LogResult struct {
	JobID      string `json:"job_id"`
	LogPath    string `json:"log_path"`
	TotalLines int    `json:"total_lines"`
	Truncated  bool   `json:"truncated"`
	Content    string `json:"content"`
}

// Approve validates a script, locks its SHA-256, and writes presets.toml atomically.
func Approve(configDir string, opts ApproveOptions) (Preset, error) {
	if err := ValidateName(opts.Name); err != nil {
		return Preset{}, err
	}
	if strings.TrimSpace(opts.ScriptPath) == "" {
		return Preset{}, codeError(ErrCodeInvalidInput, "missing script path")
	}
	absScript, err := filepath.Abs(opts.ScriptPath)
	if err != nil {
		return Preset{}, err
	}
	info, err := os.Stat(absScript)
	if err != nil {
		return Preset{}, codeError(ErrCodeInvalidInput, "stat script %q: %v", absScript, err)
	}
	if info.IsDir() {
		return Preset{}, codeError(ErrCodeInvalidInput, "script path %q is a directory", absScript)
	}
	sum, err := FileSHA256(absScript)
	if err != nil {
		return Preset{}, err
	}

	timeout := opts.TimeoutSec
	if timeout == 0 {
		timeout = DefaultTimeoutSec
	}
	if timeout < 1 || timeout > MaxTimeoutSec {
		return Preset{}, codeError(ErrCodeInvalidInput, "timeout_sec must be between 1 and %d", MaxTimeoutSec)
	}

	cwd := strings.TrimSpace(opts.Cwd)
	if cwd == "" {
		cwd = filepath.Dir(absScript)
	} else {
		cwd, err = filepath.Abs(cwd)
		if err != nil {
			return Preset{}, err
		}
	}

	if opts.ArgsRegex != "" {
		if _, err := regexp.Compile(opts.ArgsRegex); err != nil {
			return Preset{}, codeError(ErrCodeInvalidInput, "invalid args_regex %q: %v", opts.ArgsRegex, err)
		}
	}

	m, err := LoadManifest(configDir)
	if err != nil {
		return Preset{}, err
	}
	p := Preset{
		Name:       opts.Name,
		Script:     absScript,
		SHA256:     sum,
		Cwd:        cwd,
		TimeoutSec: timeout,
		ArgsRegex:  opts.ArgsRegex,
		Enabled:    opts.Enabled,
	}
	m.Presets[opts.Name] = p
	if err := SaveManifest(configDir, m); err != nil {
		return Preset{}, err
	}
	return p, nil
}

// List returns all presets from presets.toml sorted by name.
func List(configDir string) ([]Preset, error) {
	m, err := LoadManifest(configDir)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(m.Presets))
	for k := range m.Presets {
		names = append(names, k)
	}
	sort.Strings(names)
	out := make([]Preset, 0, len(names))
	for _, k := range names {
		out = append(out, m.Presets[k])
	}
	return out, nil
}

// Run verifies policy (enabled, sha256, args_regex), acquires a non-blocking per-preset lock,
// executes the script via direct argv exec (no shell interpolation), enforces timeout_sec,
// writes combined stdout+stderr to logs/<job_id>.log, and returns a compact summary with tail 30 lines.
func Run(ctx context.Context, configDir, name string, args []string) (RunResult, error) {
	start := time.Now()
	if err := ValidateName(name); err != nil {
		return RunResult{Status: ErrCodeInvalidInput, ErrorCode: ErrCodeInvalidInput, Error: err.Error(), Name: name, ExitCode: 1}, err
	}
	m, err := LoadManifest(configDir)
	if err != nil {
		return RunResult{Status: ErrorCode(err), ErrorCode: ErrorCode(err), Error: err.Error(), Name: name, ExitCode: 1}, err
	}
	p, ok := m.Presets[name]
	if !ok {
		e := codeError(ErrCodeNotFound, "preset %q not found in %s", name, ManifestPath(configDir))
		return RunResult{Status: ErrCodeNotFound, ErrorCode: ErrCodeNotFound, Error: e.Error(), Name: name, ExitCode: 1}, e
	}
	if !p.Enabled {
		e := codeError(ErrCodeDisabled, "preset %q is disabled", name)
		return RunResult{Status: ErrCodeDisabled, ErrorCode: ErrCodeDisabled, Error: e.Error(), Name: name, ExitCode: 1}, e
	}

	// Verify script integrity before acquiring lock or executing.
	actualSHA, err := FileSHA256(p.Script)
	if err != nil {
		e := codeError(ErrCodeSHA256Mismatch, "cannot read script %q: %v", p.Script, err)
		return RunResult{Status: ErrCodeSHA256Mismatch, ErrorCode: ErrCodeSHA256Mismatch, Error: e.Error(), Name: name, ExitCode: 1}, e
	}
	if !strings.EqualFold(actualSHA, p.SHA256) {
		e := codeError(ErrCodeSHA256Mismatch, "script sha256 mismatch: expected %s, got %s", p.SHA256, actualSHA)
		return RunResult{Status: ErrCodeSHA256Mismatch, ErrorCode: ErrCodeSHA256Mismatch, Error: e.Error(), Name: name, ExitCode: 1}, e
	}

	// Validate arguments strictly.
	if len(args) > 0 {
		if p.ArgsRegex == "" {
			e := codeError(ErrCodeInvalidArg, "preset %q does not accept arguments", name)
			return RunResult{Status: ErrCodeInvalidArg, ErrorCode: ErrCodeInvalidArg, Error: e.Error(), Name: name, ExitCode: 1}, e
		}
		re, err := regexp.Compile(p.ArgsRegex)
		if err != nil {
			e := codeError(ErrCodeInvalidArg, "preset %q has invalid args_regex: %v", name, err)
			return RunResult{Status: ErrCodeInvalidArg, ErrorCode: ErrCodeInvalidArg, Error: e.Error(), Name: name, ExitCode: 1}, e
		}
		for _, a := range args {
			if !re.MatchString(a) {
				e := codeError(ErrCodeInvalidArg, "arg %q rejected by args_regex %q", a, p.ArgsRegex)
				return RunResult{Status: ErrCodeInvalidArg, ErrorCode: ErrCodeInvalidArg, Error: e.Error(), Name: name, ExitCode: 1}, e
			}
		}
	}

	if err := os.MkdirAll(LocksDir(configDir), 0700); err != nil {
		return RunResult{Status: ErrCodeExecFailed, ErrorCode: ErrCodeExecFailed, Error: err.Error(), Name: name, ExitCode: 1}, err
	}
	lockPath := filepath.Join(LocksDir(configDir), name+".lock")
	lock, err := acquireLock(lockPath)
	if err != nil {
		code := ErrorCode(err)
		return RunResult{Status: code, ErrorCode: code, Error: err.Error(), Name: name, ExitCode: 1}, err
	}
	defer lock.Release()

	if err := os.MkdirAll(LogsDir(configDir), 0700); err != nil {
		return RunResult{Status: ErrCodeExecFailed, ErrorCode: ErrCodeExecFailed, Error: err.Error(), Name: name, ExitCode: 1}, err
	}
	jobID := newJobID(name)
	logPath := filepath.Join(LogsDir(configDir), jobID+".log")
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return RunResult{Status: ErrCodeExecFailed, ErrorCode: ErrCodeExecFailed, Error: err.Error(), Name: name, ExitCode: 1}, err
	}

	timeoutSec := p.TimeoutSec
	if timeoutSec <= 0 {
		timeoutSec = DefaultTimeoutSec
	}
	runCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSec)*time.Second)
	defer cancel()

	// Direct argv exec: NEVER passes through a shell interpreter.
	cmd := exec.CommandContext(runCtx, p.Script, args...)
	if p.Cwd != "" {
		cmd.Dir = p.Cwd
	}
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	configureCmd(cmd)

	runErr := cmd.Run()
	durationMs := time.Since(start).Milliseconds()

	if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
		_, _ = fmt.Fprintf(logFile, "\n[TIMEOUT after %ds]\n", timeoutSec)
	}
	_ = logFile.Sync()
	_ = logFile.Close()

	tail, totalLines, truncated, _ := readTailFile(logPath, TailLinesLimit)

	res := RunResult{
		JobID:      jobID,
		Name:       name,
		DurationMs: durationMs,
		LogPath:    logPath,
		TotalLines: totalLines,
		Truncated:  truncated,
		Tail:       tail,
	}

	if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
		res.Status = ErrCodeTimeout
		res.ErrorCode = ErrCodeTimeout
		res.ExitCode = 124
		res.Error = fmt.Sprintf("preset %q timed out after %ds", name, timeoutSec)
		return res, codeError(ErrCodeTimeout, "%s", res.Error)
	}
	if runErr != nil {
		var ee *exec.ExitError
		if errors.As(runErr, &ee) {
			res.Status = ErrCodeExecFailed
			res.ErrorCode = ErrCodeExecFailed
			res.ExitCode = ee.ExitCode()
			res.Error = fmt.Sprintf("exited with code %d", ee.ExitCode())
			return res, nil
		}
		res.Status = ErrCodeExecFailed
		res.ErrorCode = ErrCodeExecFailed
		res.ExitCode = 1
		res.Error = runErr.Error()
		return res, codeError(ErrCodeExecFailed, "%s", res.Error)
	}
	res.Status = "ok"
	res.ExitCode = 0
	return res, nil
}

// ReadLog returns the full log or trailing tailLines lines for jobID.
func ReadLog(configDir, jobID string, tailLines int) (LogResult, error) {
	if err := ValidateJobID(jobID); err != nil {
		return LogResult{}, err
	}
	logPath := filepath.Join(LogsDir(configDir), jobID+".log")
	if _, err := os.Stat(logPath); err != nil {
		if os.IsNotExist(err) {
			return LogResult{}, codeError(ErrCodeNotFound, "log for job_id %q not found", jobID)
		}
		return LogResult{}, err
	}
	content, total, truncated, err := readTailFile(logPath, tailLines)
	if err != nil {
		return LogResult{}, err
	}
	return LogResult{
		JobID:      jobID,
		LogPath:    logPath,
		TotalLines: total,
		Truncated:  truncated,
		Content:    content,
	}, nil
}

func newJobID(name string) string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("%s-%s-%s", time.Now().UTC().Format("20060102T150405Z"), name, hex.EncodeToString(b[:]))
}

func readTailFile(path string, maxLines int) (content string, totalLines int, truncated bool, err error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", 0, false, err
	}
	trimmed := bytes.TrimSuffix(raw, []byte("\n"))
	if len(trimmed) == 0 {
		return "", 0, false, nil
	}
	lines := strings.Split(string(trimmed), "\n")
	totalLines = len(lines)
	if maxLines > 0 && totalLines > maxLines {
		truncated = true
		return strings.Join(lines[totalLines-maxLines:], "\n"), totalLines, true, nil
	}
	return string(trimmed), totalLines, false, nil
}
