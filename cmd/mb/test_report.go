package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/nieyuanhong/mb/internal/protocol"
)

const (
	logStartPrefix  = "=== MB_JOB_START "
	logEndPrefix    = "=== MB_JOB_END "
	logMarkerSuffix = " ==="
)

type testReportHeader struct {
	JobID     string `json:"job_id"`
	Filename  string `json:"filename"`
	SHA256    string `json:"sha256"`
	Pool      string `json:"pool,omitempty"`
	Route     string `json:"route,omitempty"`
	StartedAt int64  `json:"started_at"`
}

type testReportFooter struct {
	OK         bool   `json:"ok"`
	JobID      string `json:"job_id"`
	Node       string `json:"node,omitempty"`
	Route      string `json:"route,omitempty"`
	Filename   string `json:"filename"`
	SHA256     string `json:"sha256"`
	Status     string `json:"status"`
	ExitCode   int    `json:"exit_code"`
	Truncated  bool   `json:"truncated,omitempty"`
	Error      string `json:"error,omitempty"`
	DurationMs int64  `json:"duration_ms"`
	StartedAt  int64  `json:"started_at,omitempty"`
	FinishedAt int64  `json:"finished_at,omitempty"`
}

func formatLogStartLine(jobID, filename, sha256Hex, pool string, startedAt int64) string {
	return formatLogStartLineWithRoute(jobID, filename, sha256Hex, pool, "", startedAt)
}

func formatLogStartLineWithRoute(jobID, filename, sha256Hex, pool, route string, startedAt int64) string {
	hdr := testReportHeader{
		JobID:     jobID,
		Filename:  filename,
		SHA256:    sha256Hex,
		Pool:      pool,
		Route:     route,
		StartedAt: startedAt,
	}
	raw, _ := json.Marshal(hdr)
	return logStartPrefix + string(raw) + logMarkerSuffix + "\n"
}

func formatLogEndLine(resp protocol.TestRunResponse) string {
	ftr := testReportFooter{
		OK:         resp.OK,
		JobID:      resp.JobID,
		Node:       resp.Node,
		Route:      resp.Route,
		Filename:   resp.Filename,
		SHA256:     resp.SHA256,
		Status:     resp.Status,
		ExitCode:   resp.ExitCode,
		Truncated:  resp.Truncated,
		Error:      resp.Error,
		DurationMs: resp.DurationMs,
		StartedAt:  resp.StartedAt,
		FinishedAt: resp.FinishedAt,
	}
	raw, _ := json.Marshal(ftr)
	return logEndPrefix + string(raw) + logMarkerSuffix + "\n"
}

func writeLogStartHeader(logPath, jobID, filename, sha256Hex, pool string, startedAt int64) error {
	return writeLogStartHeaderWithRoute(logPath, jobID, filename, sha256Hex, pool, "", startedAt)
}

func writeLogStartHeaderWithRoute(logPath, jobID, filename, sha256Hex, pool, route string, startedAt int64) error {
	if logPath == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(logPath), 0755); err != nil {
		return err
	}
	line := formatLogStartLineWithRoute(jobID, filename, sha256Hex, pool, route, startedAt)
	if err := os.WriteFile(logPath, []byte(line), 0644); err != nil {
		return err
	}
	updateLatestLogSymlink(logPath, filename)
	return nil
}

func writeLogReportAtomic(logPath, pool string, resp protocol.TestRunResponse) error {
	if err := os.MkdirAll(filepath.Dir(logPath), 0755); err != nil {
		return err
	}
	var buf bytes.Buffer
	buf.WriteString(formatLogStartLineWithRoute(resp.JobID, resp.Filename, resp.SHA256, pool, resp.Route, resp.StartedAt))
	if resp.Output != "" {
		buf.WriteString(resp.Output)
		if !strings.HasSuffix(resp.Output, "\n") {
			buf.WriteByte('\n')
		}
	}
	buf.WriteString(formatLogEndLine(resp))

	tmp := fmt.Sprintf("%s.%d.tmp", logPath, os.Getpid())
	if err := os.WriteFile(tmp, buf.Bytes(), 0644); err != nil {
		return err
	}
	if err := os.Rename(tmp, logPath); err != nil {
		return err
	}
	updateLatestLogSymlink(logPath, resp.Filename)
	return nil
}

// updateLatestLogSymlink atomically maintains a deterministic .reports/<stem>.log symlink
// pointing to the latest hashed report file (<stem>-<hash>.log) in the same directory.
// Best-effort: silently skipped on platforms/filesystems where symlinks are unavailable.
func updateLatestLogSymlink(logPath, filename string) {
	if logPath == "" || filename == "" {
		return
	}
	dir := filepath.Dir(logPath)
	linkPath := latestLogSymlinkPath(dir, filename)
	if filepath.Clean(linkPath) == filepath.Clean(logPath) {
		return
	}
	target := filepath.Base(logPath)
	tmpLink := fmt.Sprintf("%s.%d.%d.lnk", linkPath, os.Getpid(), time.Now().UnixNano())
	if err := os.Symlink(target, tmpLink); err == nil {
		if err := os.Rename(tmpLink, linkPath); err != nil {
			_ = os.Remove(tmpLink)
			_ = os.Remove(linkPath)
			_ = os.Symlink(target, linkPath)
		}
	}
}

// parseLogReport parses a completed single-file .log report containing a trailing MB_JOB_END footer.
// Returns (nil, false) if the log is still streaming (no MB_JOB_END sentinel yet) or malformed.
func parseLogReport(raw []byte) (*protocol.TestRunResponse, bool) {
	trimmed := bytes.TrimRight(raw, "\r\n")
	if len(trimmed) == 0 {
		return nil, false
	}
	lastNL := bytes.LastIndexByte(trimmed, '\n')
	var lastLine []byte
	var bodyBeforeFooter []byte
	if lastNL == -1 {
		lastLine = trimmed
	} else {
		lastLine = trimmed[lastNL+1:]
		bodyBeforeFooter = trimmed[:lastNL+1]
	}
	lastStr := strings.TrimSpace(string(lastLine))
	if !strings.HasPrefix(lastStr, logEndPrefix) || !strings.HasSuffix(lastStr, logMarkerSuffix) {
		return nil, false
	}
	jsonPayload := strings.TrimSuffix(strings.TrimPrefix(lastStr, logEndPrefix), logMarkerSuffix)
	var ftr testReportFooter
	if err := json.Unmarshal([]byte(jsonPayload), &ftr); err != nil {
		return nil, false
	}

	// Strip optional leading MB_JOB_START line from bodyBeforeFooter to reconstruct Output.
	outputBytes := bodyBeforeFooter
	if firstNL := bytes.IndexByte(outputBytes, '\n'); firstNL != -1 {
		firstLine := strings.TrimSpace(string(outputBytes[:firstNL]))
		if strings.HasPrefix(firstLine, logStartPrefix) && strings.HasSuffix(firstLine, logMarkerSuffix) {
			outputBytes = outputBytes[firstNL+1:]
		}
	} else {
		firstLine := strings.TrimSpace(string(outputBytes))
		if strings.HasPrefix(firstLine, logStartPrefix) && strings.HasSuffix(firstLine, logMarkerSuffix) {
			outputBytes = nil
		}
	}

	return &protocol.TestRunResponse{
		OK:         ftr.OK,
		JobID:      ftr.JobID,
		Node:       ftr.Node,
		Route:      ftr.Route,
		Filename:   ftr.Filename,
		SHA256:     ftr.SHA256,
		Status:     ftr.Status,
		ExitCode:   ftr.ExitCode,
		Output:     string(outputBytes),
		Truncated:  ftr.Truncated,
		Error:      ftr.Error,
		DurationMs: ftr.DurationMs,
		StartedAt:  ftr.StartedAt,
		FinishedAt: ftr.FinishedAt,
	}, true
}

func hasCompletedLogFile(logPath, jobID, shaHex string) bool {
	if logPath == "" {
		return false
	}
	raw, err := os.ReadFile(logPath)
	if err != nil {
		return false
	}
	rep, ok := parseLogReport(raw)
	return ok && rep.JobID == jobID && rep.SHA256 == shaHex
}

// readCompletedReport checks for a completed .log report first, then falls back to legacy .json.
func readCompletedReport(reportsDir, jobID, shaHex string) (string, *protocol.TestRunResponse, bool) {
	logPath := filepath.Join(reportsDir, jobID+".log")
	if raw, err := os.ReadFile(logPath); err == nil {
		if rep, ok := parseLogReport(raw); ok && rep.JobID == jobID && rep.SHA256 == shaHex {
			return logPath, rep, true
		}
	}
	jsonPath := filepath.Join(reportsDir, jobID+".json")
	if raw, err := os.ReadFile(jsonPath); err == nil {
		var rep protocol.TestRunResponse
		if json.Unmarshal(raw, &rep) == nil && rep.JobID == jobID && rep.SHA256 == shaHex {
			return jsonPath, &rep, true
		}
	}
	return logPath, nil, false
}

// hasInProgressLog reports whether a .log file exists on disk without a trailing MB_JOB_END sentinel.
func hasInProgressLog(reportsDir, jobID string) bool {
	logPath := filepath.Join(reportsDir, jobID+".log")
	raw, err := os.ReadFile(logPath)
	if err != nil {
		return false
	}
	_, done := parseLogReport(raw)
	return !done && bytes.Contains(raw, []byte(logStartPrefix))
}
