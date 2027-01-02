package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nieyuanhong/mb/internal/protocol"
)

func TestReportLogPreservesRouteField(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "sample-deadbeef.log")
	resp := protocol.TestRunResponse{
		OK:         true,
		JobID:      "sample-deadbeef",
		Node:       "vault",
		Route:      "secondary(https://example.trycloudflare.com)",
		Filename:   "sample.sh",
		SHA256:     "deadbeef",
		Status:     "ok",
		ExitCode:   0,
		Output:     "hello\n",
		DurationMs: 42,
		StartedAt:  1800000000,
		FinishedAt: 1800000001,
	}
	if err := writeLogReportAtomic(logPath, "vault", resp); err != nil {
		t.Fatalf("writeLogReportAtomic: %v", err)
	}
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read log: %v", err)
	}
	text := string(raw)
	if !strings.Contains(text, `"route":"secondary(https://example.trycloudflare.com)"`) {
		t.Fatalf("expected route in MB_JOB_START/MB_JOB_END, got:\n%s", text)
	}
	parsed, ok := parseLogReport(raw)
	if !ok {
		t.Fatalf("parseLogReport returned false")
	}
	if parsed.Route != resp.Route {
		t.Fatalf("expected parsed route %q, got %q", resp.Route, parsed.Route)
	}
}
