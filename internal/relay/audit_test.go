package relay

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestSecurityAuditNormalTrafficSilent(t *testing.T) {
	broker := NewBroker()
	srv := NewServer(broker, "secret-token-xyz")
	var mu sync.Mutex
	var lines []string
	srv.Audit.logf = func(format string, args ...any) {
		mu.Lock()
		lines = append(lines, fmt.Sprintf(format, args...))
		mu.Unlock()
	}

	h := srv.Handler()
	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	req.RemoteAddr = "127.0.0.1:54321"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}

	if len(lines) != 0 {
		t.Fatalf("expected 0 audit log lines for 200, got %v", lines)
	}
	stats := srv.Audit.Stats()
	if stats.Total4xx != 0 || stats.Total5xx != 0 || len(stats.Recent) != 0 {
		t.Fatalf("expected zero audit stats for 200, got %+v", stats)
	}
}

func TestSecurityAudit401And404AndNoTokenLeak(t *testing.T) {
	broker := NewBroker()
	srv := NewServer(broker, "super-secret-bearer-token")
	var lines []string
	srv.Audit.logf = func(format string, args ...any) {
		lines = append(lines, fmt.Sprintf(format, args...))
	}

	h := srv.Handler()

	// 1. Unauthorized POST via Cloudflare Tunnel (trusted loopback/docker peer)
	req1 := httptest.NewRequest(http.MethodPost, "/v1/send?leak=nope", strings.NewReader("{}"))
	req1.RemoteAddr = "172.18.0.2:41234"
	req1.Header.Set("CF-Connecting-IP", "203.0.113.42")
	req1.Header.Set("CF-IPCountry", "DE")
	req1.Header.Set("Authorization", "Bearer wrong-attacker-secret-123")
	req1.Header.Set("User-Agent", "scanner/1.0\r\ninjected")
	rec1 := httptest.NewRecorder()
	h.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec1.Code)
	}

	// 2. 404 probe on /.env
	req2 := httptest.NewRequest(http.MethodGet, "/.env", nil)
	req2.RemoteAddr = "127.0.0.1:41235"
	req2.Header.Set("CF-Connecting-IP", "203.0.113.99")
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", rec2.Code)
	}

	if len(lines) != 2 {
		t.Fatalf("expected 2 audit lines, got %d: %v", len(lines), lines)
	}
	if !strings.Contains(lines[0], "status=401") || !strings.Contains(lines[0], "ip=203.0.113.42") || !strings.Contains(lines[0], "country=DE") {
		t.Fatalf("unexpected 401 audit line: %s", lines[0])
	}
	if strings.Contains(lines[0], "wrong-attacker-secret-123") || strings.Contains(lines[0], "super-secret") || strings.Contains(lines[0], "leak=nope") {
		t.Fatalf("audit line leaked sensitive data or query string: %s", lines[0])
	}
	if strings.ContainsAny(lines[0], "\r\n") {
		t.Fatalf("audit line allowed newline injection: %q", lines[0])
	}
	if !strings.Contains(lines[1], "status=404") || !strings.Contains(lines[1], "path=/.env") || !strings.Contains(lines[1], "ip=203.0.113.99") {
		t.Fatalf("unexpected 404 audit line: %s", lines[1])
	}

	// 3. Authenticated /v1/status exposes audit summary, /health does not
	reqStatus := httptest.NewRequest(http.MethodGet, "/v1/status", nil)
	reqStatus.Header.Set("Authorization", "Bearer super-secret-bearer-token")
	recStatus := httptest.NewRecorder()
	h.ServeHTTP(recStatus, reqStatus)
	if recStatus.Code != http.StatusOK {
		t.Fatalf("expected 200 on /v1/status, got %d", recStatus.Code)
	}
	var statusBody struct {
		OK    bool       `json:"ok"`
		Audit AuditStats `json:"audit"`
	}
	if err := json.Unmarshal(recStatus.Body.Bytes(), &statusBody); err != nil {
		t.Fatalf("unmarshal /v1/status: %v", err)
	}
	if statusBody.Audit.Total401 != 1 || statusBody.Audit.Total404 != 1 || statusBody.Audit.Total4xx != 2 || len(statusBody.Audit.Recent) != 2 {
		t.Fatalf("unexpected /v1/status audit stats: %+v", statusBody.Audit)
	}

	reqHealth := httptest.NewRequest(http.MethodGet, "/health", nil)
	recHealth := httptest.NewRecorder()
	h.ServeHTTP(recHealth, reqHealth)
	if strings.Contains(recHealth.Body.String(), "audit") {
		t.Fatalf("/health must not expose audit details: %s", recHealth.Body.String())
	}
}

func TestSecurityAuditSpoofedCFHeaderIgnoredFromPublicPeer(t *testing.T) {
	logger := NewAuditLogger(60 * time.Second)
	var lines []string
	logger.logf = func(format string, args ...any) {
		lines = append(lines, fmt.Sprintf(format, args...))
	}

	req := httptest.NewRequest(http.MethodGet, "/admin", nil)
	req.RemoteAddr = "198.51.100.7:55555" // public IP, not a trusted local proxy
	req.Header.Set("CF-Connecting-IP", "127.0.0.1")
	req.Header.Set("CF-IPCountry", "XX")
	logger.Record(req, http.StatusNotFound)

	if len(lines) != 1 {
		t.Fatalf("expected 1 line, got %d", len(lines))
	}
	if !strings.Contains(lines[0], "ip=198.51.100.7") || strings.Contains(lines[0], "127.0.0.1") || strings.Contains(lines[0], "country=XX") {
		t.Fatalf("spoofed proxy headers should be ignored for public peer: %s", lines[0])
	}
}

func TestSecurityAuditRateLimitAggregationAndFlush(t *testing.T) {
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	logger := NewAuditLogger(60 * time.Second)
	logger.now = func() time.Time { return now }
	var lines []string
	logger.logf = func(format string, args ...any) {
		lines = append(lines, fmt.Sprintf(format, args...))
	}

	paths := []string{"/admin", "/.env", "/wp-login.php", "/robots.txt"}
	for i := 0; i < 20; i++ {
		req := httptest.NewRequest(http.MethodGet, paths[i%len(paths)], nil)
		req.RemoteAddr = "127.0.0.1:12345"
		req.Header.Set("CF-Connecting-IP", "203.0.113.77")
		req.Header.Set("CF-IPCountry", "US")
		logger.Record(req, http.StatusNotFound)
	}

	if len(lines) != 1 {
		t.Fatalf("expected exactly 1 immediate log line during window, got %d: %v", len(lines), lines)
	}

	// Advance past window and flush
	now = now.Add(61 * time.Second)
	logger.Flush(false)

	if len(lines) != 2 {
		t.Fatalf("expected 1 immediate + 1 summary line after flush, got %d: %v", len(lines), lines)
	}
	if !strings.Contains(lines[1], "summary status=404 ip=203.0.113.77 country=US suppressed=19") {
		t.Fatalf("unexpected summary line: %s", lines[1])
	}
	if logger.Stats().Total404 != 20 {
		t.Fatalf("expected total_404=20, got %d", logger.Stats().Total404)
	}
}

func TestSecurityAuditBoundedBuckets(t *testing.T) {
	logger := NewAuditLogger(60 * time.Second)
	logger.maxBuckets = 16
	logger.logf = func(string, ...any) {}

	for i := 0; i < 50; i++ {
		req := httptest.NewRequest(http.MethodGet, "/scan", nil)
		req.RemoteAddr = fmt.Sprintf("198.51.100.%d:1234", i+1)
		logger.Record(req, http.StatusNotFound)
	}
	if len(logger.buckets) > 16 {
		t.Fatalf("expected buckets capped at 16, got %d", len(logger.buckets))
	}
}

func TestCoordinatorHandlerNoDoubleAuditLog(t *testing.T) {
	broker := NewBroker()
	coord := NewCoordinator(broker, CoordinatorConfig{Role: RolePrimary})
	var lines []string
	coord.Audit.logf = func(format string, args ...any) {
		lines = append(lines, fmt.Sprintf(format, args...))
	}

	h := coord.Handler("tok-123")
	req := httptest.NewRequest(http.MethodPost, "/v1/send", nil)
	req.RemoteAddr = "127.0.0.1:9999"
	req.Header.Set("CF-Connecting-IP", "203.0.113.5")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}
	if len(lines) != 1 || coord.Audit.Stats().Total401 != 1 {
		t.Fatalf("expected single audit event (no double-wrap), lines=%d stats=%+v", len(lines), coord.Audit.Stats())
	}
}
