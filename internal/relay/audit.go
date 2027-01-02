package relay

import (
	"fmt"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	defaultAuditWindow     = 60 * time.Second
	defaultAuditMaxBuckets = 512
	defaultAuditRecentCap  = 10
	maxAuditPathsPerBucket = 3
	maxAuditPathLen        = 96
	maxAuditUALen          = 64
)

// AuditEvent captures a single sanitized anomalous HTTP request (>= 400).
// It never stores Authorization headers, tokens, query parameters, or request bodies.
type AuditEvent struct {
	Time    int64  `json:"time"`
	Status  int    `json:"status"`
	Method  string `json:"method"`
	Path    string `json:"path"`
	IP      string `json:"ip"`
	Country string `json:"country,omitempty"`
	UA      string `json:"ua,omitempty"`
}

// AuditStats provides bounded, read-only security probe counters for /v1/status.
type AuditStats struct {
	Total401    uint64       `json:"total_401"`
	Total403    uint64       `json:"total_403"`
	Total404    uint64       `json:"total_404"`
	Total4xx    uint64       `json:"total_4xx"`
	Total5xx    uint64       `json:"total_5xx"`
	LastEventAt int64        `json:"last_event_at,omitempty"`
	Recent      []AuditEvent `json:"recent,omitempty"`
}

type auditKey struct {
	ip     string
	status int
}

type auditBucket struct {
	windowStart time.Time
	lastSeen    time.Time
	country     string
	suppressed  uint64
	paths       []string
}

// AuditLogger records anomalous HTTP responses (4xx/5xx) with per-(ip, status)
// window rate-limiting to prevent log flooding while preserving immediate visibility
// of tunnel scans, unauthorized auth attempts, and unknown-path probes.
type AuditLogger struct {
	mu         sync.Mutex
	window     time.Duration
	maxBuckets int
	now        func() time.Time
	logf       func(format string, args ...any)

	buckets map[auditKey]*auditBucket

	total401    uint64
	total403    uint64
	total404    uint64
	total4xx    uint64
	total5xx    uint64
	lastEventAt int64
	recent      []AuditEvent
}

// NewAuditLogger creates a bounded, rate-limited security audit logger.
func NewAuditLogger(window time.Duration) *AuditLogger {
	if window <= 0 {
		window = defaultAuditWindow
	}
	return &AuditLogger{
		window:     window,
		maxBuckets: defaultAuditMaxBuckets,
		now:        time.Now,
		logf:       log.Printf,
		buckets:    make(map[auditKey]*auditBucket),
	}
}

// Record records a single anomalous HTTP response (status >= 400).
// Normal 2xx/3xx responses are ignored with zero allocations.
func (a *AuditLogger) Record(r *http.Request, status int) {
	if a == nil || r == nil || status < 400 {
		return
	}

	now := a.now()
	ip, trustedProxy := extractClientIP(r)
	country := ""
	if trustedProxy {
		country = sanitizeAuditField(r.Header.Get("CF-IPCountry"), 8)
	}
	method := sanitizeAuditField(r.Method, 16)
	path := sanitizeAuditField(r.URL.Path, maxAuditPathLen)
	ua := sanitizeAuditField(r.UserAgent(), maxAuditUALen)

	ev := AuditEvent{
		Time:    now.Unix(),
		Status:  status,
		Method:  method,
		Path:    path,
		IP:      ip,
		Country: country,
		UA:      ua,
	}

	var immediateLine string
	var summaryLine string

	a.mu.Lock()
	switch status {
	case http.StatusUnauthorized:
		a.total401++
	case http.StatusForbidden:
		a.total403++
	case http.StatusNotFound:
		a.total404++
	}
	if status >= 500 {
		a.total5xx++
	} else {
		a.total4xx++
	}
	a.lastEventAt = ev.Time
	a.appendRecentLocked(ev)

	key := auditKey{ip: ip, status: status}
	b, exists := a.buckets[key]
	if exists {
		if now.Sub(b.windowStart) >= a.window {
			if b.suppressed > 0 {
				summaryLine = formatAuditSummary(key, b, a.window)
			}
			b.windowStart = now
			b.lastSeen = now
			b.country = country
			b.suppressed = 0
			b.paths = appendPathSample(nil, path)
			immediateLine = formatAuditImmediate(ev)
		} else {
			b.suppressed++
			b.lastSeen = now
			if b.country == "" && country != "" {
				b.country = country
			}
			b.paths = appendPathSample(b.paths, path)
		}
	} else {
		if len(a.buckets) >= a.maxBuckets {
			a.evictOldestLocked(now)
		}
		a.buckets[key] = &auditBucket{
			windowStart: now,
			lastSeen:    now,
			country:     country,
			paths:       appendPathSample(nil, path),
		}
		immediateLine = formatAuditImmediate(ev)
	}
	logf := a.logf
	a.mu.Unlock()

	if summaryLine != "" && logf != nil {
		logf("%s", summaryLine)
	}
	if immediateLine != "" && logf != nil {
		logf("%s", immediateLine)
	}
}

// Flush emits summary lines for any expired (or all, when force=true) rate-limited buckets
// and prunes stale entries to keep memory bounded.
func (a *AuditLogger) Flush(force bool) {
	if a == nil {
		return
	}
	now := a.now()
	var lines []string

	a.mu.Lock()
	for k, b := range a.buckets {
		if force || now.Sub(b.windowStart) >= a.window {
			if b.suppressed > 0 {
				lines = append(lines, formatAuditSummary(k, b, a.window))
			}
			delete(a.buckets, k)
		}
	}
	logf := a.logf
	a.mu.Unlock()

	if logf != nil {
		for _, line := range lines {
			logf("%s", line)
		}
	}
}

// Stats returns a snapshot of security audit counters and recent anomalous events.
func (a *AuditLogger) Stats() AuditStats {
	if a == nil {
		return AuditStats{}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	out := AuditStats{
		Total401:    a.total401,
		Total403:    a.total403,
		Total404:    a.total404,
		Total4xx:    a.total4xx,
		Total5xx:    a.total5xx,
		LastEventAt: a.lastEventAt,
	}
	if len(a.recent) > 0 {
		out.Recent = make([]AuditEvent, len(a.recent))
		copy(out.Recent, a.recent)
	}
	return out
}

func (a *AuditLogger) appendRecentLocked(ev AuditEvent) {
	if len(a.recent) < defaultAuditRecentCap {
		a.recent = append(a.recent, ev)
		return
	}
	copy(a.recent, a.recent[1:])
	a.recent[defaultAuditRecentCap-1] = ev
}

func (a *AuditLogger) evictOldestLocked(now time.Time) {
	// First sweep expired buckets without logging to free space cheaply,
	// falling back to evicting the single least-recently-seen bucket.
	var oldestKey auditKey
	var oldestTime time.Time
	hasOldest := false
	for k, b := range a.buckets {
		if now.Sub(b.windowStart) >= a.window && b.suppressed == 0 {
			delete(a.buckets, k)
			continue
		}
		if !hasOldest || b.lastSeen.Before(oldestTime) {
			oldestKey = k
			oldestTime = b.lastSeen
			hasOldest = true
		}
	}
	if len(a.buckets) >= a.maxBuckets && hasOldest {
		delete(a.buckets, oldestKey)
	}
}

func appendPathSample(paths []string, p string) []string {
	if p == "" {
		return paths
	}
	for _, existing := range paths {
		if existing == p {
			return paths
		}
	}
	if len(paths) < maxAuditPathsPerBucket {
		return append(paths, p)
	}
	return paths
}

func formatAuditImmediate(ev AuditEvent) string {
	var b strings.Builder
	fmt.Fprintf(&b, "[mb-relay][audit] status=%d method=%s path=%s ip=%s", ev.Status, ev.Method, ev.Path, ev.IP)
	if ev.Country != "" {
		fmt.Fprintf(&b, " country=%s", ev.Country)
	}
	if ev.UA != "" {
		fmt.Fprintf(&b, " ua=%q", ev.UA)
	}
	return b.String()
}

func formatAuditSummary(k auditKey, bucket *auditBucket, window time.Duration) string {
	var b strings.Builder
	fmt.Fprintf(&b, "[mb-relay][audit] summary status=%d ip=%s", k.status, k.ip)
	if bucket.country != "" {
		fmt.Fprintf(&b, " country=%s", bucket.country)
	}
	fmt.Fprintf(&b, " suppressed=%d paths=[%s] window=%s", bucket.suppressed, strings.Join(bucket.paths, ","), window.Round(time.Second))
	return b.String()
}

// WithSecurityAudit wraps an http.Handler and logs anomalous responses (>= 400)
// through the bounded AuditLogger without touching normal 2xx traffic.
func WithSecurityAudit(next http.Handler, logger *AuditLogger) http.Handler {
	if logger == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := &auditResponseWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		if rec.status >= 400 {
			logger.Record(r, rec.status)
		}
	})
}

type auditResponseWriter struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (w *auditResponseWriter) WriteHeader(code int) {
	if !w.wroteHeader {
		w.status = code
		w.wroteHeader = true
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *auditResponseWriter) Write(b []byte) (int, error) {
	if !w.wroteHeader {
		w.wroteHeader = true
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

func (w *auditResponseWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// extractClientIP extracts the caller IP, trusting Cloudflare / reverse-proxy headers
// ONLY when the immediate peer (r.RemoteAddr) is loopback, private RFC1918, ULA, or Tailnet.
func extractClientIP(r *http.Request) (ip string, trustedProxy bool) {
	peerHost := r.RemoteAddr
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		peerHost = host
	}
	peerHost = strings.Trim(peerHost, "[]")
	peerIP := net.ParseIP(peerHost)
	trustedProxy = isTrustedProxyIP(peerIP)

	if trustedProxy {
		if cfIP := strings.TrimSpace(r.Header.Get("CF-Connecting-IP")); cfIP != "" {
			if parsed := net.ParseIP(cfIP); parsed != nil {
				return parsed.String(), true
			}
		}
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			first, _, _ := strings.Cut(xff, ",")
			first = strings.TrimSpace(first)
			if parsed := net.ParseIP(first); parsed != nil {
				return parsed.String(), true
			}
		}
	}
	if peerHost == "" {
		return "unknown", trustedProxy
	}
	return sanitizeAuditField(peerHost, 48), trustedProxy
}

func isTrustedProxyIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() {
		return true
	}
	if relayTailnetCIDR != nil && relayTailnetCIDR.Contains(ip) {
		return true
	}
	return false
}

func sanitizeAuditField(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(min(len(s), maxLen))
	for _, r := range s {
		if b.Len() >= maxLen {
			break
		}
		if r < 0x20 || r == 0x7f || r == '"' {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}
