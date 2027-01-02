package relay

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	RolePrimary = "primary"
	RoleStandby = "standby"
)

var relayTailnetCIDR = func() *net.IPNet {
	_, n, _ := net.ParseCIDR("100.64.0.0/10")
	return n
}()

func relaySmartProxy(req *http.Request) (*url.URL, error) {
	host := req.URL.Hostname()
	if host == "localhost" {
		return nil, nil
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() || ip.IsPrivate() || (relayTailnetCIDR != nil && relayTailnetCIDR.Contains(ip)) {
			return nil, nil
		}
	}
	return http.ProxyFromEnvironment(req)
}

// CoordinatorConfig configures Primary/Standby behavior for mb-relay.
type CoordinatorConfig struct {
	Role          string        // "primary" (default) or "standby"
	PrimaryURLs   []string      // ordered LAN/Tailnet URLs of primary relay (required when Role == "standby")
	PrimaryToken  string        // optional Bearer token when forwarding to primary
	FailThreshold int           // consecutive forward failures before promoting standby to active (default 2)
	ProbeInterval time.Duration // how often promoted standby probes primary for failback (default 30s)
	DialTimeout   time.Duration // fast connect timeout when forwarding to primary (default 800ms)
}

// Coordinator manages Primary/Standby mode with request-driven instant failover and transparent forwarding.
type Coordinator struct {
	broker        *Broker
	Audit         *AuditLogger
	role          string
	primaryURLs   []string
	primaryToken  string
	failThreshold int
	probeInterval time.Duration
	forwardClient *http.Client
	probeClient   *http.Client

	mu               sync.Mutex
	promoted         bool
	consecutiveFails int
	localReplies     map[string]time.Time // r-* queues handled locally (drained cleanly across failback)
	activeNotify     chan struct{}
}

func NewCoordinator(broker *Broker, cfg CoordinatorConfig) *Coordinator {
	role := strings.ToLower(strings.TrimSpace(cfg.Role))
	if role != RoleStandby {
		role = RolePrimary
	}
	var urls []string
	for _, u := range cfg.PrimaryURLs {
		u = strings.TrimRight(strings.TrimSpace(u), "/")
		if u != "" {
			urls = append(urls, u)
		}
	}
	if role == RoleStandby && len(urls) == 0 {
		log.Printf("[mb-relay] standby role configured without primary_urls; running as active primary")
		role = RolePrimary
	}
	ft := cfg.FailThreshold
	if ft <= 0 {
		ft = 2
	}
	pi := cfg.ProbeInterval
	if pi <= 0 {
		pi = 30 * time.Second
	}
	dt := cfg.DialTimeout
	if dt <= 0 {
		dt = 800 * time.Millisecond
	}

	fwdTr := http.DefaultTransport.(*http.Transport).Clone()
	fwdTr.Proxy = relaySmartProxy
	fwdTr.DialContext = (&net.Dialer{
		Timeout:   dt,
		KeepAlive: 5 * time.Second,
	}).DialContext

	probeTr := http.DefaultTransport.(*http.Transport).Clone()
	probeTr.Proxy = relaySmartProxy
	probeTr.DialContext = (&net.Dialer{
		Timeout: 1200 * time.Millisecond,
	}).DialContext

	return &Coordinator{
		broker:        broker,
		Audit:         NewAuditLogger(0),
		role:          role,
		primaryURLs:   urls,
		primaryToken:  strings.TrimSpace(cfg.PrimaryToken),
		failThreshold: ft,
		probeInterval: pi,
		forwardClient: &http.Client{
			Timeout:   40 * time.Second,
			Transport: fwdTr,
		},
		probeClient: &http.Client{
			Timeout:   2 * time.Second,
			Transport: probeTr,
		},
		localReplies: make(map[string]time.Time),
		activeNotify: make(chan struct{}, 1),
	}
}

func (c *Coordinator) Role() string {
	return c.role
}

// IsActive reports whether this relay is currently serving requests from its own local Broker
// (always true for primary; true for standby when promoted).
func (c *Coordinator) IsActive() bool {
	if c.role == RolePrimary {
		return true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.promoted
}

// Mode returns "active" or "forwarding".
func (c *Coordinator) Mode() string {
	if c.IsActive() {
		return "active"
	}
	return "forwarding"
}

// ActiveNotify returns a channel signaled whenever standby transitions to active.
func (c *Coordinator) ActiveNotify() <-chan struct{} {
	return c.activeNotify
}

func (c *Coordinator) signalActive() {
	select {
	case c.activeNotify <- struct{}{}:
	default:
	}
}

func (c *Coordinator) recordLocalReply(queue string) {
	if !strings.HasPrefix(queue, "r-") {
		return
	}
	c.mu.Lock()
	c.localReplies[queue] = time.Now().Add(120 * time.Second)
	c.mu.Unlock()
}

func (c *Coordinator) isLocalReply(queue string) bool {
	if !strings.HasPrefix(queue, "r-") {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	exp, ok := c.localReplies[queue]
	if !ok {
		return false
	}
	if time.Now().After(exp) {
		delete(c.localReplies, queue)
		return false
	}
	return true
}

func (c *Coordinator) onPrimarySuccess() {
	if c.role != RoleStandby {
		return
	}
	c.mu.Lock()
	c.consecutiveFails = 0
	c.mu.Unlock()
}

func (c *Coordinator) onPrimaryFailure(reason error) {
	if c.role != RoleStandby {
		return
	}
	c.mu.Lock()
	c.consecutiveFails++
	wasPromoted := c.promoted
	if c.consecutiveFails >= c.failThreshold {
		c.promoted = true
	}
	nowPromoted := c.promoted
	fails := c.consecutiveFails
	c.mu.Unlock()

	if !wasPromoted && nowPromoted {
		log.Printf("[mb-relay] primary unreachable (%d consecutive failures, last: %v) -> PROMOTED standby to active mode", fails, reason)
		c.signalActive()
	} else if !nowPromoted {
		log.Printf("[mb-relay] primary forward failed (%d/%d: %v) -> serving request locally", fails, c.failThreshold, reason)
	}
}

// RunProbeLoop runs in background on standby nodes: when promoted, probes primary periodically
// and automatically demotes back to forwarding mode once primary recovers.
func (c *Coordinator) RunProbeLoop(ctx context.Context) {
	if c.role != RoleStandby {
		return
	}
	ticker := time.NewTicker(c.probeInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.pruneLocalReplies()
			if !c.IsActive() {
				continue
			}
			if url, ok := c.probePrimary(ctx); ok {
				c.mu.Lock()
				c.promoted = false
				c.consecutiveFails = 0
				c.mu.Unlock()
				log.Printf("[mb-relay] primary recovered (%s) -> DEMOTED standby back to forwarding mode", url)
			}
		}
	}
}

func (c *Coordinator) pruneLocalReplies() {
	now := time.Now()
	c.mu.Lock()
	for q, exp := range c.localReplies {
		if now.After(exp) {
			delete(c.localReplies, q)
		}
	}
	c.mu.Unlock()
}

func (c *Coordinator) probePrimary(ctx context.Context) (string, bool) {
	for _, base := range c.primaryURLs {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/health", nil)
		if err != nil {
			continue
		}
		resp, err := c.probeClient.Do(req)
		if err != nil {
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			return base, true
		}
	}
	return "", false
}

// Handler returns an HTTP handler wired to this Coordinator (with Bearer auth on /v1/*).
func (c *Coordinator) Handler(ingressToken string) http.Handler {
	localSrv := NewServer(c.broker, ingressToken)
	localSrv.Audit = c.Audit
	localHandler := localSrv.rawHandler()

	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method not allowed"})
			return
		}
		q, m := c.broker.Stats()
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":       true,
			"service":  "mb-relay",
			"role":     c.role,
			"mode":     c.Mode(),
			"queues":   q,
			"messages": m,
		})
	})

	forwardOrLocal := localSrv.withAuth(func(w http.ResponseWriter, r *http.Request) {
		if c.role == RolePrimary {
			localHandler.ServeHTTP(w, r)
			return
		}

		// Inspect target queue for ephemeral r-* tracking
		reqQueue := ""
		if strings.HasPrefix(r.URL.Path, "/v1/poll/") {
			reqQueue = strings.TrimPrefix(r.URL.Path, "/v1/poll/")
		}

		if c.IsActive() {
			if reqQueue != "" {
				c.recordLocalReply(reqQueue)
			}
			localHandler.ServeHTTP(w, r)
			return
		}

		// In forwarding mode: still drain in-flight local r-* replies cleanly
		if reqQueue != "" && c.isLocalReply(reqQueue) {
			localHandler.ServeHTTP(w, r)
			return
		}

		var bodyBytes []byte
		if r.Method == http.MethodPost {
			var err error
			bodyBytes, err = io.ReadAll(io.LimitReader(r.Body, MaxBodyBytes+1))
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "read body failed"})
				return
			}
			// If a worker is sending a reply to an in-flight local r-* queue, serve locally!
			var peek struct {
				To string `json:"to"`
			}
			if json.Unmarshal(bodyBytes, &peek) == nil && c.isLocalReply(peek.To) {
				r.Body = io.NopCloser(bytes.NewReader(bodyBytes))
				localHandler.ServeHTTP(w, r)
				return
			}
		}

		if err := c.tryForward(w, r, bodyBytes); err == nil {
			c.onPrimarySuccess()
			return
		} else {
			if r.Context().Err() != nil {
				return // client canceled
			}
			c.onPrimaryFailure(err)
		}

		// Instant zero-delay fallback to local Broker for this request!
		if reqQueue != "" {
			c.recordLocalReply(reqQueue)
		}
		if r.Method == http.MethodPost {
			r.Body = io.NopCloser(bytes.NewReader(bodyBytes))
		}
		localHandler.ServeHTTP(w, r)
	})

	mux.HandleFunc("/v1/", forwardOrLocal)
	return WithSecurityAudit(mux, c.Audit)
}

func (c *Coordinator) tryForward(w http.ResponseWriter, r *http.Request, bodyBytes []byte) error {
	var lastErr error
	pathAndQuery := r.URL.Path
	if r.URL.RawQuery != "" {
		pathAndQuery += "?" + r.URL.RawQuery
	}

	for _, base := range c.primaryURLs {
		var bodyReader io.Reader
		if len(bodyBytes) > 0 {
			bodyReader = bytes.NewReader(bodyBytes)
		}
		upReq, err := http.NewRequestWithContext(r.Context(), r.Method, base+pathAndQuery, bodyReader)
		if err != nil {
			lastErr = err
			continue
		}
		if ct := r.Header.Get("Content-Type"); ct != "" {
			upReq.Header.Set("Content-Type", ct)
		}
		if c.primaryToken != "" {
			upReq.Header.Set("Authorization", "Bearer "+c.primaryToken)
		} else if auth := r.Header.Get("Authorization"); auth != "" {
			upReq.Header.Set("Authorization", auth)
		}

		resp, err := c.forwardClient.Do(upReq)
		if err != nil {
			lastErr = err
			continue
		}
		// Treat 502/503/504 from an upstream reverse proxy as unavailable
		if resp.StatusCode == http.StatusBadGateway || resp.StatusCode == http.StatusServiceUnavailable || resp.StatusCode == http.StatusGatewayTimeout {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			resp.Body.Close()
			lastErr = errors.New(resp.Status)
			continue
		}

		defer resp.Body.Close()
		for k, vals := range resp.Header {
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
		return nil
	}
	if lastErr == nil {
		lastErr = errors.New("no primary urls configured")
	}
	return lastErr
}
