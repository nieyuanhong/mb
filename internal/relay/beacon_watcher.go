package relay

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/nieyuanhong/mb/internal/ghbus"
)

// BeaconWatcher watches either a Cloudflare Quick Tunnel metrics endpoint
// (e.g. http://127.0.0.1:20241/quicktunnel) or a static public URL, and publishes
// encrypted endpoint updates to GitHub whenever the URL changes.
type BeaconWatcher struct {
	gh           *ghbus.Client
	slot         string // "primary" or "secondary"
	relayID      string
	metricsURL   string
	staticURL    string
	pollInterval time.Duration
	httpClient   *http.Client
}

type BeaconWatcherConfig struct {
	Slot         string
	RelayID      string
	MetricsURL   string // e.g. http://127.0.0.1:20241/quicktunnel
	StaticURL    string // optional fixed URL (e.g. Named Tunnel custom domain)
	PollInterval time.Duration
}

func NewBeaconWatcher(gh *ghbus.Client, cfg BeaconWatcherConfig) *BeaconWatcher {
	pi := cfg.PollInterval
	if pi <= 0 {
		pi = 15 * time.Second
	}
	return &BeaconWatcher{
		gh:           gh,
		slot:         strings.TrimSpace(cfg.Slot),
		relayID:      strings.TrimSpace(cfg.RelayID),
		metricsURL:   strings.TrimSpace(cfg.MetricsURL),
		staticURL:    strings.TrimRight(strings.TrimSpace(cfg.StaticURL), "/"),
		pollInterval: pi,
		httpClient:   &http.Client{Timeout: 5 * time.Second},
	}
}

func (w *BeaconWatcher) Run(ctx context.Context) {
	if w.slot == "" || (w.metricsURL == "" && w.staticURL == "") {
		return
	}
	log.Printf("[mb-relay][beacon] watching slot=%s (metrics=%q static=%q)", w.slot, w.metricsURL, w.staticURL)

	var lastURL string
	var lastPublish time.Time

	checkAndPublish := func() {
		u := w.resolveURL(ctx)
		if u == "" {
			return
		}
		if u == lastURL && time.Since(lastPublish) < 6*time.Hour {
			return
		}
		if err := w.gh.PublishBeacon(ctx, w.slot, u, w.relayID); err != nil {
			log.Printf("[mb-relay][beacon] publish slot=%s url=%s failed: %v", w.slot, u, err)
			return
		}
		lastURL = u
		lastPublish = time.Now()
		log.Printf("[mb-relay][beacon] published encrypted beacon slot=%s url=%s", w.slot, u)
	}

	// Fast initial polls so Quick Tunnel startup publishes within seconds
	for _, d := range []time.Duration{2 * time.Second, 3 * time.Second, 5 * time.Second} {
		checkAndPublish()
		if lastURL != "" {
			break
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(d):
		}
	}

	ticker := time.NewTicker(w.pollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			checkAndPublish()
		}
	}
}

func (w *BeaconWatcher) resolveURL(ctx context.Context) string {
	if w.staticURL != "" {
		return w.staticURL
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, w.metricsURL, nil)
	if err != nil {
		return ""
	}
	resp, err := w.httpClient.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8192))
	if err != nil {
		return ""
	}
	var qt struct {
		Hostname string `json:"hostname"`
		URL      string `json:"url"`
	}
	if err := json.Unmarshal(raw, &qt); err != nil {
		return ""
	}
	if qt.URL != "" {
		return strings.TrimRight(strings.TrimSpace(qt.URL), "/")
	}
	h := strings.TrimSpace(qt.Hostname)
	if h == "" {
		return ""
	}
	if !strings.HasPrefix(h, "http://") && !strings.HasPrefix(h, "https://") {
		h = "https://" + h
	}
	return strings.TrimRight(h, "/")
}
