package main

import (
	"context"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/nieyuanhong/mb/internal/ghbus"
	"github.com/nieyuanhong/mb/internal/relay"
)

func loadEnvFile(path string) {
	path = strings.TrimSpace(path)
	if path == "" {
		return
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return
	}
	text := strings.TrimPrefix(string(raw), "\uFEFF")
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || !strings.Contains(line, "=") {
			continue
		}
		k, v, _ := strings.Cut(line, "=")
		k = strings.TrimSpace(k)
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		if k != "" && os.Getenv(k) == "" {
			_ = os.Setenv(k, v)
		}
	}
}

func envOr(k, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return fallback
}

func envIntOr(k string, fallback int) int {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return fallback
}

func splitCSV(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func main() {
	// Pre-scan for -env flag so env file populates defaults before flag parsing
	for i := 1; i < len(os.Args); i++ {
		arg := os.Args[i]
		if arg == "-env" && i+1 < len(os.Args) {
			loadEnvFile(os.Args[i+1])
			break
		}
		if strings.HasPrefix(arg, "-env=") {
			loadEnvFile(strings.TrimPrefix(arg, "-env="))
			break
		}
	}
	if p := os.Getenv("MB_RELAY_ENV_FILE"); p != "" {
		loadEnvFile(p)
	}

	_ = flag.String("env", envOr("MB_RELAY_ENV_FILE", ""), "Optional env file to load before flags")
	logPath := flag.String("log", envOr("MB_RELAY_LOG", ""), "Optional log file path")
	listenAddr := flag.String("listen", envOr("MB_RELAY_LISTEN", "127.0.0.1:18792"), "HTTP listen address (public/ingress side)")
	workerAddr := flag.String("worker-listen", envOr("MB_RELAY_WORKER_LISTEN", ""), "Optional second listen address for LAN/Tailnet workers")
	ingressToken := flag.String("ingress-token", envOr("MB_INGRESS_TOKEN", ""), "Optional Bearer token to block public queue flooding (cannot decrypt E2EE payloads)")
	workerToken := flag.String("worker-token", envOr("MB_WORKER_TOKEN", ""), "Optional Bearer token for worker-listen address (defaults to ingress-token if unset)")

	// Primary/Standby flags
	role := flag.String("role", envOr("MB_RELAY_ROLE", relay.RolePrimary), "Relay role: primary or standby")
	primaryURLs := flag.String("primary-urls", envOr("MB_RELAY_PRIMARY_URLS", ""), "Comma-separated primary relay LAN/Tailnet URLs (standby mode)")
	failThreshold := flag.Int("fail-threshold", envIntOr("MB_RELAY_FAIL_THRESHOLD", 2), "Consecutive forward failures before standby promotes to active")
	probeSec := flag.Int("probe-interval", envIntOr("MB_RELAY_PROBE_INTERVAL", 30), "Seconds between primary recovery probes when standby is promoted")

	// GitHub Tier-3 blind bridge & encrypted endpoint beacon flags
	ghRepo := flag.String("gh-repo", envOr("MB_GH_REPO", ""), "Optional GitHub private repo (owner/repo) for Tier-3 blind bridge & endpoint beacon")
	ghToken := flag.String("gh-token", envOr("MB_GH_TOKEN", envOr("GH_TOKEN", "")), "GitHub PAT scoped to MB_GH_REPO Issues:RW")
	ghPollSec := flag.Int("gh-poll", envIntOr("MB_GH_POLL_SEC", 2), "GitHub blind bridge poll interval seconds (uses ETag 304)")
	beaconSlot := flag.String("beacon-slot", envOr("MB_BEACON_SLOT", ""), "Beacon slot name (primary or secondary) to publish dynamic tunnel URL")
	cfMetricsURL := flag.String("cf-metrics", envOr("MB_CF_METRICS_URL", ""), "Optional cloudflared metrics quicktunnel URL (e.g. http://127.0.0.1:20241/quicktunnel)")
	publicURL := flag.String("public-url", envOr("MB_PUBLIC_URL", ""), "Optional static public HTTPS URL (e.g. Named Tunnel custom domain)")
	relayID := flag.String("relay-id", envOr("MB_RELAY_ID", ""), "Optional human label for beacon metadata")
	flag.Parse()

	if strings.TrimSpace(*logPath) != "" {
		if f, err := os.OpenFile(strings.TrimSpace(*logPath), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); err == nil {
			defer f.Close()
			log.SetOutput(f)
		}
	}

	broker := relay.NewBroker()
	coord := relay.NewCoordinator(broker, relay.CoordinatorConfig{
		Role:          *role,
		PrimaryURLs:   splitCSV(*primaryURLs),
		PrimaryToken:  *ingressToken,
		FailThreshold: *failThreshold,
		ProbeInterval: time.Duration(*probeSec) * time.Second,
	})

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Background GC for expired envelopes, stale ephemeral queues, and rate-limited audit summaries
	go func() {
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				broker.GC()
				coord.Audit.Flush(false)
			}
		}
	}()

	// Standby periodic recovery probe loop
	go coord.RunProbeLoop(ctx)

	// Optional GitHub blind bridge & encrypted beacon watcher
	if strings.TrimSpace(*ghRepo) != "" && strings.TrimSpace(*ghToken) != "" {
		ghClient, err := ghbus.NewClient(*ghRepo, *ghToken, *ingressToken)
		if err != nil {
			log.Printf("[mb-relay] WARNING: failed to init github bus client: %v", err)
		} else {
			bridge := relay.NewGitHubBridge(broker, coord, ghClient, time.Duration(*ghPollSec)*time.Second)
			go bridge.Run(ctx)

			slot := strings.TrimSpace(*beaconSlot)
			if slot == "" && (strings.TrimSpace(*cfMetricsURL) != "" || strings.TrimSpace(*publicURL) != "") {
				if coord.Role() == relay.RoleStandby {
					slot = "secondary"
				} else {
					slot = "primary"
				}
			}
			if slot != "" && (strings.TrimSpace(*cfMetricsURL) != "" || strings.TrimSpace(*publicURL) != "") {
				id := strings.TrimSpace(*relayID)
				if id == "" {
					id, _ = os.Hostname()
				}
				watcher := relay.NewBeaconWatcher(ghClient, relay.BeaconWatcherConfig{
					Slot:       slot,
					RelayID:    id,
					MetricsURL: *cfMetricsURL,
					StaticURL:  *publicURL,
				})
				go watcher.Run(ctx)
			}
		}
	}

	pubSrv := &http.Server{
		Addr:              *listenAddr,
		Handler:           coord.Handler(*ingressToken),
		ReadHeaderTimeout: 10 * time.Second,
		WriteTimeout:      45 * time.Second,
		IdleTimeout:       90 * time.Second,
	}

	var servers []*http.Server
	servers = append(servers, pubSrv)

	if strings.TrimSpace(*workerAddr) != "" {
		wt := *workerToken
		if wt == "" {
			wt = *ingressToken
		}
		wSrv := &http.Server{
			Addr:              strings.TrimSpace(*workerAddr),
			Handler:           coord.Handler(wt),
			ReadHeaderTimeout: 10 * time.Second,
			WriteTimeout:      45 * time.Second,
			IdleTimeout:       90 * time.Second,
		}
		servers = append(servers, wSrv)
	}

	errCh := make(chan error, len(servers))
	for _, srv := range servers {
		s := srv
		go func() {
			log.Printf("[mb-relay] listening on %s (role=%s mode=%s; blind E2EE relay, zero encryption keys)", s.Addr, coord.Role(), coord.Mode())
			if err := s.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				errCh <- err
			}
		}()
	}

	select {
	case <-ctx.Done():
		log.Printf("[mb-relay] shutting down...")
		coord.Audit.Flush(true)
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for _, srv := range servers {
			_ = srv.Shutdown(shutCtx)
		}
	case err := <-errCh:
		log.Fatalf("[mb-relay] server error: %v", err)
	}
}
