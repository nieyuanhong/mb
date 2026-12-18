package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/nieyuanhong/mb/internal/ghbus"
	"github.com/nieyuanhong/mb/internal/protocol"
)

const (
	TierPrimary   = "primary"
	TierSecondary = "secondary"
	TierGitHub    = "github"
)

// RouterConfig configures multi-tier instant failover (Primary -> Secondary -> GitHub Beacon / Bus)
// with persisted sticky failover and periodic primary recovery probes.
type RouterConfig struct {
	PrimaryURLs   []string      // ordered HTTP(S) URLs for primary tier (LAN / Tailnet / public)
	SecondaryURLs []string      // ordered HTTP(S) URLs for secondary tier
	IngressToken  string        // Bearer token for HTTP relays & beacon encryption
	GHRepo        string        // optional GitHub private repo "owner/repo"
	GHToken       string        // GitHub PAT for beacon & Tier-3 bus
	GHAPIBase     string        // optional override for tests
	StateFile     string        // persisted route state JSON path
	FailThreshold int           // consecutive real failures before flipping active default tier (default 2)
	ProbeInterval time.Duration // interval between recovery probes when failed over (default 2m)
}

// RouteState is persisted across short-lived mb CLI runs.
type RouteState struct {
	ActiveTier         string            `json:"active_tier"`
	PrimaryFailCount   int               `json:"primary_fail_count"`
	SecondaryFailCount int               `json:"secondary_fail_count"`
	NextProbeUnix      int64             `json:"next_probe_unix"`
	BeaconURLs         map[string]string `json:"beacon_urls,omitempty"`
	LastRoute          string            `json:"last_route,omitempty"`
	UpdatedAtUnix      int64             `json:"updated_at_unix"`
}

// SmartClient executes E2EE RoundTrip & Status across Primary -> Secondary -> GitHub
// with zero-delay failover, domain-rotation detection (not counted as outage),
// sticky failover after repeated real failures, and periodic failback probes.
type SmartClient struct {
	cfg   RouterConfig
	gh    *ghbus.Client
	nowFn func() time.Time
}

func DefaultStateFile() string {
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".cache", "mb-route-state.json")
	}
	return filepath.Join(os.TempDir(), "mb-route-state.json")
}

func NewSmartClient(cfg RouterConfig) (*SmartClient, error) {
	cfg.PrimaryURLs = cleanURLs(cfg.PrimaryURLs)
	cfg.SecondaryURLs = cleanURLs(cfg.SecondaryURLs)
	cfg.IngressToken = strings.TrimSpace(cfg.IngressToken)
	cfg.GHRepo = strings.TrimSpace(cfg.GHRepo)
	cfg.GHToken = strings.TrimSpace(cfg.GHToken)
	if cfg.FailThreshold <= 0 {
		cfg.FailThreshold = 2
	}
	if cfg.ProbeInterval <= 0 {
		cfg.ProbeInterval = 2 * time.Minute
	}
	if strings.TrimSpace(cfg.StateFile) == "" {
		cfg.StateFile = DefaultStateFile()
	}

	var gh *ghbus.Client
	if cfg.GHRepo != "" && cfg.GHToken != "" {
		var err error
		gh, err = ghbus.NewClient(cfg.GHRepo, cfg.GHToken, cfg.IngressToken)
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(cfg.GHAPIBase) != "" {
			gh.APIBase = strings.TrimSpace(cfg.GHAPIBase)
		}
	}

	if len(cfg.PrimaryURLs) == 0 && len(cfg.SecondaryURLs) == 0 && gh == nil {
		return nil, errors.New("no relay URLs or GitHub bus configured")
	}

	return &SmartClient{
		cfg:   cfg,
		gh:    gh,
		nowFn: time.Now,
	}, nil
}

func cleanURLs(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	var out []string
	for _, u := range in {
		u = strings.TrimRight(strings.TrimSpace(u), "/")
		if u == "" {
			continue
		}
		if _, dup := seen[u]; dup {
			continue
		}
		seen[u] = struct{}{}
		out = append(out, u)
	}
	return out
}

func (s *SmartClient) LoadState() RouteState {
	st := RouteState{
		ActiveTier: TierPrimary,
		BeaconURLs: make(map[string]string),
	}
	raw, err := os.ReadFile(s.cfg.StateFile)
	if err != nil {
		return st
	}
	if json.Unmarshal(raw, &st) != nil {
		return RouteState{ActiveTier: TierPrimary, BeaconURLs: make(map[string]string)}
	}
	if st.ActiveTier != TierPrimary && st.ActiveTier != TierSecondary && st.ActiveTier != TierGitHub {
		st.ActiveTier = TierPrimary
	}
	if st.BeaconURLs == nil {
		st.BeaconURLs = make(map[string]string)
	}
	return st
}

func (s *SmartClient) SaveState(st RouteState) {
	st.UpdatedAtUnix = s.nowFn().Unix()
	if s.cfg.StateFile == "" {
		return
	}
	_ = os.MkdirAll(filepath.Dir(s.cfg.StateFile), 0o700)
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return
	}
	tmp := s.cfg.StateFile + ".tmp"
	if os.WriteFile(tmp, raw, 0o600) == nil {
		_ = os.Rename(tmp, s.cfg.StateFile)
	}
}

func (s *SmartClient) ResetState() error {
	if s.cfg.StateFile == "" {
		return nil
	}
	err := os.Remove(s.cfg.StateFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func (s *SmartClient) tierURLs(st *RouteState, tier string) []string {
	var list []string
	switch tier {
	case TierPrimary:
		list = append(list, s.cfg.PrimaryURLs...)
		if u := strings.TrimSpace(st.BeaconURLs[TierPrimary]); u != "" {
			list = append(list, u)
		}
	case TierSecondary:
		list = append(list, s.cfg.SecondaryURLs...)
		if u := strings.TrimSpace(st.BeaconURLs[TierSecondary]); u != "" {
			list = append(list, u)
		}
	}
	return cleanURLs(list)
}

func (s *SmartClient) probeAny(ctx context.Context, urls []string) (string, bool) {
	for _, u := range urls {
		rc := NewRelayClient(u, s.cfg.IngressToken)
		timeout := 1800 * time.Millisecond
		if isPrivateHost(u) {
			timeout = 800 * time.Millisecond
		}
		if err := rc.ProbeHealth(ctx, timeout); err == nil {
			return u, true
		}
	}
	return "", false
}

// maybeProbeRecovery checks if it is time to probe higher-priority tier(s) for failback.
func (s *SmartClient) maybeProbeRecovery(ctx context.Context, st *RouteState) {
	if st.ActiveTier == TierPrimary {
		return
	}
	now := s.nowFn().Unix()
	if now < st.NextProbeUnix {
		return
	}

	// Probe primary first
	if _, ok := s.probeAny(ctx, s.tierURLs(st, TierPrimary)); ok {
		st.ActiveTier = TierPrimary
		st.PrimaryFailCount = 0
		st.NextProbeUnix = 0
		return
	}
	// If beacon is configured, refresh beacons once to catch a rotated primary/secondary domain
	if s.gh != nil {
		if beacons, err := s.gh.ReadBeacons(ctx); err == nil {
			if bp, ok := beacons[TierPrimary]; ok && bp.URL != "" && bp.URL != st.BeaconURLs[TierPrimary] {
				st.BeaconURLs[TierPrimary] = bp.URL
				if _, ok := s.probeAny(ctx, []string{bp.URL}); ok {
					st.ActiveTier = TierPrimary
					st.PrimaryFailCount = 0
					st.NextProbeUnix = 0
					return
				}
			}
			if bs, ok := beacons[TierSecondary]; ok && bs.URL != "" && bs.URL != st.BeaconURLs[TierSecondary] {
				st.BeaconURLs[TierSecondary] = bs.URL
				if st.ActiveTier == TierGitHub {
					if _, ok := s.probeAny(ctx, []string{bs.URL}); ok {
						st.ActiveTier = TierSecondary
						st.SecondaryFailCount = 0
						st.NextProbeUnix = now + int64(s.cfg.ProbeInterval.Seconds())
						return
					}
				}
			}
		}
	}
	// If currently on github, also probe secondary
	if st.ActiveTier == TierGitHub {
		if _, ok := s.probeAny(ctx, s.tierURLs(st, TierSecondary)); ok {
			st.ActiveTier = TierSecondary
			st.SecondaryFailCount = 0
			st.NextProbeUnix = now + int64(s.cfg.ProbeInterval.Seconds())
			return
		}
	}

	st.NextProbeUnix = now + int64(s.cfg.ProbeInterval.Seconds())
}

// RoundTrip executes an E2EE request with zero-delay multi-tier failover and returns (reply, usedRoute, err).
func (s *SmartClient) RoundTrip(
	ctx context.Context,
	queueKey []byte,
	targetQueue string,
	from string,
	kind string,
	body any,
	ttlSec int,
	totalTimeout time.Duration,
) (*protocol.Message, string, error) {
	st := s.LoadState()
	s.maybeProbeRecovery(ctx, &st)

	triedURLs := make(map[string]bool)
	tryHTTPList := func(tier string, urls []string) (*protocol.Message, string, error) {
		var lastErr error
		for _, u := range urls {
			if triedURLs[u] {
				continue
			}
			triedURLs[u] = true
			rc := NewRelayClient(u, s.cfg.IngressToken)
			reply, err := rc.RoundTrip(ctx, queueKey, targetQueue, from, kind, body, ttlSec, totalTimeout)
			if err == nil {
				return reply, fmt.Sprintf("%s(%s)", tier, u), nil
			}
			if !IsTransportError(err) {
				// Relay was reachable, e.g. worker offline or auth failure — do not treat as relay down
				return nil, fmt.Sprintf("%s(%s)", tier, u), err
			}
			lastErr = err
		}
		return nil, "", lastErr
	}

	recordPrimaryRealFail := func() {
		st.PrimaryFailCount++
		if st.PrimaryFailCount >= s.cfg.FailThreshold {
			st.ActiveTier = TierSecondary
			st.NextProbeUnix = s.nowFn().Unix() + int64(s.cfg.ProbeInterval.Seconds())
		}
	}

	// Fast path when already sticky-failed-over to GitHub
	if st.ActiveTier == TierGitHub && s.gh != nil {
		reply, err := s.gh.RoundTrip(ctx, queueKey, targetQueue, from, kind, body, ttlSec, totalTimeout)
		if err == nil {
			route := fmt.Sprintf("github(%s)", s.gh.Repo)
			st.LastRoute = route
			s.SaveState(st)
			return reply, route, nil
		}
		// If GitHub itself errored, fall through and try HTTP tiers as last resort
	}

	// Order HTTP tiers based on ActiveTier
	firstTier, secondTier := TierPrimary, TierSecondary
	if st.ActiveTier == TierSecondary {
		firstTier, secondTier = TierSecondary, TierPrimary
	}

	firstURLs := s.tierURLs(&st, firstTier)
	var lastErr error

	// 1. Try active default HTTP tier
	if len(firstURLs) > 0 {
		reply, route, err := tryHTTPList(firstTier, firstURLs)
		if err == nil {
			if firstTier == TierPrimary {
				st.PrimaryFailCount = 0
			} else {
				st.SecondaryFailCount = 0
			}
			st.LastRoute = route
			s.SaveState(st)
			return reply, route, nil
		}
		if !IsTransportError(err) {
			s.SaveState(st)
			return nil, route, err
		}
		lastErr = err
	}

	// 2. Immediately try the other HTTP tier (0s delay)
	secondURLs := s.tierURLs(&st, secondTier)
	if len(secondURLs) > 0 {
		reply, route, err := tryHTTPList(secondTier, secondURLs)
		if err == nil {
			if firstTier == TierPrimary && len(firstURLs) > 0 {
				// Distinguish domain rotation vs real primary outage before counting failure
				domainRotated := false
				if s.gh != nil && len(s.cfg.PrimaryURLs) == 0 {
					if beacons, bErr := s.gh.ReadBeacons(ctx); bErr == nil {
						if bp, ok := beacons[TierPrimary]; ok && bp.URL != "" && bp.URL != st.BeaconURLs[TierPrimary] {
							st.BeaconURLs[TierPrimary] = bp.URL
							domainRotated = true
						}
					}
				}
				if !domainRotated {
					recordPrimaryRealFail()
				}
			} else if secondTier == TierPrimary {
				// Primary was dead before, now alive again!
				st.ActiveTier = TierPrimary
				st.PrimaryFailCount = 0
				st.NextProbeUnix = 0
			}
			st.LastRoute = route
			s.SaveState(st)
			return reply, route, nil
		}
		if !IsTransportError(err) {
			s.SaveState(st)
			return nil, route, err
		}
		lastErr = err
	}

	// 3. Both HTTP tiers failed (or had no cached URLs yet) -> hit GitHub!
	if s.gh == nil {
		if firstTier == TierPrimary && len(firstURLs) > 0 {
			recordPrimaryRealFail()
		}
		s.SaveState(st)
		if lastErr == nil {
			lastErr = errors.New("all configured relays failed")
		}
		return nil, "", lastErr
	}

	// 3a. Check encrypted beacon first: maybe Quick Tunnel domain rotated!
	primaryRotated := false
	secondaryRotated := false
	if beacons, bErr := s.gh.ReadBeacons(ctx); bErr == nil {
		if bp, ok := beacons[TierPrimary]; ok && bp.URL != "" && !triedURLs[bp.URL] {
			if bp.URL != st.BeaconURLs[TierPrimary] {
				primaryRotated = true
				st.BeaconURLs[TierPrimary] = bp.URL
			}
			reply, route, err := tryHTTPList(TierPrimary, []string{bp.URL})
			if err == nil {
				// Domain rotated and new primary works! Do NOT count as outage!
				st.ActiveTier = TierPrimary
				st.PrimaryFailCount = 0
				st.NextProbeUnix = 0
				st.LastRoute = route
				s.SaveState(st)
				return reply, route, nil
			}
			if !IsTransportError(err) {
				s.SaveState(st)
				return nil, route, err
			}
			lastErr = err
		}
		if bs, ok := beacons[TierSecondary]; ok && bs.URL != "" && !triedURLs[bs.URL] {
			if bs.URL != st.BeaconURLs[TierSecondary] {
				secondaryRotated = true
				st.BeaconURLs[TierSecondary] = bs.URL
			}
			reply, route, err := tryHTTPList(TierSecondary, []string{bs.URL})
			if err == nil {
				if !primaryRotated && len(firstURLs) > 0 {
					recordPrimaryRealFail()
				}
				st.SecondaryFailCount = 0
				st.LastRoute = route
				s.SaveState(st)
				return reply, route, nil
			}
			if !IsTransportError(err) {
				s.SaveState(st)
				return nil, route, err
			}
			lastErr = err
		}
	}
	_ = secondaryRotated

	// 3b. HTTP tunnels truly unreachable -> immediately fall back to GitHub Tier-3 blind mailbox!
	reply, err := s.gh.RoundTrip(ctx, queueKey, targetQueue, from, kind, body, ttlSec, totalTimeout)
	if err != nil {
		s.SaveState(st)
		return nil, fmt.Sprintf("github(%s)", s.gh.Repo), err
	}

	st.PrimaryFailCount++
	st.SecondaryFailCount++
	if st.PrimaryFailCount >= s.cfg.FailThreshold && st.SecondaryFailCount >= s.cfg.FailThreshold {
		st.ActiveTier = TierGitHub
		st.NextProbeUnix = s.nowFn().Unix() + int64(s.cfg.ProbeInterval.Seconds())
	} else if st.PrimaryFailCount >= s.cfg.FailThreshold && st.ActiveTier == TierPrimary {
		st.ActiveTier = TierSecondary
		st.NextProbeUnix = s.nowFn().Unix() + int64(s.cfg.ProbeInterval.Seconds())
	}
	route := fmt.Sprintf("github(%s)", s.gh.Repo)
	st.LastRoute = route
	s.SaveState(st)
	return reply, route, nil
}

// StatusResult holds queue statuses along with the route used.
type StatusResult struct {
	Route   string                     `json:"route"`
	Queues  []protocol.QueueStatus     `json:"queues,omitempty"`
	Beacons map[string]ghbus.BeaconPayload `json:"beacons,omitempty"`
	Note    string                     `json:"note,omitempty"`
}

// Status queries queue status via the best reachable HTTP relay, falling back to GitHub beacon inspection.
func (s *SmartClient) Status(ctx context.Context) (*StatusResult, error) {
	st := s.LoadState()
	s.maybeProbeRecovery(ctx, &st)

	tried := make(map[string]bool)
	tryStatus := func(tier string, urls []string) (*StatusResult, error) {
		var lastErr error
		for _, u := range urls {
			if tried[u] {
				continue
			}
			tried[u] = true
			rc := NewRelayClient(u, s.cfg.IngressToken)
			qs, err := rc.Status(ctx)
			if err == nil {
				route := fmt.Sprintf("%s(%s)", tier, u)
				st.LastRoute = route
				s.SaveState(st)
				return &StatusResult{Route: route, Queues: qs}, nil
			}
			if !IsTransportError(err) {
				return nil, err
			}
			lastErr = err
		}
		return nil, lastErr
	}

	order := []string{TierPrimary, TierSecondary}
	if st.ActiveTier == TierSecondary {
		order = []string{TierSecondary, TierPrimary}
	}
	var lastErr error
	for _, tier := range order {
		if urls := s.tierURLs(&st, tier); len(urls) > 0 {
			res, err := tryStatus(tier, urls)
			if err == nil {
				return res, nil
			}
			if !IsTransportError(err) {
				return nil, err
			}
			lastErr = err
		}
	}

	// Refresh beacons from GitHub and retry newly discovered URLs
	if s.gh != nil {
		beacons, bErr := s.gh.ReadBeacons(ctx)
		if bErr == nil {
			for _, tier := range []string{TierPrimary, TierSecondary} {
				if bp, ok := beacons[tier]; ok && bp.URL != "" {
					st.BeaconURLs[tier] = bp.URL
					if !tried[bp.URL] {
						if res, err := tryStatus(tier, []string{bp.URL}); err == nil {
							res.Beacons = beacons
							return res, nil
						}
					}
				}
			}
			s.SaveState(st)
			return &StatusResult{
				Route:   fmt.Sprintf("github(%s)", s.gh.Repo),
				Beacons: beacons,
				Note:    "HTTP relays unreachable; GitHub Tier-3 blind bus is active (use `mb ping -to <node>` to verify worker liveness)",
			}, nil
		}
		lastErr = bErr
	}

	if lastErr == nil {
		lastErr = errors.New("all relays unreachable")
	}
	return nil, lastErr
}
