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

	GHFallbackModeGuarded    = "guarded"
	GHFallbackModeBeaconOnly = "beacon-only"
	GHFallbackModeFull       = "full"

	defaultGHMaxJobs        = 2
	defaultGHWindow         = 10 * time.Minute
	defaultGHCooldown       = 10 * time.Minute
	defaultBeaconMinRefresh = 30 * time.Second
)

// ErrGitHubFallbackBlocked is returned when GitHub Tier-3 fallback is blocked by
// MB_GH_FALLBACK_MODE, MB_GH_MAX_JOBS circuit breaker, secondary rate-limit cooldown,
// or caller-requested DisableGitHub (e.g. high-frequency test_status log tailing).
var ErrGitHubFallbackBlocked = errors.New("github tier-3 fallback blocked")

// RoundTripOptions controls per-call routing policy.
type RoundTripOptions struct {
	// DisableGitHub forbids using GitHub Tier-3 blind mailbox for this call
	// (HTTP primary/secondary + Beacon discovery remain allowed).
	DisableGitHub bool
}

// RouterConfig configures multi-tier instant failover (Primary -> Secondary -> GitHub Beacon / Bus)
// with persisted sticky failover, periodic primary recovery probes, and GitHub rate-limit guardrails.
type RouterConfig struct {
	PrimaryURLs    []string      // ordered HTTP(S) URLs for primary tier (LAN / Tailnet / public)
	SecondaryURLs  []string      // ordered HTTP(S) URLs for secondary tier
	IngressToken   string        // Bearer token for HTTP relays & beacon encryption
	GHRepo         string        // optional GitHub private repo "owner/repo"
	GHToken        string        // GitHub PAT for beacon & Tier-3 bus
	GHAPIBase      string        // optional override for tests
	StateFile      string        // persisted route state JSON path
	FailThreshold  int           // consecutive real failures before flipping active default tier (default 2)
	ProbeInterval  time.Duration // interval between recovery probes when failed over (default 2m)
	GHFallbackMode string        // "guarded" (default), "beacon-only", or "full"
	GHMaxJobs      int           // max non-exempt GitHub Tier-3 calls per GHWindow in guarded mode (default 2)
	GHWindow       time.Duration // sliding window for GHMaxJobs (default 10m)
	GHCooldown     time.Duration // circuit-breaker cooldown after GitHub 403/429 secondary rate limit (default 10m)
}

// RouteState is persisted across short-lived mb CLI runs.
type RouteState struct {
	ActiveTier           string            `json:"active_tier"`
	PrimaryFailCount     int               `json:"primary_fail_count"`
	SecondaryFailCount   int               `json:"secondary_fail_count"`
	NextProbeUnix        int64             `json:"next_probe_unix"`
	BeaconURLs           map[string]string `json:"beacon_urls,omitempty"`
	BeaconETag           string            `json:"beacon_etag,omitempty"`
	BeaconCheckedAtUnix  int64             `json:"beacon_checked_at_unix,omitempty"`
	LastRoute            string            `json:"last_route,omitempty"`
	GHFallbackTimestamps []int64           `json:"gh_fallback_timestamps,omitempty"`
	GHBlockedUntilUnix   int64             `json:"gh_blocked_until_unix,omitempty"`
	UpdatedAtUnix        int64             `json:"updated_at_unix"`
}

// SmartClient executes E2EE RoundTrip & Status across Primary -> Secondary -> GitHub
// with zero-delay failover, domain-rotation detection (not counted as outage),
// sticky failover after repeated real failures, periodic failback probes,
// and atomic Reserve-Before-Send GitHub Tier-3 rate-limit circuit breaking.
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

func NormalizeGHFallbackMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", GHFallbackModeGuarded:
		return GHFallbackModeGuarded
	case GHFallbackModeBeaconOnly, "beacon", "off", "disabled", "none":
		return GHFallbackModeBeaconOnly
	case GHFallbackModeFull, "unrestricted", "all":
		return GHFallbackModeFull
	default:
		return GHFallbackModeGuarded
	}
}

func isGitHubExemptKind(kind string) bool {
	// Reserve GitHub Tier-3 write budget for emergency rescue control plane even when
	// regular workload traffic (test_run/exec/batch/file_*) is circuit-broken.
	return strings.EqualFold(strings.TrimSpace(kind), "guard")
}

func isGitHubRateLimitError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "secondary rate limit") ||
		strings.Contains(msg, "temporarily blocked from content creation") ||
		strings.Contains(msg, "api rate limit exceeded") ||
		strings.Contains(msg, "http 429") ||
		(strings.Contains(msg, "http 403") && strings.Contains(msg, "rate limit"))
}

func NewSmartClient(cfg RouterConfig) (*SmartClient, error) {
	cfg.PrimaryURLs = cleanURLs(cfg.PrimaryURLs)
	cfg.SecondaryURLs = cleanURLs(cfg.SecondaryURLs)
	cfg.IngressToken = strings.TrimSpace(cfg.IngressToken)
	cfg.GHRepo = strings.TrimSpace(cfg.GHRepo)
	cfg.GHToken = strings.TrimSpace(cfg.GHToken)
	cfg.GHFallbackMode = NormalizeGHFallbackMode(cfg.GHFallbackMode)
	if cfg.FailThreshold <= 0 {
		cfg.FailThreshold = 2
	}
	if cfg.ProbeInterval <= 0 {
		cfg.ProbeInterval = 2 * time.Minute
	}
	if cfg.GHMaxJobs <= 0 {
		cfg.GHMaxJobs = defaultGHMaxJobs
	}
	if cfg.GHWindow <= 0 {
		cfg.GHWindow = defaultGHWindow
	}
	if cfg.GHCooldown <= 0 {
		cfg.GHCooldown = defaultGHCooldown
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

	sc := &SmartClient{
		cfg:   cfg,
		gh:    gh,
		nowFn: time.Now,
	}
	// Seed persisted Beacon ETag/URLs into ghbus client so short-lived CLI calls benefit from HTTP 304.
	if sc.gh != nil {
		st := sc.LoadState()
		if st.BeaconETag != "" && len(st.BeaconURLs) > 0 {
			cached := make(map[string]ghbus.BeaconPayload, len(st.BeaconURLs))
			for slot, u := range st.BeaconURLs {
				if strings.TrimSpace(u) != "" {
					cached[slot] = ghbus.BeaconPayload{Slot: slot, URL: u}
				}
			}
			sc.gh.SeedBeaconCache(st.BeaconETag, cached)
		}
	}
	return sc, nil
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

// ActiveRouteHint returns a best-effort label of the currently active route for start headers.
func (s *SmartClient) ActiveRouteHint() string {
	st := s.LoadState()
	if strings.TrimSpace(st.LastRoute) != "" {
		return st.LastRoute
	}
	if st.ActiveTier != "" {
		return st.ActiveTier
	}
	return TierPrimary
}

func (s *SmartClient) loadStateUnlocked() RouteState {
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

func (s *SmartClient) saveStateUnlocked(st RouteState) {
	st.UpdatedAtUnix = s.nowFn().Unix()
	if s.cfg.StateFile == "" {
		return
	}
	_ = os.MkdirAll(filepath.Dir(s.cfg.StateFile), 0o700)
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return
	}
	tmp := fmt.Sprintf("%s.%d.%d.tmp", s.cfg.StateFile, os.Getpid(), time.Now().UnixNano())
	if os.WriteFile(tmp, raw, 0o600) == nil {
		if os.Rename(tmp, s.cfg.StateFile) != nil {
			_ = os.Remove(tmp)
		}
	}
}

func (s *SmartClient) LoadState() RouteState {
	var st RouteState
	withStateLock(s.cfg.StateFile, func() {
		st = s.loadStateUnlocked()
	})
	return st
}

// SaveState persists route state with monotonic merge of GitHub circuit-breaker fields
// so concurrent CLI processes cannot accidentally clobber a newly-tripped cooldown or slot count.
func (s *SmartClient) SaveState(st RouteState) {
	withStateLock(s.cfg.StateFile, func() {
		latest := s.loadStateUnlocked()
		now := s.nowFn().Unix()
		// Preserve higher GHBlockedUntilUnix unless caller explicitly cleared via Reset/HTTP recovery helper.
		if latest.GHBlockedUntilUnix > st.GHBlockedUntilUnix {
			st.GHBlockedUntilUnix = latest.GHBlockedUntilUnix
		}
		// Monotonic union of GHFallbackTimestamps within window.
		if len(latest.GHFallbackTimestamps) > 0 {
			st.GHFallbackTimestamps = mergeTimestamps(st.GHFallbackTimestamps, latest.GHFallbackTimestamps, now-int64(s.cfg.GHWindow.Seconds()))
		}
		if st.BeaconETag == "" && latest.BeaconETag != "" {
			st.BeaconETag = latest.BeaconETag
		}
		if latest.BeaconCheckedAtUnix > st.BeaconCheckedAtUnix {
			st.BeaconCheckedAtUnix = latest.BeaconCheckedAtUnix
		}
		s.saveStateUnlocked(st)
	})
}

// mutateState performs a locked Read-Modify-Write on RouteState (never held across network I/O).
func (s *SmartClient) mutateState(fn func(*RouteState)) RouteState {
	var out RouteState
	withStateLock(s.cfg.StateFile, func() {
		st := s.loadStateUnlocked()
		fn(&st)
		s.saveStateUnlocked(st)
		out = st
	})
	return out
}

func mergeTimestamps(a, b []int64, cutoff int64) []int64 {
	var out []int64
	out = append(out, a...)
	out = append(out, b...)
	kept := out[:0]
	for _, ts := range out {
		if ts >= cutoff {
			kept = append(kept, ts)
		}
	}
	if len(kept) == 0 {
		return nil
	}
	// Preserve multiplicity up to a sane cap while dropping exact duplicates only when lengths match?
	// Use unique-per-item? Multiple concurrent jobs in the same second share the same Unix second,
	// so keep max(count in a, count in b) per second to avoid double-counting on merge.
	countsA := make(map[int64]int)
	for _, ts := range a {
		if ts >= cutoff {
			countsA[ts]++
		}
	}
	countsB := make(map[int64]int)
	for _, ts := range b {
		if ts >= cutoff {
			countsB[ts]++
		}
	}
	merged := make([]int64, 0, len(kept))
	seen := make(map[int64]bool)
	for _, ts := range kept {
		if seen[ts] {
			continue
		}
		seen[ts] = true
		n := countsA[ts]
		if countsB[ts] > n {
			n = countsB[ts]
		}
		for i := 0; i < n; i++ {
			merged = append(merged, ts)
		}
	}
	return merged
}

func (s *SmartClient) ResetState() error {
	if s.cfg.StateFile == "" {
		return nil
	}
	var err error
	withStateLock(s.cfg.StateFile, func() {
		err = os.Remove(s.cfg.StateFile)
		if errors.Is(err, os.ErrNotExist) {
			err = nil
		}
	})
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

func (s *SmartClient) clearGHGuardAtomic(updateFn func(*RouteState)) {
	s.mutateState(func(st *RouteState) {
		st.GHFallbackTimestamps = nil
		st.GHBlockedUntilUnix = 0
		if updateFn != nil {
			updateFn(st)
		}
	})
}

func (s *SmartClient) pruneGHTimestamps(st *RouteState, now int64) {
	if len(st.GHFallbackTimestamps) == 0 {
		return
	}
	cutoff := now - int64(s.cfg.GHWindow.Seconds())
	kept := st.GHFallbackTimestamps[:0]
	for _, ts := range st.GHFallbackTimestamps {
		if ts >= cutoff {
			kept = append(kept, ts)
		}
	}
	if len(kept) == 0 {
		st.GHFallbackTimestamps = nil
	} else {
		st.GHFallbackTimestamps = kept
	}
}

// reserveGitHubSlot atomically checks guardrails and reserves a GitHub Tier-3 slot
// BEFORE any network call (Reserve-Before-Send), eliminating concurrent TOCTOU overshoot.
func (s *SmartClient) reserveGitHubSlot(kind string, opts RoundTripOptions, lastHTTPErr error) (usedCount int, err error) {
	if opts.DisableGitHub {
		if lastHTTPErr != nil {
			return 0, fmt.Errorf("%w: HTTP relays unreachable (%v) and GitHub Tier-3 is disabled for %q", ErrGitHubFallbackBlocked, lastHTTPErr, kind)
		}
		return 0, fmt.Errorf("%w: HTTP relays unreachable and GitHub Tier-3 is disabled for %q", ErrGitHubFallbackBlocked, kind)
	}

	withStateLock(s.cfg.StateFile, func() {
		st := s.loadStateUnlocked()
		now := s.nowFn().Unix()
		s.pruneGHTimestamps(&st, now)

		if st.GHBlockedUntilUnix > now {
			rem := time.Duration(st.GHBlockedUntilUnix-now) * time.Second
			err = fmt.Errorf("%w: GitHub secondary rate-limit circuit breaker active for %s (check Cloudflare tunnel on relay host)", ErrGitHubFallbackBlocked, rem)
			return
		}

		if isGitHubExemptKind(kind) {
			return
		}

		switch s.cfg.GHFallbackMode {
		case GHFallbackModeBeaconOnly:
			if lastHTTPErr != nil {
				err = fmt.Errorf("%w: HTTP relays unreachable (%v); MB_GH_FALLBACK_MODE=beacon-only reserves GitHub for Beacon discovery and `mb guard`", ErrGitHubFallbackBlocked, lastHTTPErr)
			} else {
				err = fmt.Errorf("%w: HTTP relays unreachable; MB_GH_FALLBACK_MODE=beacon-only reserves GitHub for Beacon discovery and `mb guard`", ErrGitHubFallbackBlocked)
			}
			return
		case GHFallbackModeGuarded:
			if len(st.GHFallbackTimestamps) >= s.cfg.GHMaxJobs {
				err = fmt.Errorf("%w: HTTP relays unreachable and GitHub Tier-3 circuit breaker OPEN (%d/%d fallback jobs used in last %s) — check Cloudflare tunnel on relay host before retrying (`mb guard` remains available)",
					ErrGitHubFallbackBlocked, len(st.GHFallbackTimestamps), s.cfg.GHMaxJobs, s.cfg.GHWindow)
				return
			}
			// Reserve slot atomically before sending to GitHub.
			st.GHFallbackTimestamps = append(st.GHFallbackTimestamps, now)
			usedCount = len(st.GHFallbackTimestamps)
			s.saveStateUnlocked(st)
		case GHFallbackModeFull:
			return
		}
	})
	return usedCount, err
}

// readBeaconsWithCache uses persisted ETag + 30s throttle (unless force=true) to prevent
// concurrent short-lived CLI processes from spamming GitHub GET /issues.
func (s *SmartClient) readBeaconsWithCache(ctx context.Context, st *RouteState, force bool) (map[string]ghbus.BeaconPayload, error) {
	if s.gh == nil {
		return nil, errors.New("github client not configured")
	}
	now := s.nowFn().Unix()
	if !force && st.BeaconCheckedAtUnix > 0 && now-st.BeaconCheckedAtUnix < int64(defaultBeaconMinRefresh.Seconds()) && len(st.BeaconURLs) > 0 {
		out := make(map[string]ghbus.BeaconPayload, len(st.BeaconURLs))
		for slot, u := range st.BeaconURLs {
			out[slot] = ghbus.BeaconPayload{Slot: slot, URL: u}
		}
		return out, nil
	}
	beacons, err := s.gh.ReadBeacons(ctx)
	if err != nil {
		return nil, err
	}
	etag := s.gh.BeaconETag()
	st.BeaconCheckedAtUnix = now
	if etag != "" {
		st.BeaconETag = etag
	}
	for slot, bp := range beacons {
		if bp.URL != "" {
			st.BeaconURLs[slot] = bp.URL
		}
	}
	s.mutateState(func(cur *RouteState) {
		cur.BeaconCheckedAtUnix = now
		if etag != "" {
			cur.BeaconETag = etag
		}
		for slot, bp := range beacons {
			if bp.URL != "" {
				cur.BeaconURLs[slot] = bp.URL
			}
		}
	})
	return beacons, nil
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
		s.clearGHGuardAtomic(func(cur *RouteState) {
			cur.ActiveTier = TierPrimary
			cur.PrimaryFailCount = 0
			cur.NextProbeUnix = 0
		})
		return
	}
	// If beacon is configured, refresh beacons once to catch a rotated primary/secondary domain
	if s.gh != nil {
		if beacons, err := s.readBeaconsWithCache(ctx, st, true); err == nil {
			if bp, ok := beacons[TierPrimary]; ok && bp.URL != "" {
				st.BeaconURLs[TierPrimary] = bp.URL
				if _, ok := s.probeAny(ctx, []string{bp.URL}); ok {
					st.ActiveTier = TierPrimary
					st.PrimaryFailCount = 0
					st.NextProbeUnix = 0
					s.clearGHGuardAtomic(func(cur *RouteState) {
						cur.ActiveTier = TierPrimary
						cur.PrimaryFailCount = 0
						cur.NextProbeUnix = 0
					})
					return
				}
			}
			if bs, ok := beacons[TierSecondary]; ok && bs.URL != "" {
				st.BeaconURLs[TierSecondary] = bs.URL
				if st.ActiveTier == TierGitHub {
					if _, ok := s.probeAny(ctx, []string{bs.URL}); ok {
						st.ActiveTier = TierSecondary
						st.SecondaryFailCount = 0
						st.NextProbeUnix = now + int64(s.cfg.ProbeInterval.Seconds())
						s.clearGHGuardAtomic(func(cur *RouteState) {
							cur.ActiveTier = TierSecondary
							cur.SecondaryFailCount = 0
							cur.NextProbeUnix = st.NextProbeUnix
						})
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
			s.clearGHGuardAtomic(func(cur *RouteState) {
				cur.ActiveTier = TierSecondary
				cur.SecondaryFailCount = 0
				cur.NextProbeUnix = st.NextProbeUnix
			})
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
	return s.RoundTripWithOptions(ctx, queueKey, targetQueue, from, kind, body, ttlSec, totalTimeout, RoundTripOptions{})
}

// RoundTripWithOptions executes an E2EE request with optional per-call routing constraints.
func (s *SmartClient) RoundTripWithOptions(
	ctx context.Context,
	queueKey []byte,
	targetQueue string,
	from string,
	kind string,
	body any,
	ttlSec int,
	totalTimeout time.Duration,
	opts RoundTripOptions,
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

	execGitHub := func(lastHTTPErr error) (*protocol.Message, string, error) {
		route := fmt.Sprintf("github(%s)", s.gh.Repo)
		usedCount, err := s.reserveGitHubSlot(kind, opts, lastHTTPErr)
		if err != nil {
			return nil, route, err
		}

		reply, err := s.gh.RoundTrip(ctx, queueKey, targetQueue, from, kind, body, ttlSec, totalTimeout)
		if err != nil {
			if isGitHubRateLimitError(err) {
				blockedUntil := s.nowFn().Unix() + int64(s.cfg.GHCooldown.Seconds())
				s.mutateState(func(cur *RouteState) {
					if blockedUntil > cur.GHBlockedUntilUnix {
						cur.GHBlockedUntilUnix = blockedUntil
					}
				})
				return nil, route, fmt.Errorf("%w: %v (circuit breaker tripped for %s)", ErrGitHubFallbackBlocked, err, s.cfg.GHCooldown)
			}
			return nil, route, err
		}

		if !isGitHubExemptKind(kind) && s.cfg.GHFallbackMode == GHFallbackModeGuarded && usedCount > 0 {
			fmt.Fprintf(os.Stderr, "[mb][WARN] HTTP relays unreachable; fell back to GitHub Tier-3 (%s) for kind=%s (%d/%d in %s window) — check Cloudflare tunnel!\n",
				s.gh.Repo, kind, usedCount, s.cfg.GHMaxJobs, s.cfg.GHWindow)
		}
		return reply, route, nil
	}

	// Fast path when already sticky-failed-over to GitHub
	if st.ActiveTier == TierGitHub && s.gh != nil && !opts.DisableGitHub {
		reply, route, err := execGitHub(nil)
		if err == nil {
			st.LastRoute = route
			s.SaveState(st)
			return reply, route, nil
		}
		// If GitHub errored or was blocked, fall through and try HTTP tiers once in case relay recovered.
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
			s.clearGHGuardAtomic(func(cur *RouteState) {
				if firstTier == TierPrimary {
					cur.PrimaryFailCount = 0
					cur.ActiveTier = TierPrimary
					cur.NextProbeUnix = 0
				} else {
					cur.SecondaryFailCount = 0
					if cur.ActiveTier == TierGitHub {
						cur.ActiveTier = TierSecondary
					}
				}
				cur.LastRoute = route
			})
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
					if beacons, bErr := s.readBeaconsWithCache(ctx, &st, false); bErr == nil {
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
				st.ActiveTier = TierPrimary
				st.PrimaryFailCount = 0
				st.NextProbeUnix = 0
			} else if st.ActiveTier == TierGitHub {
				st.ActiveTier = TierSecondary
				st.SecondaryFailCount = 0
			}
			s.clearGHGuardAtomic(func(cur *RouteState) {
				cur.ActiveTier = st.ActiveTier
				cur.PrimaryFailCount = st.PrimaryFailCount
				cur.SecondaryFailCount = st.SecondaryFailCount
				cur.NextProbeUnix = st.NextProbeUnix
				cur.LastRoute = route
			})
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
	prevPrimaryBeacon := st.BeaconURLs[TierPrimary]
	prevSecondaryBeacon := st.BeaconURLs[TierSecondary]
	if beacons, bErr := s.readBeaconsWithCache(ctx, &st, false); bErr == nil {
		if bp, ok := beacons[TierPrimary]; ok && bp.URL != "" && !triedURLs[bp.URL] {
			if bp.URL != prevPrimaryBeacon {
				primaryRotated = true
				st.BeaconURLs[TierPrimary] = bp.URL
			}
			reply, route, err := tryHTTPList(TierPrimary, []string{bp.URL})
			if err == nil {
				s.clearGHGuardAtomic(func(cur *RouteState) {
					cur.ActiveTier = TierPrimary
					cur.PrimaryFailCount = 0
					cur.NextProbeUnix = 0
					cur.BeaconURLs[TierPrimary] = bp.URL
					cur.LastRoute = route
				})
				return reply, route, nil
			}
			if !IsTransportError(err) {
				s.SaveState(st)
				return nil, route, err
			}
			lastErr = err
		}
		if bs, ok := beacons[TierSecondary]; ok && bs.URL != "" && !triedURLs[bs.URL] {
			if bs.URL != prevSecondaryBeacon {
				secondaryRotated = true
				st.BeaconURLs[TierSecondary] = bs.URL
			}
			reply, route, err := tryHTTPList(TierSecondary, []string{bs.URL})
			if err == nil {
				if !primaryRotated && len(firstURLs) > 0 {
					recordPrimaryRealFail()
				}
				s.clearGHGuardAtomic(func(cur *RouteState) {
					cur.ActiveTier = st.ActiveTier
					cur.PrimaryFailCount = st.PrimaryFailCount
					cur.SecondaryFailCount = 0
					if cur.ActiveTier == TierGitHub {
						cur.ActiveTier = TierSecondary
					}
					cur.BeaconURLs[TierSecondary] = bs.URL
					cur.LastRoute = route
				})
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

	// 3b. HTTP tunnels truly unreachable -> apply atomic Reserve-Before-Send GitHub Tier-3 guardrails!
	reply, route, err := execGitHub(lastErr)
	if err != nil {
		return nil, route, err
	}

	s.mutateState(func(cur *RouteState) {
		cur.PrimaryFailCount++
		cur.SecondaryFailCount++
		if cur.PrimaryFailCount >= s.cfg.FailThreshold && cur.SecondaryFailCount >= s.cfg.FailThreshold {
			cur.ActiveTier = TierGitHub
			cur.NextProbeUnix = s.nowFn().Unix() + int64(s.cfg.ProbeInterval.Seconds())
		} else if cur.PrimaryFailCount >= s.cfg.FailThreshold && cur.ActiveTier == TierPrimary {
			cur.ActiveTier = TierSecondary
			cur.NextProbeUnix = s.nowFn().Unix() + int64(s.cfg.ProbeInterval.Seconds())
		}
		cur.LastRoute = route
	})
	return reply, route, nil
}

// StatusResult holds queue statuses along with the route used.
type StatusResult struct {
	Route   string                         `json:"route"`
	Queues  []protocol.QueueStatus         `json:"queues,omitempty"`
	Beacons map[string]ghbus.BeaconPayload `json:"beacons,omitempty"`
	Note    string                         `json:"note,omitempty"`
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
				s.clearGHGuardAtomic(func(cur *RouteState) {
					cur.LastRoute = route
				})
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
		beacons, bErr := s.readBeaconsWithCache(ctx, &st, true)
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
