package client

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nieyuanhong/mb/internal/crypto"
	"github.com/nieyuanhong/mb/internal/ghbus"
	"github.com/nieyuanhong/mb/internal/protocol"
)

// fakeGHBusServer simulates the minimal GitHub Issues API needed by ghbus.Client
// and counts POST /issues requests while optionally returning 403 secondary rate limit.
type fakeGHBusServer struct {
	srv             *httptest.Server
	mu              sync.Mutex
	nextIssue       int
	postIssueCount  atomic.Int32
	rateLimitNext   atomic.Bool
	commentsByIssue map[int][]ghbus.Comment
	queueKey        []byte
}

func newFakeGHBusServer(t *testing.T, queueKey []byte) *fakeGHBusServer {
	t.Helper()
	f := &fakeGHBusServer{
		nextIssue:       100,
		commentsByIssue: make(map[int][]ghbus.Comment),
		queueKey:        queueKey,
	}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(path, "/issues"):
			// Empty beacons list
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte("[]"))
			return
		case r.Method == http.MethodPost && strings.HasSuffix(path, "/issues"):
			f.postIssueCount.Add(1)
			if f.rateLimitNext.Load() {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"message":"You have exceeded a secondary rate limit and have been temporarily blocked from content creation."}`))
				return
			}
			var payload struct {
				Body string `json:"body"`
			}
			_ = json.NewDecoder(r.Body).Decode(&payload)
			var rb ghbus.RequestBody
			_ = json.Unmarshal([]byte(payload.Body), &rb)

			f.mu.Lock()
			f.nextIssue++
			num := f.nextIssue
			f.mu.Unlock()

			// Decrypt request and immediately stage an encrypted echo reply comment
			msg, err := crypto.Open(f.queueKey, rb.To, &protocol.Envelope{To: rb.To, TTL: rb.TTL, Box: rb.Box}, nil, time.Now())
			if err == nil {
				rk, _ := decodeB64Key(msg.ReplyKey)
				pr, _ := json.Marshal(protocol.PingResponse{OK: true, Node: "from-github"})
				replyMsg := &protocol.Message{
					ID:   "gh-rep-" + msg.ID,
					TS:   time.Now().Unix(),
					Exp:  time.Now().Add(60 * time.Second).Unix(),
					From: "from-github",
					Kind: "reply",
					Body: pr,
				}
				if repEnv, sErr := crypto.Seal(rk, msg.ReplyTo, 60, replyMsg); sErr == nil {
					repBody, _ := json.Marshal(ghbus.ReplyBody{To: repEnv.To, TTL: repEnv.TTL, Box: repEnv.Box})
					f.mu.Lock()
					f.commentsByIssue[num] = append(f.commentsByIssue[num], ghbus.Comment{
						ID:        int64(num * 10),
						Body:      string(repBody),
						CreatedAt: time.Now(),
					})
					f.mu.Unlock()
				}
			}

			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(ghbus.Issue{Number: num, State: "open"})
			return
		case r.Method == http.MethodGet && strings.Contains(path, "/comments"):
			var num int
			parts := strings.Split(path, "/")
			for i := 0; i < len(parts)-1; i++ {
				if parts[i] == "issues" {
					_ = json.Unmarshal([]byte(parts[i+1]), &num)
				}
			}
			f.mu.Lock()
			cmts := f.commentsByIssue[num]
			f.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(cmts)
			return
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("{}"))
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func TestSmartClientGitHubCircuitBreakerAndExemptGuard(t *testing.T) {
	const token = "tok-gh-guard"
	master, _ := crypto.GenerateKey()
	homeKey, _ := crypto.DeriveQueueKey(master, "home")

	fakeGH := newFakeGHBusServer(t, homeKey)
	deadSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadURL := deadSrv.URL
	deadSrv.Close()

	statePath := filepath.Join(t.TempDir(), "route-state.json")
	now := time.Unix(1800000000, 0)

	sc, err := NewSmartClient(RouterConfig{
		PrimaryURLs:    []string{deadURL},
		IngressToken:   token,
		GHRepo:         "owner/mb-bus",
		GHToken:        "ghp_test",
		GHAPIBase:      fakeGH.srv.URL,
		StateFile:      statePath,
		FailThreshold:  2,
		ProbeInterval:  120 * time.Second,
		GHFallbackMode: GHFallbackModeGuarded,
		GHMaxJobs:      2,
		GHWindow:       10 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	sc.nowFn = func() time.Time { return now }

	ctx := context.Background()

	// 1. DisableGitHub (e.g. test_status log tailer) must NEVER post a GitHub Issue
	_, _, err = sc.RoundTripWithOptions(ctx, homeKey, "home", "test", "test_status", map[string]any{}, 10, 2*time.Second, RoundTripOptions{DisableGitHub: true})
	if !errors.Is(err, ErrGitHubFallbackBlocked) {
		t.Fatalf("expected ErrGitHubFallbackBlocked for DisableGitHub, got %v", err)
	}
	if fakeGH.postIssueCount.Load() != 0 {
		t.Fatalf("DisableGitHub must not touch GitHub POST /issues, got %d", fakeGH.postIssueCount.Load())
	}

	// 2. First two regular jobs are allowed in guarded mode (max=2)
	for i := 1; i <= 2; i++ {
		_, route, err := sc.RoundTrip(ctx, homeKey, "home", "test", "test_run", map[string]any{"n": i}, 60, 5*time.Second)
		if err != nil || !strings.HasPrefix(route, "github(") {
			t.Fatalf("job %d expected github fallback success, route=%s err=%v", i, route, err)
		}
	}
	if fakeGH.postIssueCount.Load() != 2 {
		t.Fatalf("expected 2 GitHub issues created, got %d", fakeGH.postIssueCount.Load())
	}

	// 3. Third regular job must trip the circuit breaker WITHOUT posting a 3rd Issue
	_, route, err := sc.RoundTrip(ctx, homeKey, "home", "test", "test_run", map[string]any{"n": 3}, 60, 5*time.Second)
	if !errors.Is(err, ErrGitHubFallbackBlocked) {
		t.Fatalf("job 3 expected ErrGitHubFallbackBlocked, got route=%s err=%v", route, err)
	}
	if fakeGH.postIssueCount.Load() != 2 {
		t.Fatalf("circuit breaker must prevent 3rd GitHub issue, got %d", fakeGH.postIssueCount.Load())
	}

	// 4. Emergency `guard` command remains exempt and succeeds even while regular traffic is blocked
	_, route, err = sc.RoundTrip(ctx, homeKey, "home", "test", "guard", map[string]any{"action": "status"}, 60, 5*time.Second)
	if err != nil || !strings.HasPrefix(route, "github(") {
		t.Fatalf("exempt guard call should still succeed via github, route=%s err=%v", route, err)
	}
	if fakeGH.postIssueCount.Load() != 3 {
		t.Fatalf("expected 3rd issue from exempt guard call, got %d", fakeGH.postIssueCount.Load())
	}

	// 5. When HTTP relay recovers, GitHub circuit breaker state is cleared automatically
	liveCtx, liveCancel := context.WithCancel(context.Background())
	defer liveCancel()
	liveSrv, _ := startTestRelayWithEchoWorker(t, liveCtx, token, homeKey, "recovered-http")
	defer liveSrv.Close()
	sc.cfg.PrimaryURLs = []string{liveSrv.URL}
	now = now.Add(3 * time.Minute)

	_, route, err = sc.RoundTrip(ctx, homeKey, "home", "test", "test_run", map[string]any{"n": 4}, 60, 5*time.Second)
	if err != nil || !strings.HasPrefix(route, "primary(") {
		t.Fatalf("expected recovery to primary HTTP relay, route=%s err=%v", route, err)
	}
	st := sc.LoadState()
	if len(st.GHFallbackTimestamps) != 0 || st.GHBlockedUntilUnix != 0 {
		t.Fatalf("expected GH fallback counters reset on HTTP recovery, got %+v", st)
	}
}

func TestSmartClientGitHubBeaconOnlyAndRateLimitCooldown(t *testing.T) {
	const token = "tok-gh-beacon"
	master, _ := crypto.GenerateKey()
	homeKey, _ := crypto.DeriveQueueKey(master, "home")

	fakeGH := newFakeGHBusServer(t, homeKey)
	deadSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadURL := deadSrv.URL
	deadSrv.Close()

	statePath := filepath.Join(t.TempDir(), "route-state.json")
	now := time.Unix(1800000000, 0)

	// beacon-only rejects regular jobs immediately without posting any GitHub Issue
	scBeacon, err := NewSmartClient(RouterConfig{
		PrimaryURLs:    []string{deadURL},
		IngressToken:   token,
		GHRepo:         "owner/mb-bus",
		GHToken:        "ghp_test",
		GHAPIBase:      fakeGH.srv.URL,
		StateFile:      statePath,
		GHFallbackMode: GHFallbackModeBeaconOnly,
	})
	if err != nil {
		t.Fatal(err)
	}
	scBeacon.nowFn = func() time.Time { return now }

	_, _, err = scBeacon.RoundTrip(context.Background(), homeKey, "home", "test", "exec", map[string]any{}, 60, 5*time.Second)
	if !errors.Is(err, ErrGitHubFallbackBlocked) {
		t.Fatalf("beacon-only expected ErrGitHubFallbackBlocked, got %v", err)
	}
	if fakeGH.postIssueCount.Load() != 0 {
		t.Fatalf("beacon-only must not create GitHub issues, got %d", fakeGH.postIssueCount.Load())
	}

	// Secondary rate limit (HTTP 403) trips immediate cooldown so subsequent calls fail fast
	fakeGH.rateLimitNext.Store(true)
	scGuarded, err := NewSmartClient(RouterConfig{
		PrimaryURLs:    []string{deadURL},
		IngressToken:   token,
		GHRepo:         "owner/mb-bus",
		GHToken:        "ghp_test",
		GHAPIBase:      fakeGH.srv.URL,
		StateFile:      filepath.Join(t.TempDir(), "rl-state.json"),
		GHFallbackMode: GHFallbackModeGuarded,
		GHMaxJobs:      5,
		GHCooldown:     10 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	scGuarded.nowFn = func() time.Time { return now }

	_, _, err = scGuarded.RoundTrip(context.Background(), homeKey, "home", "test", "test_run", map[string]any{}, 60, 5*time.Second)
	if !errors.Is(err, ErrGitHubFallbackBlocked) {
		t.Fatalf("403 secondary rate limit should return ErrGitHubFallbackBlocked, got %v", err)
	}
	beforeCount := fakeGH.postIssueCount.Load()

	// Next call during cooldown must fail fast locally without hitting GitHub API again
	_, _, err = scGuarded.RoundTrip(context.Background(), homeKey, "home", "test", "guard", map[string]any{}, 60, 5*time.Second)
	if !errors.Is(err, ErrGitHubFallbackBlocked) {
		t.Fatalf("cooldown call expected ErrGitHubFallbackBlocked, got %v", err)
	}
	if fakeGH.postIssueCount.Load() != beforeCount {
		t.Fatalf("cooldown should not hit GitHub API again: before=%d after=%d", beforeCount, fakeGH.postIssueCount.Load())
	}
}

func TestSmartClientConcurrentReservePreventsTOCTOU(t *testing.T) {
	const token = "tok-gh-race"
	master, _ := crypto.GenerateKey()
	homeKey, _ := crypto.DeriveQueueKey(master, "home")

	fakeGH := newFakeGHBusServer(t, homeKey)
	deadSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadURL := deadSrv.URL
	deadSrv.Close()

	statePath := filepath.Join(t.TempDir(), "race-state.json")
	now := time.Unix(1800000000, 0)

	const workers = 6
	var wg sync.WaitGroup
	var okCount atomic.Int32
	var blockedCount atomic.Int32

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			// Each goroutine constructs an independent SmartClient sharing only statePath,
			// mirroring concurrent short-lived mb CLI processes on spark.
			sc, err := NewSmartClient(RouterConfig{
				PrimaryURLs:    []string{deadURL},
				IngressToken:   token,
				GHRepo:         "owner/mb-bus",
				GHToken:        "ghp_test",
				GHAPIBase:      fakeGH.srv.URL,
				StateFile:      statePath,
				GHFallbackMode: GHFallbackModeGuarded,
				GHMaxJobs:      2,
				GHWindow:       10 * time.Minute,
			})
			if err != nil {
				t.Errorf("NewSmartClient: %v", err)
				return
			}
			sc.nowFn = func() time.Time { return now }
			_, _, err = sc.RoundTrip(context.Background(), homeKey, "home", "test", "test_run", map[string]any{"i": idx}, 60, 5*time.Second)
			if err == nil {
				okCount.Add(1)
			} else if errors.Is(err, ErrGitHubFallbackBlocked) {
				blockedCount.Add(1)
			} else {
				t.Errorf("worker %d unexpected err: %v", idx, err)
			}
		}(i)
	}
	wg.Wait()

	if fakeGH.postIssueCount.Load() != 2 {
		t.Fatalf("expected exactly 2 GitHub issues under 6-way concurrency, got %d", fakeGH.postIssueCount.Load())
	}
	if okCount.Load() != 2 || blockedCount.Load() != 4 {
		t.Fatalf("expected 2 ok + 4 blocked, got ok=%d blocked=%d", okCount.Load(), blockedCount.Load())
	}
}
