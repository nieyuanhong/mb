package client

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nieyuanhong/mb/internal/crypto"
	"github.com/nieyuanhong/mb/internal/ghbus"
	"github.com/nieyuanhong/mb/internal/protocol"
	"github.com/nieyuanhong/mb/internal/relay"
)

func startTestRelayWithEchoWorker(t *testing.T, ctx context.Context, token string, key []byte, nodeName string) (*httptest.Server, *relay.Broker) {
	t.Helper()
	broker := relay.NewBroker()
	srv := httptest.NewServer(relay.NewServer(broker, token).Handler())

	// Tiny echo worker on this broker
	go func() {
		for {
			if ctx.Err() != nil {
				return
			}
			env, ok, err := broker.Poll(ctx, []string{"home"}, 200*time.Millisecond)
			if err != nil || !ok || env == nil {
				continue
			}
			msg, err := crypto.Open(key, "home", env, nil, time.Now())
			if err != nil {
				continue
			}
			pr, _ := json.Marshal(protocol.PingResponse{OK: true, Node: nodeName})
			replyKey, _ := json.Marshal(msg.ReplyKey)
			_ = replyKey
			// Decode base64 replyKey via standard helper
			_ = sendEchoReply(broker, msg, nodeName, pr)
		}
	}()
	return srv, broker
}

func sendEchoReply(broker *relay.Broker, req *protocol.Message, node string, body []byte) error {
	// Decode base64 reply key
	rk, err := decodeB64Key(req.ReplyKey)
	if err != nil {
		return err
	}
	now := time.Now()
	replyMsg := &protocol.Message{
		ID:   "rep-" + req.ID,
		TS:   now.Unix(),
		Exp:  now.Add(60 * time.Second).Unix(),
		From: node,
		Kind: "reply",
		Body: body,
	}
	env, err := crypto.Seal(rk, req.ReplyTo, 60, replyMsg)
	if err != nil {
		return err
	}
	return broker.Enqueue(*env)
}

func decodeB64Key(s string) ([]byte, error) {
	// reuse json unmarshal of base64 []byte
	var b []byte
	if err := json.Unmarshal([]byte(`"`+s+`"`), &b); err != nil {
		return nil, err
	}
	return b, nil
}

func TestSmartClientFailoverStickyAndRecovery(t *testing.T) {
	const token = "tok-router-test"
	master, _ := crypto.GenerateKey()
	homeKey, _ := crypto.DeriveQueueKey(master, "home")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	primarySrv, _ := startTestRelayWithEchoWorker(t, ctx, token, homeKey, "from-primary")
	secondarySrv, _ := startTestRelayWithEchoWorker(t, ctx, token, homeKey, "from-secondary")
	defer secondarySrv.Close()

	statePath := filepath.Join(t.TempDir(), "route-state.json")
	now := time.Unix(1800000000, 0)

	sc, err := NewSmartClient(RouterConfig{
		PrimaryURLs:   []string{primarySrv.URL},
		SecondaryURLs: []string{secondarySrv.URL},
		IngressToken:  token,
		StateFile:     statePath,
		FailThreshold: 2,
		ProbeInterval: 60 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	sc.nowFn = func() time.Time { return now }

	// 1. Normal call hits primary
	rep, route, err := sc.RoundTrip(ctx, homeKey, "home", "test", "ping", map[string]any{}, 60, 5*time.Second)
	if err != nil {
		t.Fatalf("call 1 failed: %v", err)
	}
	if !strings.HasPrefix(route, "primary(") {
		t.Fatalf("expected primary route, got %s", route)
	}
	var pr protocol.PingResponse
	_ = json.Unmarshal(rep.Body, &pr)
	if pr.Node != "from-primary" {
		t.Fatalf("expected from-primary, got %+v", pr)
	}

	// 2. Primary dies -> instant failover to secondary (1st real failure: ActiveTier still primary)
	primarySrv.Close()
	_, route, err = sc.RoundTrip(ctx, homeKey, "home", "test", "ping", map[string]any{}, 60, 5*time.Second)
	if err != nil || !strings.HasPrefix(route, "secondary(") {
		t.Fatalf("call 2 expected instant secondary failover, route=%s err=%v", route, err)
	}
	st := sc.LoadState()
	if st.ActiveTier != TierPrimary || st.PrimaryFailCount != 1 {
		t.Fatalf("after 1 fail expected active=primary count=1, got %+v", st)
	}

	// 3. Second real failure flips sticky default to secondary!
	_, route, err = sc.RoundTrip(ctx, homeKey, "home", "test", "ping", map[string]any{}, 60, 5*time.Second)
	if err != nil || !strings.HasPrefix(route, "secondary(") {
		t.Fatalf("call 3 expected secondary, route=%s err=%v", route, err)
	}
	st = sc.LoadState()
	if st.ActiveTier != TierSecondary || st.PrimaryFailCount != 2 {
		t.Fatalf("after 2 fails expected active=secondary count=2, got %+v", st)
	}

	// 4. Bring primary back at a new URL (simulate recovery) and advance clock past ProbeInterval
	newPrimary, _ := startTestRelayWithEchoWorker(t, ctx, token, homeKey, "from-primary-recovered")
	defer newPrimary.Close()
	sc.cfg.PrimaryURLs = []string{newPrimary.URL}
	now = now.Add(65 * time.Second)

	rep, route, err = sc.RoundTrip(ctx, homeKey, "home", "test", "ping", map[string]any{}, 60, 5*time.Second)
	if err != nil || !strings.HasPrefix(route, "primary(") {
		t.Fatalf("call 4 expected auto-failback to primary, route=%s err=%v", route, err)
	}
	_ = json.Unmarshal(rep.Body, &pr)
	if pr.Node != "from-primary-recovered" {
		t.Fatalf("expected from-primary-recovered, got %+v", pr)
	}
	st = sc.LoadState()
	if st.ActiveTier != TierPrimary || st.PrimaryFailCount != 0 {
		t.Fatalf("after recovery expected active=primary count=0, got %+v", st)
	}
}

func TestSmartClientDomainRotationAndGitHubFallback(t *testing.T) {
	const token = "tok-beacon-test"
	master, _ := crypto.GenerateKey()
	homeKey, _ := crypto.DeriveQueueKey(master, "home")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Mock GitHub API supporting both beacons and Tier-3 issues
	var mu sync.Mutex
	nextNum := 0
	issues := make(map[int]*ghbus.Issue)
	labels := make(map[int][]string)
	comments := make(map[int][]ghbus.Comment)
	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		p := strings.TrimPrefix(r.URL.Path, "/repos/u/mb-bus")
		switch {
		case p == "/issues" && r.Method == http.MethodPost:
			var req struct {
				Title  string   `json:"title"`
				Body   string   `json:"body"`
				Labels []string `json:"labels"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			nextNum++
			iss := &ghbus.Issue{Number: nextNum, Title: req.Title, Body: req.Body, State: "open", CreatedAt: time.Now()}
			issues[iss.Number] = iss
			labels[iss.Number] = req.Labels
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(iss)
		case p == "/issues" && r.Method == http.MethodGet:
			lb := r.URL.Query().Get("labels")
			var out []ghbus.Issue
			for num, iss := range issues {
				if iss.State != "open" {
					continue
				}
				for _, l := range labels[num] {
					if l == lb {
						out = append(out, *iss)
						break
					}
				}
			}
			_ = json.NewEncoder(w).Encode(out)
		case strings.HasSuffix(p, "/comments") && r.Method == http.MethodPost:
			var num int
			_, _ = json.Marshal(0)
			parts := strings.Split(strings.TrimPrefix(p, "/issues/"), "/")
			_ = json.Unmarshal([]byte(parts[0]), &num)
			var req struct{ Body string `json:"body"` }
			_ = json.NewDecoder(r.Body).Decode(&req)
			comments[num] = append(comments[num], ghbus.Comment{ID: int64(len(comments[num]) + 1), Body: req.Body})
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(comments[num][len(comments[num])-1])
		case strings.HasSuffix(p, "/comments") && r.Method == http.MethodGet:
			var num int
			parts := strings.Split(strings.TrimPrefix(p, "/issues/"), "/")
			_ = json.Unmarshal([]byte(parts[0]), &num)
			_ = json.NewEncoder(w).Encode(comments[num])
		case strings.HasPrefix(p, "/issues/") && r.Method == http.MethodPatch:
			var num int
			_ = json.Unmarshal([]byte(strings.TrimPrefix(p, "/issues/")), &num)
			if iss, ok := issues[num]; ok {
				var patch struct {
					Body  *string `json:"body"`
					State *string `json:"state"`
				}
				_ = json.NewDecoder(r.Body).Decode(&patch)
				if patch.Body != nil {
					iss.Body = *patch.Body
				}
				if patch.State != nil {
					iss.State = *patch.State
				}
				_ = json.NewEncoder(w).Encode(iss)
			}
		}
	}))
	defer ghSrv.Close()

	// Start fresh primary relay and publish its URL to beacon
	newPrimarySrv, newPrimaryBroker := startTestRelayWithEchoWorker(t, ctx, token, homeKey, "rotated-primary")
	ghPub, err := ghbus.NewClient("u/mb-bus", "gh-tok", token)
	if err != nil {
		t.Fatal(err)
	}
	ghPub.APIBase = ghSrv.URL
	if err := ghPub.PublishBeacon(ctx, "primary", newPrimarySrv.URL, "home"); err != nil {
		t.Fatalf("PublishBeacon failed: %v", err)
	}

	statePath := filepath.Join(t.TempDir(), "beacon-state.json")
	sc, err := NewSmartClient(RouterConfig{
		IngressToken:  token,
		GHRepo:        "u/mb-bus",
		GHToken:       "gh-tok",
		GHAPIBase:     ghSrv.URL,
		StateFile:     statePath,
		FailThreshold: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Seed state with a stale old Quick Tunnel URL
	st := sc.LoadState()
	st.BeaconURLs["primary"] = "http://127.0.0.1:1" // dead old domain
	sc.SaveState(st)

	// 1. Stale primary fails -> hits GitHub beacon -> discovers rotated URL -> succeeds WITHOUT counting as outage!
	rep, route, err := sc.RoundTrip(ctx, homeKey, "home", "test", "ping", map[string]any{}, 60, 5*time.Second)
	if err != nil {
		t.Fatalf("domain rotation recovery failed: %v", err)
	}
	if route != "primary("+newPrimarySrv.URL+")" {
		t.Fatalf("expected rotated primary route, got %s", route)
	}
	st = sc.LoadState()
	if st.PrimaryFailCount != 0 || st.ActiveTier != TierPrimary {
		t.Fatalf("domain rotation must NOT increment primary fail count: %+v", st)
	}
	var pr protocol.PingResponse
	_ = json.Unmarshal(rep.Body, &pr)
	if pr.Node != "rotated-primary" {
		t.Fatalf("unexpected node: %+v", pr)
	}

	// 2. Now kill the HTTP tunnel completely, but keep GitHub Bridge running on the broker!
	newPrimarySrv.Close()
	bridge := relay.NewGitHubBridge(newPrimaryBroker, relay.NewCoordinator(newPrimaryBroker, relay.CoordinatorConfig{Role: relay.RolePrimary}), ghPub, 50*time.Millisecond)
	go bridge.Run(ctx)

	rep, route, err = sc.RoundTrip(ctx, homeKey, "home", "test", "ping", map[string]any{}, 60, 5*time.Second)
	if err != nil {
		t.Fatalf("Tier-3 GitHub fallback failed: %v", err)
	}
	if route != "github(u/mb-bus)" {
		t.Fatalf("expected github fallback route, got %s", route)
	}
	_ = json.Unmarshal(rep.Body, &pr)
	if pr.Node != "rotated-primary" {
		t.Fatalf("unexpected github reply node: %+v", pr)
	}
}
