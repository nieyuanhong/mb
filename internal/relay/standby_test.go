package relay

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nieyuanhong/mb/internal/ghbus"
	"github.com/nieyuanhong/mb/internal/protocol"
)

func TestStandbyForwardingInstantFailoverAndFailback(t *testing.T) {
	const token = "secret-ingress-tok"

	primaryBroker := NewBroker()
	primaryCoord := NewCoordinator(primaryBroker, CoordinatorConfig{Role: RolePrimary})
	primarySrv := httptest.NewServer(primaryCoord.Handler(token))

	standbyBroker := NewBroker()
	standbyCoord := NewCoordinator(standbyBroker, CoordinatorConfig{
		Role:          RoleStandby,
		PrimaryURLs:   []string{primarySrv.URL},
		PrimaryToken:  token,
		FailThreshold: 2,
		ProbeInterval: 100 * time.Millisecond,
		DialTimeout:   300 * time.Millisecond,
	})
	standbySrv := httptest.NewServer(standbyCoord.Handler(token))
	defer standbySrv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go standbyCoord.RunProbeLoop(ctx)

	postSend := func(baseURL string, env protocol.Envelope) int {
		raw, _ := json.Marshal(env)
		req, _ := http.NewRequest(http.MethodPost, baseURL+"/v1/send", bytes.NewReader(raw))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("send to %s failed: %v", baseURL, err)
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}

	// 1. Primary healthy: request to Standby transparently forwards to Primary's Broker!
	if standbyCoord.Mode() != "forwarding" {
		t.Fatalf("expected standby forwarding mode, got %s", standbyCoord.Mode())
	}
	if code := postSend(standbySrv.URL, protocol.Envelope{To: "home", TTL: 60, Box: "via-standby-1"}); code != http.StatusAccepted {
		t.Fatalf("expected 202 forwarding to primary, got %d", code)
	}
	got, ok, err := primaryBroker.Poll(ctx, []string{"home"}, 50*time.Millisecond)
	if err != nil || !ok || got.Box != "via-standby-1" {
		t.Fatalf("expected primary broker to receive forwarded envelope, got=%+v ok=%v err=%v", got, ok, err)
	}

	// 2. Kill Primary: Standby must serve the VERY FIRST request locally (0s delay!)
	primarySrv.Close()
	if code := postSend(standbySrv.URL, protocol.Envelope{To: "work", TTL: 60, Box: "failover-1"}); code != http.StatusAccepted {
		t.Fatalf("expected 202 instant local fallback on first failure, got %d", code)
	}
	got, ok, err = standbyBroker.Poll(ctx, []string{"work"}, 50*time.Millisecond)
	if err != nil || !ok || got.Box != "failover-1" {
		t.Fatalf("expected standby local broker to receive failover-1, got=%+v ok=%v err=%v", got, ok, err)
	}
	// After 1st failure, not yet promoted (FailThreshold=2)
	if standbyCoord.IsActive() {
		t.Fatalf("expected standby not promoted after 1 failure")
	}

	// 3. Second failure promotes Standby to active mode
	if code := postSend(standbySrv.URL, protocol.Envelope{To: "work", TTL: 60, Box: "failover-2"}); code != http.StatusAccepted {
		t.Fatalf("expected 202 on second failure, got %d", code)
	}
	if !standbyCoord.IsActive() || standbyCoord.Mode() != "active" {
		t.Fatalf("expected standby promoted after 2 failures, mode=%s", standbyCoord.Mode())
	}

	// 4. Bring a new primary up at a new URL (simulate recovery by pointing PrimaryURLs to it)
	newPrimary := httptest.NewServer(primaryCoord.Handler(token))
	defer newPrimary.Close()
	standbyCoord.primaryURLs = []string{newPrimary.URL}

	// Wait for probe loop to demote standby automatically
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if !standbyCoord.IsActive() {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if standbyCoord.IsActive() {
		t.Fatalf("expected standby to demote back to forwarding mode after primary recovery")
	}
}

func TestGitHubBridgeRoundTrip(t *testing.T) {
	// Minimal mock GitHub API
	var mu sync.Mutex
	var issues []ghbus.Issue
	comments := make(map[int][]ghbus.Comment)
	closed := make(map[int]bool)

	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		p := strings.TrimPrefix(r.URL.Path, "/repos/u/mb-bus")
		switch {
		case p == "/issues" && r.Method == http.MethodPost:
			var req struct {
				Title string `json:"title"`
				Body  string `json:"body"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			iss := ghbus.Issue{Number: len(issues) + 1, Title: req.Title, Body: req.Body, State: "open", CreatedAt: time.Now()}
			issues = append(issues, iss)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(iss)
		case p == "/issues" && r.Method == http.MethodGet:
			var open []ghbus.Issue
			for _, iss := range issues {
				if !closed[iss.Number] {
					open = append(open, iss)
				}
			}
			_ = json.NewEncoder(w).Encode(open)
		case strings.HasSuffix(p, "/comments") && r.Method == http.MethodPost:
			var req struct{ Body string `json:"body"` }
			_ = json.NewDecoder(r.Body).Decode(&req)
			comments[1] = append(comments[1], ghbus.Comment{ID: 1, Body: req.Body})
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(comments[1][0])
		case strings.HasSuffix(p, "/comments") && r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode(comments[1])
		case strings.HasPrefix(p, "/issues/") && r.Method == http.MethodPatch:
			closed[1] = true
			_ = json.NewEncoder(w).Encode(map[string]any{"state": "closed"})
		}
	}))
	defer ghSrv.Close()

	ghClient, err := ghbus.NewClient("u/mb-bus", "tok", "ing")
	if err != nil {
		t.Fatal(err)
	}
	ghClient.APIBase = ghSrv.URL

	broker := NewBroker()
	coord := NewCoordinator(broker, CoordinatorConfig{Role: RolePrimary})
	bridge := NewGitHubBridge(broker, coord, ghClient, 50*time.Millisecond)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go bridge.Run(ctx)

	// Simulated worker polling local broker and replying
	go func() {
		env, ok, err := broker.Poll(ctx, []string{"home"}, 3*time.Second)
		if err != nil || !ok {
			return
		}
		if env.Box == "req-cipher" {
			_ = broker.Enqueue(protocol.Envelope{To: "r-abc", TTL: 60, Box: "reply-cipher"})
		}
	}()

	num, err := ghClient.PostRequest(ctx, &protocol.Envelope{To: "home", TTL: 60, Box: "req-cipher"}, "r-abc")
	if err != nil {
		t.Fatalf("PostRequest failed: %v", err)
	}
	replyEnv, err := ghClient.PollReply(ctx, num, 3*time.Second)
	if err != nil {
		t.Fatalf("PollReply failed: %v", err)
	}
	if replyEnv.Box != "reply-cipher" {
		t.Fatalf("unexpected reply box: %+v", replyEnv)
	}
}
