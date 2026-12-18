package ghbus

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nieyuanhong/mb/internal/protocol"
)

type mockGH struct {
	mu          sync.Mutex
	nextNum     int
	nextComment int64
	issues      map[int]*Issue
	labels      map[int][]string
	comments    map[int][]Comment
	reqVersion  int
	bcnVersion  int
}

func newMockGH() *mockGH {
	return &mockGH{
		issues:   make(map[int]*Issue),
		labels:   make(map[int][]string),
		comments: make(map[int][]Comment),
	}
}

func (m *mockGH) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()

		path := strings.TrimPrefix(r.URL.Path, "/repos/owner/mb-bus")
		switch {
		case path == "/issues" && r.Method == http.MethodPost:
			var req struct {
				Title  string   `json:"title"`
				Body   string   `json:"body"`
				Labels []string `json:"labels"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			m.nextNum++
			now := time.Now().UTC()
			iss := &Issue{
				Number:    m.nextNum,
				Title:     req.Title,
				Body:      req.Body,
				State:     "open",
				CreatedAt: now,
				UpdatedAt: now,
			}
			m.issues[iss.Number] = iss
			m.labels[iss.Number] = req.Labels
			for _, lb := range req.Labels {
				if lb == LabelRequest {
					m.reqVersion++
				}
				if lb == LabelBeacon {
					m.bcnVersion++
				}
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(iss)

		case path == "/issues" && r.Method == http.MethodGet:
			label := r.URL.Query().Get("labels")
			ver := m.reqVersion
			if label == LabelBeacon {
				ver = m.bcnVersion
			}
			etag := fmt.Sprintf(`"v-%s-%d"`, label, ver)
			if r.Header.Get("If-None-Match") == etag {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			var out []Issue
			for num, iss := range m.issues {
				if iss.State != "open" {
					continue
				}
				matched := false
				for _, lb := range m.labels[num] {
					if lb == label {
						matched = true
						break
					}
				}
				if matched {
					out = append(out, *iss)
				}
			}
			w.Header().Set("ETag", etag)
			_ = json.NewEncoder(w).Encode(out)

		case strings.HasPrefix(path, "/issues/") && strings.HasSuffix(path, "/comments") && r.Method == http.MethodPost:
			numStr := strings.TrimSuffix(strings.TrimPrefix(path, "/issues/"), "/comments")
			num, _ := strconv.Atoi(numStr)
			var req struct {
				Body string `json:"body"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			m.nextComment++
			cm := Comment{ID: m.nextComment, Body: req.Body, CreatedAt: time.Now().UTC()}
			m.comments[num] = append(m.comments[num], cm)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(cm)

		case strings.HasPrefix(path, "/issues/") && strings.HasSuffix(path, "/comments") && r.Method == http.MethodGet:
			numStr := strings.TrimSuffix(strings.TrimPrefix(path, "/issues/"), "/comments")
			num, _ := strconv.Atoi(numStr)
			list := m.comments[num]
			etag := fmt.Sprintf(`"c-%d-%d"`, num, len(list))
			if r.Header.Get("If-None-Match") == etag {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("ETag", etag)
			_ = json.NewEncoder(w).Encode(list)

		case strings.HasPrefix(path, "/issues/") && r.Method == http.MethodPatch:
			numStr := strings.TrimPrefix(path, "/issues/")
			num, _ := strconv.Atoi(numStr)
			iss, ok := m.issues[num]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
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
			iss.UpdatedAt = time.Now().UTC()
			for _, lb := range m.labels[num] {
				if lb == LabelRequest {
					m.reqVersion++
				}
				if lb == LabelBeacon {
					m.bcnVersion++
				}
			}
			_ = json.NewEncoder(w).Encode(iss)

		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
}

func TestBeaconPublishReadAndETagCache(t *testing.T) {
	srv := httptest.NewServer(newMockGH().handler())
	defer srv.Close()

	c, err := NewClient("owner/mb-bus", "tok-1", "ingress-secret")
	if err != nil {
		t.Fatal(err)
	}
	c.APIBase = srv.URL

	ctx := context.Background()
	if err := c.PublishBeacon(ctx, "primary", "https://one.trycloudflare.com", "home"); err != nil {
		t.Fatalf("PublishBeacon 1 failed: %v", err)
	}
	// Update in place (same slot)
	if err := c.PublishBeacon(ctx, "primary", "https://two.trycloudflare.com", "home"); err != nil {
		t.Fatalf("PublishBeacon 2 failed: %v", err)
	}
	if err := c.PublishBeacon(ctx, "secondary", "https://sec.trycloudflare.com", "alpine"); err != nil {
		t.Fatalf("PublishBeacon secondary failed: %v", err)
	}

	beacons, err := c.ReadBeacons(ctx)
	if err != nil {
		t.Fatalf("ReadBeacons failed: %v", err)
	}
	if beacons["primary"].URL != "https://two.trycloudflare.com" {
		t.Fatalf("unexpected primary beacon: %+v", beacons["primary"])
	}
	if beacons["secondary"].URL != "https://sec.trycloudflare.com" {
		t.Fatalf("unexpected secondary beacon: %+v", beacons["secondary"])
	}

	// Second read hits 304 Not Modified and still returns cached beacons
	beacons2, err := c.ReadBeacons(ctx)
	if err != nil {
		t.Fatalf("ReadBeacons 304 failed: %v", err)
	}
	if beacons2["primary"].URL != "https://two.trycloudflare.com" {
		t.Fatalf("expected cached beacon on 304, got %+v", beacons2["primary"])
	}
}

func TestRequestReplyChunkingAndETag(t *testing.T) {
	srv := httptest.NewServer(newMockGH().handler())
	defer srv.Close()

	c, err := NewClient("owner/mb-bus", "tok-1", "ingress-secret")
	if err != nil {
		t.Fatal(err)
	}
	c.APIBase = srv.URL
	ctx := context.Background()

	num, err := c.PostRequest(ctx, &protocol.Envelope{To: "home", TTL: 120, Box: "enc-req"}, "r-12345")
	if err != nil {
		t.Fatalf("PostRequest failed: %v", err)
	}

	issues, changed, err := c.ListOpenRequests(ctx)
	if err != nil || !changed || len(issues) != 1 || issues[0].Number != num {
		t.Fatalf("ListOpenRequests unexpected: issues=%v changed=%v err=%v", issues, changed, err)
	}
	// Second poll should get 304 Not Modified
	issues2, changed2, err := c.ListOpenRequests(ctx)
	if err != nil || changed2 || len(issues2) != 0 {
		t.Fatalf("expected 304 on second poll: issues=%v changed=%v err=%v", issues2, changed2, err)
	}

	// Large reply (> MaxChunkBoxLen) should be chunked and reassembled cleanly
	bigBox := strings.Repeat("A", MaxChunkBoxLen+1234)
	go func() {
		time.Sleep(150 * time.Millisecond)
		_ = c.PostReplyAndClose(ctx, num, &protocol.Envelope{To: "r-12345", TTL: 120, Box: bigBox})
	}()

	got, err := c.PollReply(ctx, num, 5*time.Second)
	if err != nil {
		t.Fatalf("PollReply failed: %v", err)
	}
	if got.Box != bigBox {
		t.Fatalf("reassembled box length mismatch: got %d, want %d", len(got.Box), len(bigBox))
	}
}
