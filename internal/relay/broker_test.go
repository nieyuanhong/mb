package relay

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/nieyuanhong/mb/internal/protocol"
)

func TestBrokerLongPollAndMultiQueue(t *testing.T) {
	b := NewBroker()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	gotCh := make(chan *protocol.Envelope, 1)
	go func() {
		env, ok, err := b.Poll(ctx, []string{"work", "pool:win"}, 2*time.Second)
		if err == nil && ok {
			gotCh <- env
		}
	}()

	// Give goroutine a moment to register waiter
	time.Sleep(40 * time.Millisecond)

	start := time.Now()
	if err := b.Enqueue(protocol.Envelope{To: "pool:win", TTL: 60, Box: "opaque-ct"}); err != nil {
		t.Fatalf("Enqueue failed: %v", err)
	}

	select {
	case env := <-gotCh:
		if env.To != "pool:win" || env.Box != "opaque-ct" {
			t.Fatalf("unexpected env: %+v", env)
		}
		if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
			t.Fatalf("long-poll wakeup too slow: %s", elapsed)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("timed out waiting for long-poll wakeup")
	}

	// Presence status should show both polled queues as online
	st := b.Status()
	if len(st) != 2 {
		t.Fatalf("expected 2 queues in status, got %+v", st)
	}
	for _, s := range st {
		if !s.Online {
			t.Fatalf("expected queue %s online", s.Queue)
		}
	}
}

func TestHTTPAuthAndSendPoll(t *testing.T) {
	b := NewBroker()
	srv := httptest.NewServer(NewServer(b, "secret-ingress-tok").Handler())
	defer srv.Close()

	// Unauthenticated /v1/send -> 401
	resp, err := http.Post(srv.URL+"/v1/send", "application/json", bytes.NewBufferString(`{"to":"ii","ttl":30,"box":"abc"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", resp.StatusCode)
	}

	// Authenticated /v1/send -> 202
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/send", bytes.NewBufferString(`{"to":"ii","ttl":30,"box":"opaque"}`))
	req.Header.Set("Authorization", "Bearer secret-ingress-tok")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202, got %d", resp.StatusCode)
	}

	// Authenticated /v1/poll/ii -> 200 with envelope
	req, _ = http.NewRequest(http.MethodGet, srv.URL+"/v1/poll/ii?wait=1", nil)
	req.Header.Set("Authorization", "Bearer secret-ingress-tok")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	var out struct {
		OK      bool              `json:"ok"`
		Message protocol.Envelope `json:"message"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	if out.Message.Box != "opaque" || out.Message.To != "ii" {
		t.Fatalf("unexpected polled message: %+v", out.Message)
	}
}
