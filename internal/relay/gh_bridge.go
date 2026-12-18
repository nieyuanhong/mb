package relay

import (
	"context"
	"encoding/json"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/nieyuanhong/mb/internal/ghbus"
	"github.com/nieyuanhong/mb/internal/protocol"
)

// GitHubBridge bridges open mb-req GitHub issues into the local Broker and posts
// encrypted worker replies back to the originating issue as comments.
// It holds ZERO E2EE decryption keys (purely blind ciphertext forwarding).
type GitHubBridge struct {
	broker       *Broker
	coord        *Coordinator
	gh           *ghbus.Client
	pollInterval time.Duration

	mu       sync.Mutex
	inFlight map[int]struct{}
}

func NewGitHubBridge(broker *Broker, coord *Coordinator, gh *ghbus.Client, pollInterval time.Duration) *GitHubBridge {
	if pollInterval <= 0 {
		pollInterval = 2 * time.Second
	}
	return &GitHubBridge{
		broker:       broker,
		coord:        coord,
		gh:           gh,
		pollInterval: pollInterval,
		inFlight:     make(map[int]struct{}),
	}
}

func (b *GitHubBridge) Run(ctx context.Context) {
	log.Printf("[mb-relay] github blind bridge enabled for repo=%s (poll=%s, zero E2EE keys)", b.gh.Repo, b.pollInterval)
	ticker := time.NewTicker(b.pollInterval)
	defer ticker.Stop()

	for {
		if b.coord.IsActive() {
			b.pollOnce(ctx)
		}
		select {
		case <-ctx.Done():
			return
		case <-b.coord.ActiveNotify():
			// Immediately poll upon standby promotion (zero delay)
			if b.coord.IsActive() {
				b.pollOnce(ctx)
			}
		case <-ticker.C:
		}
	}
}

func (b *GitHubBridge) pollOnce(ctx context.Context) {
	issues, changed, err := b.gh.ListOpenRequests(ctx)
	if err != nil {
		if ctx.Err() == nil {
			log.Printf("[mb-relay][gh-bridge] list error: %v", err)
		}
		return
	}
	if !changed || len(issues) == 0 {
		return
	}

	now := time.Now()
	for _, iss := range issues {
		b.mu.Lock()
		if _, exists := b.inFlight[iss.Number]; exists {
			b.mu.Unlock()
			continue
		}
		b.inFlight[iss.Number] = struct{}{}
		b.mu.Unlock()

		go b.handleIssue(ctx, iss, now)
	}
}

func (b *GitHubBridge) handleIssue(ctx context.Context, iss ghbus.Issue, seenAt time.Time) {
	defer func() {
		b.mu.Lock()
		delete(b.inFlight, iss.Number)
		b.mu.Unlock()
	}()

	var rb ghbus.RequestBody
	if err := json.Unmarshal([]byte(strings.TrimSpace(iss.Body)), &rb); err != nil || rb.To == "" || rb.Box == "" {
		log.Printf("[mb-relay][gh-bridge] closing malformed request issue #%d", iss.Number)
		_ = b.gh.CloseIssue(ctx, iss.Number)
		return
	}

	ttl := rb.TTL
	if ttl <= 0 {
		ttl = DefaultTTLSeconds
	}
	if ttl > MaxTTLSeconds {
		ttl = MaxTTLSeconds
	}
	if !iss.CreatedAt.IsZero() && seenAt.Sub(iss.CreatedAt) > time.Duration(ttl+30)*time.Second {
		log.Printf("[mb-relay][gh-bridge] closing expired request issue #%d (age=%s)", iss.Number, seenAt.Sub(iss.CreatedAt).Round(time.Second))
		_ = b.gh.CloseIssue(ctx, iss.Number)
		return
	}

	env := protocol.Envelope{
		To:  rb.To,
		TTL: ttl,
		Box: rb.Box,
	}
	if err := b.broker.Enqueue(env); err != nil {
		log.Printf("[mb-relay][gh-bridge] enqueue issue #%d -> %q failed: %v", iss.Number, rb.To, err)
		_ = b.gh.CloseIssue(ctx, iss.Number)
		return
	}
	log.Printf("[mb-relay][gh-bridge] dispatched issue #%d -> queue=%s reply_to=%s", iss.Number, rb.To, rb.ReplyTo)

	if rb.ReplyTo == "" {
		_ = b.gh.CloseIssue(ctx, iss.Number)
		return
	}
	if b.coord != nil {
		b.coord.recordLocalReply(rb.ReplyTo)
	}

	waitDur := time.Duration(ttl+15) * time.Second
	if waitDur > 10*time.Minute {
		waitDur = 10 * time.Minute
	}
	replyEnv, ok, err := b.broker.Poll(ctx, []string{rb.ReplyTo}, waitDur)
	if err != nil {
		return
	}
	if !ok || replyEnv == nil {
		log.Printf("[mb-relay][gh-bridge] issue #%d timed out waiting for worker reply on %s", iss.Number, rb.ReplyTo)
		_ = b.gh.CloseIssue(ctx, iss.Number)
		return
	}
	if err := b.gh.PostReplyAndClose(ctx, iss.Number, replyEnv); err != nil {
		log.Printf("[mb-relay][gh-bridge] failed to post reply for issue #%d: %v", iss.Number, err)
		return
	}
	log.Printf("[mb-relay][gh-bridge] delivered encrypted reply & closed issue #%d", iss.Number)
}
