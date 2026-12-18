package relay

import (
	"context"
	"errors"
	"regexp"
	"sort"
	"sync"
	"time"

	"github.com/nieyuanhong/mb/internal/protocol"
)

var (
	QueueNameRe       = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,64}$`)
	ErrInvalidQueue   = errors.New("invalid queue name")
	ErrQueueFull      = errors.New("target queue is full")
	ErrBrokerFull     = errors.New("relay total message capacity exceeded")
	ErrInvalidPayload = errors.New("invalid envelope payload")
)

const (
	DefaultTTLSeconds  = 120
	MinTTLSeconds      = 5
	MaxTTLSeconds      = 3600
	MaxQueueDepth      = 64
	MaxTotalMessages   = 2000
	OnlineThresholdSec = 45
)

type storedMsg struct {
	env       protocol.Envelope
	expiresAt time.Time
}

type queueState struct {
	msgs     []storedMsg
	lastSeen time.Time
	waiters  map[chan struct{}]struct{}
}

// Broker is a purely blind, in-memory multi-queue message broker.
// It NEVER inspects, decrypts, or holds any encryption keys.
type Broker struct {
	mu           sync.Mutex
	queues       map[string]*queueState
	totalMsgs    int
	maxQueueCap  int
	maxTotalCap  int
	nowFn        func() time.Time
}

func NewBroker() *Broker {
	return &Broker{
		queues:      make(map[string]*queueState),
		maxQueueCap: MaxQueueDepth,
		maxTotalCap: MaxTotalMessages,
		nowFn:       time.Now,
	}
}

func (b *Broker) getOrCreateLocked(name string) *queueState {
	q, ok := b.queues[name]
	if !ok {
		q = &queueState{
			waiters: make(map[chan struct{}]struct{}),
		}
		b.queues[name] = q
	}
	return q
}

func (b *Broker) pruneQueueLocked(q *queueState, now time.Time) {
	if len(q.msgs) == 0 {
		return
	}
	kept := q.msgs[:0]
	for _, m := range q.msgs {
		if now.Before(m.expiresAt) {
			kept = append(kept, m)
		} else {
			b.totalMsgs--
		}
	}
	q.msgs = kept
}

// Enqueue stores an opaque encrypted envelope into env.To and wakes one waiting poller.
func (b *Broker) Enqueue(env protocol.Envelope) error {
	if !QueueNameRe.MatchString(env.To) {
		return ErrInvalidQueue
	}
	if env.Box == "" {
		return ErrInvalidPayload
	}
	ttl := env.TTL
	if ttl <= 0 {
		ttl = DefaultTTLSeconds
	}
	if ttl < MinTTLSeconds {
		ttl = MinTTLSeconds
	}
	if ttl > MaxTTLSeconds {
		ttl = MaxTTLSeconds
	}
	env.TTL = ttl

	b.mu.Lock()
	defer b.mu.Unlock()

	now := b.nowFn()
	q := b.getOrCreateLocked(env.To)
	b.pruneQueueLocked(q, now)

	if len(q.msgs) >= b.maxQueueCap {
		return ErrQueueFull
	}
	if b.totalMsgs >= b.maxTotalCap {
		return ErrBrokerFull
	}

	q.msgs = append(q.msgs, storedMsg{
		env:       env,
		expiresAt: now.Add(time.Duration(ttl) * time.Second),
	})
	b.totalMsgs++

	// Wake all pollers registered on this queue (first one to re-lock pops FIFO)
	for ch := range q.waiters {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	return nil
}

// Poll waits up to waitDur for a message in any of the specified queues (priority by listed order).
// Updating lastSeen on every polled queue provides zero-content presence tracking.
func (b *Broker) Poll(ctx context.Context, queueNames []string, waitDur time.Duration) (*protocol.Envelope, bool, error) {
	if len(queueNames) == 0 || len(queueNames) > 16 {
		return nil, false, ErrInvalidQueue
	}
	for _, name := range queueNames {
		if !QueueNameRe.MatchString(name) {
			return nil, false, ErrInvalidQueue
		}
	}

	tryPop := func() *protocol.Envelope {
		now := b.nowFn()
		for _, name := range queueNames {
			q := b.getOrCreateLocked(name)
			q.lastSeen = now
			b.pruneQueueLocked(q, now)
			if len(q.msgs) > 0 {
				m := q.msgs[0]
				q.msgs = q.msgs[1:]
				b.totalMsgs--
				return &m.env
			}
		}
		return nil
	}

	b.mu.Lock()
	if env := tryPop(); env != nil {
		b.mu.Unlock()
		return env, true, nil
	}
	if waitDur <= 0 {
		b.mu.Unlock()
		return nil, false, nil
	}

	notify := make(chan struct{}, 1)
	for _, name := range queueNames {
		q := b.getOrCreateLocked(name)
		q.waiters[notify] = struct{}{}
	}
	b.mu.Unlock()

	defer func() {
		b.mu.Lock()
		for _, name := range queueNames {
			if q, ok := b.queues[name]; ok {
				delete(q.waiters, notify)
			}
		}
		b.mu.Unlock()
	}()

	timer := time.NewTimer(waitDur)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil, false, ctx.Err()
		case <-timer.C:
			// Refresh lastSeen on clean long-poll timeout so worker stays marked online
			b.mu.Lock()
			now := b.nowFn()
			for _, name := range queueNames {
				if q, ok := b.queues[name]; ok {
					q.lastSeen = now
				}
			}
			b.mu.Unlock()
			return nil, false, nil
		case <-notify:
			b.mu.Lock()
			env := tryPop()
			b.mu.Unlock()
			if env != nil {
				return env, true, nil
			}
		}
	}
}

// Status returns queue presence and pending counts (metadata only, excluding ephemeral r-* queues unless pending).
func (b *Broker) Status() []protocol.QueueStatus {
	b.mu.Lock()
	defer b.mu.Unlock()

	now := b.nowFn()
	out := make([]protocol.QueueStatus, 0, len(b.queues))
	for name, q := range b.queues {
		b.pruneQueueLocked(q, now)
		if len(name) > 2 && name[:2] == "r-" {
			continue // hide one-time ephemeral reply queues from status view
		}
		online := !q.lastSeen.IsZero() && now.Sub(q.lastSeen) <= OnlineThresholdSec*time.Second
		if !online && len(q.msgs) == 0 && (q.lastSeen.IsZero() || now.Sub(q.lastSeen) > 24*time.Hour) {
			continue
		}
		var lastUnix int64
		if !q.lastSeen.IsZero() {
			lastUnix = q.lastSeen.Unix()
		}
		out = append(out, protocol.QueueStatus{
			Queue:        name,
			Online:       online,
			LastSeenUnix: lastUnix,
			Pending:      len(q.msgs),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Online != out[j].Online {
			return out[i].Online
		}
		return out[i].Queue < out[j].Queue
	})
	return out
}

// Stats returns active queue count and total buffered messages.
func (b *Broker) Stats() (queues int, messages int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.queues), b.totalMsgs
}

// GC removes expired messages and idle empty queues.
func (b *Broker) GC() {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.nowFn()
	for name, q := range b.queues {
		b.pruneQueueLocked(q, now)
		if len(q.msgs) == 0 && len(q.waiters) == 0 {
			isEphemeral := len(name) > 2 && name[:2] == "r-"
			idleLimit := 24 * time.Hour
			if isEphemeral {
				idleLimit = 2 * time.Minute
			}
			if q.lastSeen.IsZero() || now.Sub(q.lastSeen) > idleLimit {
				delete(b.queues, name)
			}
		}
	}
}
