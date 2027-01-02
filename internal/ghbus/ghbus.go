package ghbus

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/nieyuanhong/mb/internal/crypto"
	"github.com/nieyuanhong/mb/internal/protocol"
)

const (
	DefaultAPIBase    = "https://api.github.com"
	LabelRequest      = "mb-req"
	LabelBeacon       = "mb-beacon"
	BeaconTitlePrefix = "[mb-beacon:"
	MaxChunkBoxLen    = 56000
)

// BeaconPayload holds an encrypted dynamic endpoint announcement (e.g. Cloudflare Quick Tunnel URL).
type BeaconPayload struct {
	Slot      string `json:"slot"`       // e.g. "primary" or "secondary"
	URL       string `json:"url"`        // e.g. "https://xxxx.trycloudflare.com"
	UpdatedAt int64  `json:"updated_at"` // unix seconds
	RelayID   string `json:"relay_id,omitempty"`
}

// BeaconEnvelope is stored as JSON in a GitHub beacon issue body.
type BeaconEnvelope struct {
	V    int    `json:"v"`
	Slot string `json:"slot"`
	Box  string `json:"box"`
}

// RequestBody is stored as JSON in a GitHub blind request issue body.
// ReplyTo is the opaque random ephemeral reply queue name (r-...), matching what an HTTP relay sees;
// the one-time ReplyKey stays strictly inside the AEAD-encrypted Box.
type RequestBody struct {
	To      string `json:"to"`
	TTL     int    `json:"ttl"`
	ReplyTo string `json:"reply_to"`
	Box     string `json:"box"`
}

// ReplyBody is stored as JSON in a GitHub issue comment by the blind bridge.
// If a large reply exceeds GitHub's comment size limit, it is split into Part=1..Total chunks.
type ReplyBody struct {
	To    string `json:"to"`
	TTL   int    `json:"ttl"`
	Box   string `json:"box"`
	Part  int    `json:"part,omitempty"`
	Total int    `json:"total,omitempty"`
}

type Issue struct {
	Number    int       `json:"number"`
	Title     string    `json:"title"`
	Body      string    `json:"body"`
	State     string    `json:"state"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type Comment struct {
	ID        int64     `json:"id"`
	Body      string    `json:"body"`
	CreatedAt time.Time `json:"created_at"`
}

// Client talks to a private GitHub repository using only Go stdlib HTTP as:
//  1. An encrypted endpoint beacon store (for dynamic Quick Tunnel discovery)
//  2. A Tier-3 zero-trust blind E2EE mailbox transport (Issues + Comments with ETag 304 caching)
type Client struct {
	Repo      string // "owner/repo"
	Token     string
	APIBase   string
	BeaconKey []byte // derived from ingress token via crypto.DeriveBeaconKey
	HTTP      *http.Client

	mu             sync.Mutex
	reqETag        string
	beaconETag     string
	cachedBeacons  map[string]BeaconPayload
	beaconIssueNum map[string]int
}

func NewClient(repo, token, beaconSecret string) (*Client, error) {
	repo = strings.TrimSpace(repo)
	repo = strings.TrimPrefix(repo, "github://")
	repo = strings.Trim(repo, "/")
	if !strings.Contains(repo, "/") {
		return nil, fmt.Errorf("invalid github repo %q (expected owner/repo)", repo)
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return nil, errors.New("github token is required")
	}

	var bKey []byte
	if strings.TrimSpace(beaconSecret) != "" {
		var err error
		bKey, err = crypto.DeriveBeaconKey(strings.TrimSpace(beaconSecret))
		if err != nil {
			return nil, err
		}
	}

	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = http.ProxyFromEnvironment
	return &Client{
		Repo:      repo,
		Token:     token,
		APIBase:   DefaultAPIBase,
		BeaconKey: bKey,
		HTTP: &http.Client{
			Timeout:   25 * time.Second,
			Transport: tr,
		},
		cachedBeacons:  make(map[string]BeaconPayload),
		beaconIssueNum: make(map[string]int),
	}, nil
}

func (c *Client) apiURL(path string) string {
	return strings.TrimRight(c.APIBase, "/") + "/repos/" + c.Repo + path
}

func (c *Client) doJSON(ctx context.Context, method, path string, reqBody any, etag string) (int, http.Header, []byte, error) {
	var bodyReader io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return 0, nil, nil, err
		}
		bodyReader = bytes.NewReader(raw)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.apiURL(path), bodyReader)
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "mb/2")
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json; charset=utf-8")
	}
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return resp.StatusCode, resp.Header, nil, err
	}
	return resp.StatusCode, resp.Header, data, nil
}

// PublishBeacon encrypts and publishes a dynamic relay URL to [mb-beacon:<slot>] in GitHub Issues.
func (c *Client) PublishBeacon(ctx context.Context, slot, rawURL, relayID string) error {
	slot = strings.TrimSpace(slot)
	rawURL = strings.TrimRight(strings.TrimSpace(rawURL), "/")
	if slot == "" || rawURL == "" {
		return errors.New("beacon slot and url are required")
	}
	if len(c.BeaconKey) == 0 {
		return errors.New("beacon key not configured (missing ingress token)")
	}

	payload := BeaconPayload{
		Slot:      slot,
		URL:       rawURL,
		UpdatedAt: time.Now().Unix(),
		RelayID:   relayID,
	}
	plain, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	box, err := crypto.SealRaw(c.BeaconKey, "mb-beacon:"+slot, plain)
	if err != nil {
		return err
	}
	envBytes, err := json.Marshal(BeaconEnvelope{V: 1, Slot: slot, Box: box})
	if err != nil {
		return err
	}
	bodyText := string(envBytes)
	title := fmt.Sprintf("%s%s]", BeaconTitlePrefix, slot)

	c.mu.Lock()
	issueNum := c.beaconIssueNum[slot]
	c.mu.Unlock()

	if issueNum == 0 {
		// Look up existing open beacon issue to update in place instead of creating duplicates
		status, _, data, err := c.doJSON(ctx, http.MethodGet, "/issues?state=open&labels="+LabelBeacon+"&per_page=20", nil, "")
		if err == nil && status == http.StatusOK {
			var issues []Issue
			if json.Unmarshal(data, &issues) == nil {
				for _, iss := range issues {
					if iss.Title == title {
						issueNum = iss.Number
						c.mu.Lock()
						c.beaconIssueNum[slot] = issueNum
						c.mu.Unlock()
						break
					}
				}
			}
		}
	}

	if issueNum > 0 {
		patch := map[string]any{"body": bodyText, "state": "open"}
		status, _, data, err := c.doJSON(ctx, http.MethodPatch, fmt.Sprintf("/issues/%d", issueNum), patch, "")
		if err != nil {
			return err
		}
		if status >= 200 && status < 300 {
			return nil
		}
		// If issue was deleted/not found, fall through and create a fresh one
		if status != http.StatusNotFound {
			return fmt.Errorf("github patch beacon #%d HTTP %d: %s", issueNum, status, strings.TrimSpace(string(data)))
		}
	}

	create := map[string]any{
		"title":  title,
		"body":   bodyText,
		"labels": []string{LabelBeacon},
	}
	status, _, data, err := c.doJSON(ctx, http.MethodPost, "/issues", create, "")
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("github create beacon HTTP %d: %s", status, strings.TrimSpace(string(data)))
	}
	var created Issue
	if json.Unmarshal(data, &created) == nil && created.Number > 0 {
		c.mu.Lock()
		c.beaconIssueNum[slot] = created.Number
		c.mu.Unlock()
	}
	return nil
}

// SeedBeaconCache pre-populates persisted beacon ETag and URLs so short-lived CLI processes
// can benefit from HTTP 304 Not Modified without consuming GitHub core rate-limit quota.
func (c *Client) SeedBeaconCache(etag string, cached map[string]BeaconPayload) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if strings.TrimSpace(etag) != "" {
		c.beaconETag = strings.TrimSpace(etag)
	}
	if len(cached) > 0 {
		c.cachedBeacons = make(map[string]BeaconPayload, len(cached))
		for k, v := range cached {
			c.cachedBeacons[k] = v
		}
	}
}

// BeaconETag returns the latest ETag observed by ReadBeacons.
func (c *Client) BeaconETag() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.beaconETag
}

// ReadBeacons fetches and decrypts all open encrypted endpoint beacons (using ETag 304 caching).
func (c *Client) ReadBeacons(ctx context.Context) (map[string]BeaconPayload, error) {
	if len(c.BeaconKey) == 0 {
		return nil, errors.New("beacon key not configured")
	}

	c.mu.Lock()
	etag := c.beaconETag
	c.mu.Unlock()

	status, hdr, data, err := c.doJSON(ctx, http.MethodGet, "/issues?state=open&labels="+LabelBeacon+"&per_page=20", nil, etag)
	if err != nil {
		return nil, err
	}
	if status == http.StatusNotModified {
		c.mu.Lock()
		defer c.mu.Unlock()
		out := make(map[string]BeaconPayload, len(c.cachedBeacons))
		for k, v := range c.cachedBeacons {
			out[k] = v
		}
		return out, nil
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("github read beacons HTTP %d: %s", status, strings.TrimSpace(string(data)))
	}

	var issues []Issue
	if err := json.Unmarshal(data, &issues); err != nil {
		return nil, fmt.Errorf("decode beacon issues: %w", err)
	}

	parsed := make(map[string]BeaconPayload)
	for _, iss := range issues {
		var env BeaconEnvelope
		if err := json.Unmarshal([]byte(strings.TrimSpace(iss.Body)), &env); err != nil {
			continue
		}
		if env.Slot == "" || env.Box == "" {
			continue
		}
		plain, err := crypto.OpenRaw(c.BeaconKey, "mb-beacon:"+env.Slot, env.Box)
		if err != nil {
			continue
		}
		var bp BeaconPayload
		if err := json.Unmarshal(plain, &bp); err != nil {
			continue
		}
		if prev, ok := parsed[bp.Slot]; !ok || bp.UpdatedAt >= prev.UpdatedAt {
			parsed[bp.Slot] = bp
		}
	}

	c.mu.Lock()
	if newETag := strings.TrimSpace(hdr.Get("ETag")); newETag != "" {
		c.beaconETag = newETag
	}
	c.cachedBeacons = make(map[string]BeaconPayload, len(parsed))
	for k, v := range parsed {
		c.cachedBeacons[k] = v
	}
	c.mu.Unlock()
	return parsed, nil
}

// PostRequest posts an opaque E2EE envelope as a GitHub issue labeled mb-req.
func (c *Client) PostRequest(ctx context.Context, env *protocol.Envelope, replyTo string) (int, error) {
	if env == nil || env.To == "" || env.Box == "" {
		return 0, errors.New("invalid request envelope")
	}
	rb := RequestBody{
		To:      env.To,
		TTL:     env.TTL,
		ReplyTo: replyTo,
		Box:     env.Box,
	}
	bodyBytes, err := json.Marshal(rb)
	if err != nil {
		return 0, err
	}
	create := map[string]any{
		"title":  "mb:" + env.To,
		"body":   string(bodyBytes),
		"labels": []string{LabelRequest},
	}
	status, _, data, err := c.doJSON(ctx, http.MethodPost, "/issues", create, "")
	if err != nil {
		return 0, err
	}
	if status < 200 || status >= 300 {
		return 0, fmt.Errorf("github post request HTTP %d: %s", status, strings.TrimSpace(string(data)))
	}
	var iss Issue
	if err := json.Unmarshal(data, &iss); err != nil || iss.Number <= 0 {
		return 0, fmt.Errorf("github post request: invalid response %s", strings.TrimSpace(string(data)))
	}
	return iss.Number, nil
}

// ListOpenRequests polls open mb-req issues using If-None-Match (ETag).
// Returns (nil, false, nil) on HTTP 304 Not Modified (zero rate-limit cost).
func (c *Client) ListOpenRequests(ctx context.Context) ([]Issue, bool, error) {
	c.mu.Lock()
	etag := c.reqETag
	c.mu.Unlock()

	status, hdr, data, err := c.doJSON(ctx, http.MethodGet, "/issues?state=open&labels="+LabelRequest+"&sort=created&direction=asc&per_page=30", nil, etag)
	if err != nil {
		return nil, false, err
	}
	if status == http.StatusNotModified {
		return nil, false, nil
	}
	if status != http.StatusOK {
		return nil, false, fmt.Errorf("github list requests HTTP %d: %s", status, strings.TrimSpace(string(data)))
	}

	var issues []Issue
	if err := json.Unmarshal(data, &issues); err != nil {
		return nil, false, fmt.Errorf("decode request issues: %w", err)
	}
	if newETag := strings.TrimSpace(hdr.Get("ETag")); newETag != "" {
		c.mu.Lock()
		c.reqETag = newETag
		c.mu.Unlock()
	}
	return issues, true, nil
}

// PostReplyAndClose writes the encrypted reply envelope as one or more issue comments and closes the issue.
func (c *Client) PostReplyAndClose(ctx context.Context, issueNum int, env *protocol.Envelope) error {
	if env == nil || env.Box == "" {
		return errors.New("empty reply envelope")
	}
	box := env.Box
	if len(box) <= MaxChunkBoxLen {
		rb := ReplyBody{To: env.To, TTL: env.TTL, Box: box}
		raw, _ := json.Marshal(rb)
		status, _, data, err := c.doJSON(ctx, http.MethodPost, fmt.Sprintf("/issues/%d/comments", issueNum), map[string]any{"body": string(raw)}, "")
		if err != nil {
			return err
		}
		if status < 200 || status >= 300 {
			return fmt.Errorf("github post reply comment #%d HTTP %d: %s", issueNum, status, strings.TrimSpace(string(data)))
		}
	} else {
		total := (len(box) + MaxChunkBoxLen - 1) / MaxChunkBoxLen
		for i := 0; i < total; i++ {
			start := i * MaxChunkBoxLen
			end := start + MaxChunkBoxLen
			if end > len(box) {
				end = len(box)
			}
			rb := ReplyBody{
				To:    env.To,
				TTL:   env.TTL,
				Box:   box[start:end],
				Part:  i + 1,
				Total: total,
			}
			raw, _ := json.Marshal(rb)
			status, _, data, err := c.doJSON(ctx, http.MethodPost, fmt.Sprintf("/issues/%d/comments", issueNum), map[string]any{"body": string(raw)}, "")
			if err != nil {
				return err
			}
			if status < 200 || status >= 300 {
				return fmt.Errorf("github post reply chunk %d/%d #%d HTTP %d: %s", i+1, total, issueNum, status, strings.TrimSpace(string(data)))
			}
		}
	}
	return c.CloseIssue(ctx, issueNum)
}

// CloseIssue closes an issue (best-effort cleanup for completed or expired requests).
func (c *Client) CloseIssue(ctx context.Context, issueNum int) error {
	status, _, data, err := c.doJSON(ctx, http.MethodPatch, fmt.Sprintf("/issues/%d", issueNum), map[string]any{"state": "closed"}, "")
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("github close #%d HTTP %d: %s", issueNum, status, strings.TrimSpace(string(data)))
	}
	return nil
}

// PollReply polls issue comments using If-None-Match (ETag 304) until the encrypted reply arrives.
func (c *Client) PollReply(ctx context.Context, issueNum int, timeout time.Duration) (*protocol.Envelope, error) {
	deadline := time.Now().Add(timeout)
	etag := ""
	interval := 600 * time.Millisecond

	for {
		rem := time.Until(deadline)
		if rem <= 0 {
			_ = c.CloseIssue(context.Background(), issueNum)
			return nil, fmt.Errorf("github bus timed out after %s waiting for reply on issue #%d", timeout, issueNum)
		}

		status, hdr, data, err := c.doJSON(ctx, http.MethodGet, fmt.Sprintf("/issues/%d/comments?per_page=30", issueNum), nil, etag)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			// Transient network glitch: keep retrying until deadline
		} else if status == http.StatusOK {
			if newETag := strings.TrimSpace(hdr.Get("ETag")); newETag != "" {
				etag = newETag
			}
			var comments []Comment
			if json.Unmarshal(data, &comments) == nil && len(comments) > 0 {
				if env := assembleReply(comments); env != nil {
					return env, nil
				}
			}
		} else if status != http.StatusNotModified {
			return nil, fmt.Errorf("github poll reply #%d HTTP %d: %s", issueNum, status, strings.TrimSpace(string(data)))
		}

		wait := interval
		if wait > rem {
			wait = rem
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(wait):
		}
		if interval < 1500*time.Millisecond {
			interval = 1200 * time.Millisecond
		}
	}
}

func assembleReply(comments []Comment) *protocol.Envelope {
	var chunks []ReplyBody
	for _, cm := range comments {
		var rb ReplyBody
		if err := json.Unmarshal([]byte(strings.TrimSpace(cm.Body)), &rb); err != nil {
			continue
		}
		if rb.Box == "" || rb.To == "" {
			continue
		}
		if rb.Total <= 1 {
			return &protocol.Envelope{To: rb.To, TTL: rb.TTL, Box: rb.Box}
		}
		chunks = append(chunks, rb)
	}
	if len(chunks) == 0 {
		return nil
	}
	total := chunks[0].Total
	if len(chunks) < total {
		return nil
	}
	sort.Slice(chunks, func(i, j int) bool { return chunks[i].Part < chunks[j].Part })
	parts := make(map[int]string, total)
	for _, ch := range chunks {
		if ch.Part >= 1 && ch.Part <= total {
			parts[ch.Part] = ch.Box
		}
	}
	if len(parts) < total {
		return nil
	}
	var sb strings.Builder
	for i := 1; i <= total; i++ {
		sb.WriteString(parts[i])
	}
	return &protocol.Envelope{
		To:  chunks[0].To,
		TTL: chunks[0].TTL,
		Box: sb.String(),
	}
}

// RoundTrip sends an E2EE request through GitHub Issues and waits for the encrypted reply comment.
func (c *Client) RoundTrip(
	ctx context.Context,
	queueKey []byte,
	targetQueue string,
	from string,
	kind string,
	body any,
	ttlSec int,
	totalTimeout time.Duration,
) (*protocol.Message, error) {
	if ttlSec <= 0 {
		ttlSec = 120
	}
	bodyRaw, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	msgID, err := crypto.RandomHex(12)
	if err != nil {
		return nil, err
	}
	replyRand, err := crypto.RandomHex(10)
	if err != nil {
		return nil, err
	}
	replyQueue := "r-" + replyRand
	replyKey, err := crypto.GenerateKey()
	if err != nil {
		return nil, err
	}

	now := time.Now()
	msg := &protocol.Message{
		ID:       msgID,
		TS:       now.Unix(),
		Exp:      now.Add(time.Duration(ttlSec) * time.Second).Unix(),
		From:     from,
		ReplyTo:  replyQueue,
		ReplyKey: base64.StdEncoding.EncodeToString(replyKey),
		Kind:     kind,
		Body:     bodyRaw,
	}

	env, err := crypto.Seal(queueKey, targetQueue, ttlSec, msg)
	if err != nil {
		return nil, err
	}
	issueNum, err := c.PostRequest(ctx, env, replyQueue)
	if err != nil {
		return nil, err
	}
	replyEnv, err := c.PollReply(ctx, issueNum, totalTimeout)
	if err != nil {
		return nil, err
	}
	replyMsg, err := crypto.Open(replyKey, replyQueue, replyEnv, nil, time.Now())
	if err != nil {
		return nil, fmt.Errorf("failed to verify/decrypt github reply: %w", err)
	}
	return replyMsg, nil
}
