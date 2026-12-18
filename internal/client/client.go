package client

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/nieyuanhong/mb/internal/crypto"
	"github.com/nieyuanhong/mb/internal/protocol"
)

var tailnetCIDR = func() *net.IPNet {
	_, n, _ := net.ParseCIDR("100.64.0.0/10")
	return n
}()

// TransportError wraps network/502-504 errors that warrant immediate route failover.
type TransportError struct {
	URL string
	Err error
}

func (e *TransportError) Error() string {
	return fmt.Sprintf("relay %s unreachable: %v", e.URL, e.Err)
}

func (e *TransportError) Unwrap() error {
	return e.Err
}

// IsTransportError reports whether err represents a relay connectivity/gateway failure
// (dial/DNS/TLS/EOF/timeout/502/503/504) as opposed to an auth or application error.
func IsTransportError(err error) bool {
	if err == nil {
		return false
	}
	var te *TransportError
	return errors.As(err, &te)
}

// smartProxy bypasses HTTP_PROXY/HTTPS_PROXY for loopback, private LAN (RFC1918/ULA),
// and Tailnet CGNAT IPs (100.64.0.0/10), while preserving system/Envoy proxy for public HTTPS hostnames.
func smartProxy(req *http.Request) (*url.URL, error) {
	host := req.URL.Hostname()
	if host == "localhost" {
		return nil, nil
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() || ip.IsPrivate() || (tailnetCIDR != nil && tailnetCIDR.Contains(ip)) {
			return nil, nil
		}
	}
	return http.ProxyFromEnvironment(req)
}

func isPrivateHost(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	host := u.Hostname()
	if host == "localhost" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback() || ip.IsPrivate() || (tailnetCIDR != nil && tailnetCIDR.Contains(ip))
	}
	return false
}

// RelayClient talks to a blind mb-relay over HTTP(S).
type RelayClient struct {
	BaseURL      string
	IngressToken string
	HTTP         *http.Client
	ProbeHTTP    *http.Client
}

func NewRelayClient(baseURL, ingressToken string) *RelayClient {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	dialTimeout := 3 * time.Second
	if isPrivateHost(base) {
		dialTimeout = 1200 * time.Millisecond
	}

	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = smartProxy
	tr.DialContext = (&net.Dialer{
		Timeout:   dialTimeout,
		KeepAlive: 5 * time.Second,
	}).DialContext

	probeTr := http.DefaultTransport.(*http.Transport).Clone()
	probeTr.Proxy = smartProxy
	probeTr.DialContext = (&net.Dialer{
		Timeout: dialTimeout,
	}).DialContext

	return &RelayClient{
		BaseURL:      base,
		IngressToken: strings.TrimSpace(ingressToken),
		HTTP: &http.Client{
			Timeout:   32 * time.Second,
			Transport: tr,
		},
		ProbeHTTP: &http.Client{
			Timeout:   2500 * time.Millisecond,
			Transport: probeTr,
		},
	}
}

func (c *RelayClient) addAuth(req *http.Request) {
	if c.IngressToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.IngressToken)
	}
}

func isGatewayStatus(code int) bool {
	return code == http.StatusBadGateway || code == http.StatusServiceUnavailable || code == http.StatusGatewayTimeout
}

// ProbeHealth performs a fast GET /health check against the relay.
func (c *RelayClient) ProbeHealth(ctx context.Context, timeout time.Duration) error {
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+"/health", nil)
	if err != nil {
		return &TransportError{URL: c.BaseURL, Err: err}
	}
	resp, err := c.ProbeHTTP.Do(req)
	if err != nil {
		return &TransportError{URL: c.BaseURL, Err: err}
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusOK {
		return &TransportError{URL: c.BaseURL, Err: fmt.Errorf("health HTTP %d", resp.StatusCode)}
	}
	return nil
}

// Send posts an opaque encrypted Envelope to the relay.
func (c *RelayClient) Send(ctx context.Context, env *protocol.Envelope) error {
	raw, err := json.Marshal(env)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/v1/send", bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	c.addAuth(req)

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return &TransportError{URL: c.BaseURL, Err: err}
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		msg := fmt.Errorf("relay send HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
		if isGatewayStatus(resp.StatusCode) {
			return &TransportError{URL: c.BaseURL, Err: msg}
		}
		return msg
	}
	return nil
}

// Poll blocks up to waitSec seconds for a message in any of queues.
// Returns (nil, nil) on 204 No Content timeout.
func (c *RelayClient) Poll(ctx context.Context, queues []string, waitSec int) (*protocol.Envelope, error) {
	if len(queues) == 0 {
		return nil, errors.New("at least one queue required")
	}
	var endpoint string
	if len(queues) == 1 {
		endpoint = fmt.Sprintf("%s/v1/poll/%s?wait=%d", c.BaseURL, url.PathEscape(queues[0]), waitSec)
	} else {
		endpoint = fmt.Sprintf("%s/v1/poll?queues=%s&wait=%d", c.BaseURL, url.QueryEscape(strings.Join(queues, ",")), waitSec)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	c.addAuth(req)

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, &TransportError{URL: c.BaseURL, Err: err}
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNoContent {
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		msg := fmt.Errorf("relay poll HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
		if isGatewayStatus(resp.StatusCode) {
			return nil, &TransportError{URL: c.BaseURL, Err: msg}
		}
		return nil, msg
	}

	var parsed struct {
		OK      bool               `json:"ok"`
		Message *protocol.Envelope `json:"message"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return nil, fmt.Errorf("decode poll response: %w", err)
	}
	return parsed.Message, nil
}

// Status queries queue presence metadata from the relay.
func (c *RelayClient) Status(ctx context.Context) ([]protocol.QueueStatus, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+"/v1/status", nil)
	if err != nil {
		return nil, err
	}
	c.addAuth(req)

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, &TransportError{URL: c.BaseURL, Err: err}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		msg := fmt.Errorf("relay status HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
		if isGatewayStatus(resp.StatusCode) {
			return nil, &TransportError{URL: c.BaseURL, Err: msg}
		}
		return nil, msg
	}

	var parsed struct {
		OK     bool                   `json:"ok"`
		Queues []protocol.QueueStatus `json:"queues"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return nil, err
	}
	return parsed.Queues, nil
}

// RoundTrip sends an E2EE request to targetQueue (encrypted with queueKey) with a fresh one-time
// ephemeral reply mailbox + one-time reply key, and waits up to totalTimeout for the decrypted reply.
func (c *RelayClient) RoundTrip(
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
	if err := c.Send(ctx, env); err != nil {
		return nil, err
	}

	deadline := time.Now().Add(totalTimeout)
	for {
		rem := time.Until(deadline)
		if rem <= 0 {
			return nil, fmt.Errorf("timed out after %s waiting for encrypted reply from %q", totalTimeout, targetQueue)
		}
		waitSec := int(rem.Seconds())
		if waitSec > 20 {
			waitSec = 20
		}
		if waitSec < 1 {
			waitSec = 1
		}
		replyEnv, err := c.Poll(ctx, []string{replyQueue}, waitSec)
		if err != nil {
			return nil, err
		}
		if replyEnv == nil {
			continue
		}
		replyMsg, err := crypto.Open(replyKey, replyQueue, replyEnv, nil, time.Now())
		if err != nil {
			return nil, fmt.Errorf("failed to verify/decrypt reply: %w", err)
		}
		return replyMsg, nil
	}
}
