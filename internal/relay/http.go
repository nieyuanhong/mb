package relay

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/nieyuanhong/mb/internal/protocol"
)

const (
	MaxBodyBytes   = 512 * 1024 // 512 KiB
	DefaultWaitSec = 25
	MaxWaitSec     = 30
)

// Server exposes the blind relay over HTTP.
// IngressToken ONLY protects against public queue flooding — it cannot decrypt or forge any E2EE payload.
type Server struct {
	Broker       *Broker
	IngressToken string
	Audit        *AuditLogger
}

func NewServer(broker *Broker, ingressToken string) *Server {
	return &Server{
		Broker:       broker,
		IngressToken: strings.TrimSpace(ingressToken),
		Audit:        NewAuditLogger(0),
	}
}

func (s *Server) rawHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", s.handleHealth)
	mux.HandleFunc("/v1/send", s.withAuth(s.handleSend))
	mux.HandleFunc("/v1/poll", s.withAuth(s.handlePollMulti))
	mux.HandleFunc("/v1/poll/", s.withAuth(s.handlePollSingle))
	mux.HandleFunc("/v1/status", s.withAuth(s.handleStatus))
	return mux
}

func (s *Server) Handler() http.Handler {
	return WithSecurityAudit(s.rawHandler(), s.Audit)
}

func (s *Server) withAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.IngressToken != "" {
			auth := r.Header.Get("Authorization")
			const prefix = "Bearer "
			if !strings.HasPrefix(auth, prefix) {
				writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "unauthorized"})
				return
			}
			tok := strings.TrimSpace(auth[len(prefix):])
			if subtle.ConstantTimeCompare([]byte(tok), []byte(s.IngressToken)) != 1 {
				writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "unauthorized"})
				return
			}
		}
		next(w, r)
	}
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method not allowed"})
		return
	}
	q, m := s.Broker.Stats()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"service":  "mb-relay",
		"queues":   q,
		"messages": m,
	})
}

func (s *Server) handleSend(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method not allowed"})
		return
	}
	limited := io.LimitReader(r.Body, MaxBodyBytes+1)
	raw, err := io.ReadAll(limited)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "read body failed"})
		return
	}
	if len(raw) > MaxBodyBytes {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"ok": false, "error": "payload too large"})
		return
	}

	var env protocol.Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid json"})
		return
	}
	if err := s.Broker.Enqueue(env); err != nil {
		code := http.StatusBadRequest
		if errors.Is(err, ErrQueueFull) || errors.Is(err, ErrBrokerFull) {
			code = http.StatusTooManyRequests
		}
		writeJSON(w, code, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "queued": true})
}

func (s *Server) handlePollSingle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method not allowed"})
		return
	}
	queue := strings.TrimPrefix(r.URL.Path, "/v1/poll/")
	s.doPoll(w, r, []string{queue})
}

func (s *Server) handlePollMulti(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method not allowed"})
		return
	}
	qParam := strings.TrimSpace(r.URL.Query().Get("queues"))
	if qParam == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "missing queues query param"})
		return
	}
	parts := strings.Split(qParam, ",")
	queues := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			queues = append(queues, p)
		}
	}
	s.doPoll(w, r, queues)
}

func (s *Server) doPoll(w http.ResponseWriter, r *http.Request, queues []string) {
	waitSec := DefaultWaitSec
	if rawWait := strings.TrimSpace(r.URL.Query().Get("wait")); rawWait != "" {
		if n, err := strconv.Atoi(rawWait); err == nil {
			if n < 0 {
				n = 0
			}
			if n > MaxWaitSec {
				n = MaxWaitSec
			}
			waitSec = n
		}
	}

	env, ok, err := s.Broker.Poll(r.Context(), queues, time.Duration(waitSec)*time.Second)
	if err != nil {
		if errors.Is(err, ErrInvalidQueue) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		return // client canceled
	}
	if !ok {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": env})
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method not allowed"})
		return
	}
	resp := map[string]any{
		"ok":     true,
		"queues": s.Broker.Status(),
	}
	if s.Audit != nil {
		resp["audit"] = s.Audit.Stats()
	}
	writeJSON(w, http.StatusOK, resp)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
