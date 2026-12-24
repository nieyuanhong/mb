//go:build !linux

package worker

import (
	"context"
	"encoding/json"
	"runtime"
	"strings"
	"time"

	"github.com/nieyuanhong/mb/internal/protocol"
)

type ballastProc struct{}

func (w *Worker) startBallast(ctx context.Context) {}

func (w *Worker) releaseBallast() int { return 0 }

func (w *Worker) ballastCount() int { return 0 }

func (w *Worker) handleGuard(raw json.RawMessage) (protocol.GuardResponse, func()) {
	start := time.Now()
	var req protocol.GuardRequest
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &req)
	}
	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action == "" {
		action = "status"
	}
	if action == "status" {
		return protocol.GuardResponse{
			OK:         true,
			Node:       w.cfg.NodeName,
			OS:         runtime.GOOS,
			Action:     action,
			Message:    "guard status: PID 1 cgroup guard is Linux-only",
			DurationMs: time.Since(start).Milliseconds(),
		}, nil
	}
	return protocol.GuardResponse{
		OK:         false,
		Node:       w.cfg.NodeName,
		OS:         runtime.GOOS,
		Action:     action,
		Error:      "remote guard action " + action + " is only supported on Linux workers",
		DurationMs: time.Since(start).Milliseconds(),
	}, nil
}
