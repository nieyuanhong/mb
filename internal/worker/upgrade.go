package worker

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/nieyuanhong/mb/internal/protocol"
	"github.com/nieyuanhong/mb/internal/updater"
	"github.com/nieyuanhong/mb/internal/version"
)

// ProbeRelays checks /health on configured relays and succeeds if at least one is reachable.
func (w *Worker) ProbeRelays(ctx context.Context) error {
	httpClient := &http.Client{Timeout: 5 * time.Second}
	var errs []string
	for _, r := range w.relays {
		url := strings.TrimRight(r.BaseURL, "/") + "/health"
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		resp, err := httpClient.Do(req)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", url, err))
			continue
		}
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			return nil
		}
		errs = append(errs, fmt.Sprintf("%s: HTTP %d", url, resp.StatusCode))
	}
	return fmt.Errorf("no configured relay reachable: %s", strings.Join(errs, "; "))
}

// SelfUpdate downloads, verifies (SHA256 + -self-test -probe), and swaps the current mb-worker binary.
// If any verification step fails, the staged file is removed and the old binary stays untouched.
func SelfUpdate(ctx context.Context, cfg Config, tag, repo, token string, force, dryRun bool) (*updater.Result, error) {
	exePath, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("resolve executable path: %w", err)
	}
	if resolved, err := filepath.EvalSymlinks(exePath); err == nil {
		exePath = resolved
	}
	if repo == "" {
		repo = cfg.UpdateRepo
	}
	if token == "" {
		token = cfg.GHToken
	}

	return updater.Apply(ctx, updater.Options{
		Repo:           repo,
		Tag:            tag,
		AssetName:      updater.ExpectedAssetName("mb-worker"),
		TargetPath:     exePath,
		CurrentVersion: version.Version,
		Token:          token,
		Force:          force,
		DryRun:         dryRun,
		VerifyFn: func(newBin string) error {
			args := []string{"-self-test", "-probe"}
			if cfg.ConfigPath != "" {
				args = append(args, "-config", cfg.ConfigPath)
			}
			vctx, cancel := context.WithTimeout(ctx, 20*time.Second)
			defer cancel()
			out, err := exec.CommandContext(vctx, newBin, args...).CombinedOutput()
			if err != nil {
				return fmt.Errorf("new worker self-test failed: %v (%s)", err, strings.TrimSpace(string(out)))
			}
			return nil
		},
	})
}

func updateCompanionCLI(ctx context.Context, cfg Config, tag, repo, token string, force bool) string {
	cliName := "mb"
	if runtime.GOOS == "windows" {
		cliName = "mb.exe"
	}
	cliPath, err := exec.LookPath(cliName)
	if err != nil {
		if exePath, e2 := os.Executable(); e2 == nil {
			cand := filepath.Join(filepath.Dir(exePath), cliName)
			if _, stErr := os.Stat(cand); stErr == nil {
				cliPath = cand
			}
		}
	}
	if cliPath == "" {
		return "skipped (mb not found in PATH)"
	}
	if resolved, err := filepath.EvalSymlinks(cliPath); err == nil {
		cliPath = resolved
	}
	if repo == "" {
		repo = cfg.UpdateRepo
	}
	if token == "" {
		token = cfg.GHToken
	}
	res, err := updater.Apply(ctx, updater.Options{
		Repo:       repo,
		Tag:        tag,
		AssetName:  updater.ExpectedAssetName("mb"),
		TargetPath: cliPath,
		Token:      token,
		Force:      force,
		VerifyFn: func(newCLI string) error {
			vctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			out, err := exec.CommandContext(vctx, newCLI, "version").CombinedOutput()
			if err != nil || strings.TrimSpace(string(out)) == "" {
				return fmt.Errorf("new mb version check failed: %v (%s)", err, strings.TrimSpace(string(out)))
			}
			return nil
		},
	})
	if err != nil {
		return fmt.Sprintf("skipped (%v)", err)
	}
	if !res.Updated {
		return fmt.Sprintf("unchanged (%s)", res.ToVersion)
	}
	return fmt.Sprintf("updated -> %s (%s)", res.ToVersion, cliPath)
}

func (w *Worker) handleUpgrade(ctx context.Context, raw json.RawMessage) (protocol.UpgradeResponse, func()) {
	start := time.Now()
	var req protocol.UpgradeRequest
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &req); err != nil {
			return protocol.UpgradeResponse{
				OK:          false,
				Node:        w.cfg.NodeName,
				FromVersion: version.String(),
				Error:       "invalid upgrade request: " + err.Error(),
				DurationMs:  time.Since(start).Milliseconds(),
			}, nil
		}
	}

	res, err := SelfUpdate(ctx, w.cfg, req.Tag, req.Repo, "", req.Force, req.DryRun)
	if err != nil {
		return protocol.UpgradeResponse{
			OK:          false,
			Node:        w.cfg.NodeName,
			FromVersion: version.String(),
			Error:       err.Error(),
			DurationMs:  time.Since(start).Milliseconds(),
		}, nil
	}

	resp := protocol.UpgradeResponse{
		OK:          true,
		Node:        w.cfg.NodeName,
		Updated:     res.Updated,
		FromVersion: version.String(),
		ToVersion:   res.ToVersion,
		Message:     res.Message,
		DurationMs:  time.Since(start).Milliseconds(),
	}

	if req.IncludeCLI && !req.DryRun {
		resp.CLIStatus = updateCompanionCLI(ctx, w.cfg, req.Tag, req.Repo, "", req.Force)
	}

	if !res.Updated || req.DryRun {
		return resp, nil
	}

	resp.Restarting = true
	postReply := func() {
		go scheduleRestartWithRollback(res.TargetPath, res.BackupPath, w.cfg)
	}
	return resp, postReply
}

// scheduleRestartWithRollback runs after the encrypted UpgradeResponse is sent.
// On Windows, it launches the new binary and monitors it for 8s; if it exits early,
// the old binary is rolled back and relaunched automatically.
// On Linux (systemd Restart=always), it exits cleanly so systemd starts the new binary.
func scheduleRestartWithRollback(exePath, backupPath string, cfg Config) {
	time.Sleep(1500 * time.Millisecond)

	if runtime.GOOS != "windows" {
		log.Printf("[mb-worker] upgrade applied (%s); exiting for service manager restart", exePath)
		os.Exit(0)
	}

	args := []string{}
	if cfg.ConfigPath != "" {
		args = append(args, "-config", cfg.ConfigPath)
	}
	if cfg.LogPath != "" {
		args = append(args, "-log", cfg.LogPath)
	}

	log.Printf("[mb-worker] launching upgraded Windows worker: %s", exePath)
	cmd := exec.Command(exePath, args...)
	if err := cmd.Start(); err != nil {
		log.Printf("[mb-worker] upgraded worker failed to start (%v); rolling back to %s", err, backupPath)
		if rbErr := updater.Rollback(exePath, backupPath); rbErr != nil {
			log.Printf("[mb-worker] rollback failed: %v", rbErr)
			return
		}
		_ = exec.Command(exePath, args...).Start()
		os.Exit(0)
	}

	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	select {
	case err := <-done:
		// New worker exited prematurely within 8s -> roll back immediately and relaunch old binary.
		log.Printf("[mb-worker] upgraded worker exited prematurely (%v); rolling back to %s", err, backupPath)
		if rbErr := updater.Rollback(exePath, backupPath); rbErr != nil {
			log.Printf("[mb-worker] rollback failed: %v", rbErr)
			return
		}
		_ = exec.Command(exePath, args...).Start()
		os.Exit(0)
	case <-time.After(8 * time.Second):
		log.Printf("[mb-worker] upgraded worker healthy after 8s (pid=%d); old process exiting", cmd.Process.Pid)
		os.Exit(0)
	}
}
