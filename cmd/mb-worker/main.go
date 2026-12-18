package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/nieyuanhong/mb/internal/version"
	"github.com/nieyuanhong/mb/internal/worker"
)

func main() {
	showVersion := flag.Bool("version", false, "Print version and exit")
	selfTest := flag.Bool("self-test", false, "Validate config (and optionally probe relays with -probe) then exit")
	probe := flag.Bool("probe", false, "With -self-test, verify at least one configured relay /health is reachable")
	selfUpdate := flag.Bool("self-update", false, "Download latest GitHub Release, verify with -self-test -probe, and swap binary")
	updateTag := flag.String("tag", "", "Release tag for -self-update (default: latest)")
	updateRepo := flag.String("repo", "", "GitHub repo owner/repo for -self-update (default: nieyuanhong/mb)")
	updateForce := flag.Bool("force", false, "Force -self-update even if already on target tag")
	cfgPath := flag.String("config", strings.TrimSpace(os.Getenv("MB_WORKER_CONFIG")), "Path to worker JSON config")
	logPath := flag.String("log", strings.TrimSpace(os.Getenv("MB_WORKER_LOG")), "Optional log file path (useful when running windowless on Windows)")
	flag.Parse()

	if *showVersion {
		fmt.Printf("mb-worker %s\n", version.String())
		return
	}

	if *logPath != "" && !*selfTest && !*selfUpdate {
		if f, err := os.OpenFile(*logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); err == nil {
			defer f.Close()
			log.SetOutput(f)
		}
	}

	if *cfgPath == "" {
		log.Fatal("missing -config <path> (or MB_WORKER_CONFIG env var)")
	}
	raw, err := os.ReadFile(*cfgPath)
	if err != nil {
		log.Fatalf("read config %s: %v", *cfgPath, err)
	}
	// Strip UTF-8 BOM if edited on Windows
	raw = []byte(strings.TrimPrefix(string(raw), "\uFEFF"))

	var cfg worker.Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		log.Fatalf("parse config %s: %v", *cfgPath, err)
	}
	cfg.ConfigPath = *cfgPath
	cfg.LogPath = *logPath

	// Allow env overrides so secrets don't have to live in JSON if preferred
	if v := strings.TrimSpace(os.Getenv("MB_RELAY_URLS")); v != "" && len(cfg.RelayURLs) == 0 {
		for _, p := range strings.Split(v, ",") {
			if p = strings.TrimSpace(p); p != "" {
				cfg.RelayURLs = append(cfg.RelayURLs, p)
			}
		}
	}
	if v := strings.TrimSpace(os.Getenv("MB_RELAY_URL")); v != "" && cfg.RelayURL == "" && len(cfg.RelayURLs) == 0 {
		cfg.RelayURL = v
	}
	if v := strings.TrimSpace(os.Getenv("MB_INGRESS_TOKEN")); v != "" && cfg.IngressToken == "" {
		cfg.IngressToken = v
	}

	w, err := worker.New(cfg)
	if err != nil {
		log.Fatalf("init worker: %v", err)
	}

	if *selfTest {
		if *probe {
			pctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if err := w.ProbeRelays(pctx); err != nil {
				log.Fatalf("self-test relay probe failed: %v", err)
			}
		}
		fmt.Printf("self-test ok: node=%s version=%s\n", cfg.NodeName, version.String())
		return
	}

	if *selfUpdate {
		uctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		res, err := worker.SelfUpdate(uctx, cfg, *updateTag, *updateRepo, "", *updateForce, false)
		if err != nil {
			log.Fatalf("self-update failed: %v", err)
		}
		out, _ := json.MarshalIndent(res, "", "  ")
		fmt.Println(string(out))
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := w.Run(ctx); err != nil && ctx.Err() == nil {
		log.Fatalf("worker exited with error: %v", err)
	}
}
