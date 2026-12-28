package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"strings"
	"time"

	"github.com/nieyuanhong/mb/internal/protocol"
)

func hasRemoteToFlag(args []string) bool {
	for _, a := range args {
		if a == "-to" || a == "--to" || strings.HasPrefix(a, "-to=") || strings.HasPrefix(a, "--to=") {
			return true
		}
	}
	return false
}

func cmdGuard(args []string) {
	if hasRemoteToFlag(args) {
		cmdGuardRemote(args)
		return
	}
	cmdGuardLocal(args)
}

func cmdGuardRemote(args []string) {
	// Support both:
	//   mb guard -to spark status
	//   mb guard status -to spark
	//   mb guard -to spark kill -pid 1234 -sig KILL
	//   mb guard -to spark reset -dry-run
	//   mb guard -to spark release-ballast
	action := ""
	flagArgs := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "-") && action == "" {
			switch strings.ToLower(a) {
			case "status", "kill", "reset", "purge", "release-ballast", "release_ballast":
				action = strings.ReplaceAll(strings.ToLower(a), "-", "_")
				continue
			}
		}
		flagArgs = append(flagArgs, a)
		if (a == "-to" || a == "--to" || a == "-pid" || a == "--pid" || a == "-sig" || a == "--sig" ||
			a == "-key" || a == "--key" || a == "-relay" || a == "--relay" || a == "-token" || a == "--token" ||
			a == "-timeout" || a == "--timeout" || a == "-match" || a == "--match") && i+1 < len(args) {
			i++
			flagArgs = append(flagArgs, args[i])
		}
	}

	fs := flag.NewFlagSet("guard", flag.ExitOnError)
	to := fs.String("to", "", "Target remote node queue (e.g. spark, ii)")
	pid := fs.Int("pid", 0, "Target PID (or PGID with -pgid) for action=kill")
	pgid := fs.Bool("pgid", false, "Signal entire process group (-pid) for action=kill")
	sig := fs.String("sig", "TERM", "Signal for action=kill: TERM or KILL")
	dryRun := fs.Bool("dry-run", false, "Check gates/targets without signaling for action=reset|purge")
	match := fs.String("match", "", "Optional comm/cmdline substring filter for action=purge")
	asJSON := fs.Bool("json", false, "Output raw JSON")
	keyHex := fs.String("key", "", "Optional explicit 64-hex queue key")
	relayURL := fs.String("relay", "", "Override relay URL (single endpoint)")
	token := fs.String("token", "", "Override MB_INGRESS_TOKEN")
	timeoutSec := fs.Int("timeout", 25, "Timeout seconds")
	_ = fs.Parse(flagArgs)

	if action == "" && fs.NArg() > 0 {
		action = strings.ReplaceAll(strings.ToLower(fs.Arg(0)), "-", "_")
	}
	if action == "" {
		action = "status"
	}
	if strings.TrimSpace(*to) == "" {
		fatal(fmt.Errorf("missing -to <node> for remote guard"))
	}

	req := protocol.GuardRequest{
		Action: action,
		PID:    *pid,
		PGID:   *pgid,
		Signal: *sig,
		DryRun: *dryRun,
		Match:  *match,
	}

	key, err := resolveQueueKey(*to, *keyHex)
	if err != nil {
		fatal(err)
	}
	sc := buildSmartClient(*relayURL, *token)
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(*timeoutSec+10)*time.Second)
	defer cancel()

	reply, route, err := sc.RoundTrip(ctx, key, *to, defaultSenderID(), "guard", req, 60, time.Duration(*timeoutSec)*time.Second)
	if err != nil {
		fatal(err)
	}
	var gr protocol.GuardResponse
	_ = json.Unmarshal(reply.Body, &gr)

	if *asJSON || action != "status" {
		printJSON(map[string]any{
			"ok":        gr.OK,
			"route":     route,
			"rtt_ms":    time.Since(start).Milliseconds(),
			"responded": gr,
		})
		if !gr.OK {
			fatal(fmt.Errorf("remote guard %s on %s failed: %s", action, *to, gr.Error))
		}
		return
	}

	fmt.Printf("=== mb remote guard status (%s / %s, rtt=%dms) ===\n", gr.Node, gr.OS, time.Since(start).Milliseconds())
	if gr.PidsValid {
		fmt.Printf("PIDS: %d / %d (%.1f%%)  ZOMBIES: total=%d ppid1=%d  BALLAST: %d\n",
			gr.PidsCurrent, gr.PidsMax, gr.PidsUsedPct, gr.ZombiesTotal, gr.ZombiePPID1, gr.BallastCount)
	} else {
		fmt.Printf("PIDS: unavailable  ZOMBIES: total=%d ppid1=%d  BALLAST: %d\n",
			gr.ZombiesTotal, gr.ZombiePPID1, gr.BallastCount)
	}
	if gr.PID1Comm != "" {
		fmt.Printf("PID1: comm=%s sigterm_caught=%v target_safe=%v\n", gr.PID1Comm, gr.PID1SigtermOK, gr.PID1TargetSafe)
	}
	if gr.ShellSockOK != nil {
		if *gr.ShellSockOK {
			fmt.Printf("SHELL_SOCK: ok (%s)\n", gr.ShellSockPath)
		} else {
			fmt.Printf("SHELL_SOCK: MISSING (%s) -- container tools unreachable, run 'mb guard -to %s reset'\n", gr.ShellSockPath, gr.Node)
		}
	}
	if len(gr.TopProcs) > 0 {
		fmt.Printf("TOP_PROCS (by threads):\n")
		for _, p := range gr.TopProcs {
			fmt.Printf("  pid=%-7d ppid=%-7d thr=%-4d state=%s comm=%s\n", p.PID, p.PPID, p.Threads, p.State, p.Comm)
		}
	}
}
