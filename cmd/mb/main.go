package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/nieyuanhong/mb/internal/client"
	"github.com/nieyuanhong/mb/internal/crypto"
	"github.com/nieyuanhong/mb/internal/protocol"
	"github.com/nieyuanhong/mb/internal/updater"
	"github.com/nieyuanhong/mb/internal/version"
)

const maxScriptInputBytes = 256 * 1024

type stringSliceFlag []string

func (s *stringSliceFlag) String() string {
	return strings.Join(*s, "; ")
}

func (s *stringSliceFlag) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func loadEnvFiles() {
	home, _ := os.UserHomeDir()
	candidates := []string{
		os.Getenv("MB_ENV_FILE"),
		filepath.Join(home, ".secrets", "mailbox.env"),
		filepath.Join(home, ".secrets", "task-all.env"),
		filepath.Join(home, ".secrets", ".env"),
		"/dev/shm/mailbox.env",
	}
	for _, p := range candidates {
		if p == "" {
			continue
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		text := strings.TrimPrefix(string(raw), "\uFEFF")
		for _, line := range strings.Split(text, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") || !strings.Contains(line, "=") {
				continue
			}
			k, v, _ := strings.Cut(line, "=")
			k = strings.TrimSpace(k)
			v = strings.Trim(strings.TrimSpace(v), `"'`)
			if k != "" && os.Getenv(k) == "" {
				_ = os.Setenv(k, v)
			}
		}
	}
}

func envOr(k, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return fallback
}

func envIntOr(k string, fallback int) int {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return fallback
}

func splitCSV(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func resolveQueueKey(targetQueue string, explicitKeyHex string) ([]byte, error) {
	if explicitKeyHex != "" {
		return crypto.ParseKeyHex(explicitKeyHex)
	}
	if masterHex := strings.TrimSpace(os.Getenv("MB_MASTER_KEY")); masterHex != "" {
		master, err := crypto.ParseKeyHex(masterHex)
		if err != nil {
			return nil, fmt.Errorf("MB_MASTER_KEY: %w", err)
		}
		return crypto.DeriveQueueKey(master, targetQueue)
	}
	if groupHex := strings.TrimSpace(os.Getenv("MB_QUEUE_KEY")); groupHex != "" {
		return crypto.ParseKeyHex(groupHex)
	}
	return nil, fmt.Errorf("missing MB_MASTER_KEY (or MB_QUEUE_KEY / -key) in env or ~/.secrets/mailbox.env")
}

func defaultSenderID() string {
	if v := strings.TrimSpace(os.Getenv("MB_FROM")); v != "" {
		return v
	}
	hn, _ := os.Hostname()
	if hn == "" {
		return "mb-cli"
	}
	return "cli-" + strings.ToLower(hn)
}

func readInputBytes(useStdin bool, filePath string) ([]byte, error) {
	if useStdin && filePath != "" {
		return nil, fmt.Errorf("cannot specify both -stdin and -f")
	}
	if filePath != "" {
		raw, err := os.ReadFile(filePath)
		if err != nil {
			return nil, err
		}
		if len(raw) > maxScriptInputBytes {
			return nil, fmt.Errorf("input file exceeds %d bytes", maxScriptInputBytes)
		}
		return raw, nil
	}
	if useStdin {
		raw, err := io.ReadAll(io.LimitReader(os.Stdin, maxScriptInputBytes+1))
		if err != nil {
			return nil, err
		}
		if len(raw) > maxScriptInputBytes {
			return nil, fmt.Errorf("stdin input exceeds %d bytes", maxScriptInputBytes)
		}
		return raw, nil
	}
	return nil, nil
}

func usage() {
	fmt.Fprintf(os.Stderr, `mb - Zero-Trust E2EE Blind Mailbox CLI (Multi-Route Primary/Standby + GitHub Fallback)

Usage:
  mb keygen                                     Generate fresh MB_MASTER_KEY + MB_INGRESS_TOKEN
  mb derive -queue <name>                       Derive per-node/per-pool key from MB_MASTER_KEY
  mb invite -node <name> [-pools p1,p2]         Generate one-step join token (NO master key inside!)
  mb route  [-reset]                            Show (or reset) persisted multi-route failover state
  mb status                                     Show online/offline queues on active relay
  mb ping   -to <queue>                         Encrypted ping to a node or pool
  mb exec   -to <queue> [-shell ...] [-cwd ...] [-timeout 90] [-weight light|normal|heavy] [-ttl 120] [-stdin | -f <script>] [-json] [cmd...]
  mb batch  -to <queue> [-shell ...] [-cwd ...] [-stop-on-error] [-timeout 180] [-weight light|normal|heavy] [-max-bytes 16384] [-step "name::cmd"... | -stdin | -f <json>] [-json]
  mb http   -to <queue> -service <name> -path </...> [-method GET|POST] [-body '...']
  mb put    -to <queue> [-cwd <dir>] [-mkdir] [-mode 0644] <local|-> <remote>
                                                Atomic E2EE file upload (gzip + chunked + SHA256, up to 4 MiB)
  mb get    -to <queue> [-cwd <dir>] [-mkdir] <remote> <local|->
                                                Atomic E2EE file download (gzip + chunked + SHA256, up to 4 MiB)
  mb preset approve|list|run|log ...            SHA-256-locked local preset script runner (uses presets.toml)
  mb test   bind|watch|wait|status|cancel ...         Decoupled temporary test channel (tests/rightnow/ -> bound pool)
  mb guard  [-to <node>] status|kill|release-ballast|reset  Local or remote zero-fork PID 1 / cgroup rescue control plane
  mb version                                    Show local mb version
  mb self-update [-tag latest] [-repo ...] [-force] [-dry-run]
                                                Update local mb CLI from GitHub Release (with SHA256 + smoke test)
  mb upgrade -to <node> [-tag latest] [-repo ...] [-force] [-dry-run] [-no-cli]
                                                Remote self-update mb-worker (+ mb CLI) with automatic rollback

Env / ~/.secrets/mailbox.env:
  MB_PRIMARY_URLS    Comma-separated primary relay URLs (e.g. LAN/Tailnet/fixed public URL)
  MB_SECONDARY_URLS  Comma-separated standby relay URLs
  MB_RELAY_URL       Legacy single relay URL (used as primary if MB_PRIMARY_URLS is empty)
  MB_GH_REPO         Private GitHub repo (owner/repo) for encrypted beacon + Tier-3 fallback
  MB_GH_TOKEN        GitHub PAT (defaults to GH_TOKEN if unset)
  MB_INGRESS_TOKEN   Relay anti-flood token & beacon encryption secret
  MB_MASTER_KEY      64-hex master key (derives per-queue keys via HKDF-SHA256)
  MB_QUEUE_KEY       Alternative 64-hex direct queue key (if not holding master key)
  MB_FAIL_THRESHOLD  Consecutive real failures before sticky failover (default: 2)
  MB_PROBE_INTERVAL  Seconds between recovery probes when failed over (default: 120)
  MB_GH_FALLBACK_MODE GitHub Tier-3 policy: guarded (default), beacon-only, or full
  MB_GH_MAX_JOBS     Max non-exempt GitHub fallback jobs per window in guarded mode (default: 2)
  MB_GH_WINDOW       Sliding window seconds for MB_GH_MAX_JOBS (default: 600)
`)
}

func main() {
	loadEnvFiles()
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	sub := os.Args[1]
	args := os.Args[2:]
	piggybackPIDCheck(sub)

	switch sub {
	case "keygen":
		cmdKeygen()
	case "derive":
		cmdDerive(args)
	case "invite":
		cmdInvite(args)
	case "route":
		cmdRoute(args)
	case "status":
		cmdStatus(args)
	case "ping":
		cmdPing(args)
	case "exec":
		cmdExec(args)
	case "batch":
		cmdBatch(args)
	case "http":
		cmdHTTP(args)
	case "put":
		cmdPut(args)
	case "get":
		cmdGet(args)
	case "preset":
		cmdPreset(args)
	case "test":
		cmdTest(args)
	case "guard":
		cmdGuard(args)
	case "version", "-version", "--version":
		cmdVersion()
	case "self-update":
		cmdSelfUpdate(args)
	case "upgrade":
		cmdUpgrade(args)
	default:
		usage()
		os.Exit(2)
	}
}

func buildSmartClient(urlFlag, tokFlag string) *client.SmartClient {
	tok := strings.TrimSpace(tokFlag)
	if tok == "" {
		tok = envOr("MB_INGRESS_TOKEN", "")
	}

	// Explicit -relay flag overrides multi-route for targeted debugging/testing
	if explicit := strings.TrimSpace(urlFlag); explicit != "" {
		sc, err := client.NewSmartClient(client.RouterConfig{
			PrimaryURLs:  splitCSV(explicit),
			IngressToken: tok,
			StateFile:    "", // do not mutate global route state on explicit override
		})
		if err != nil {
			fatal(err)
		}
		return sc
	}

	primary := splitCSV(os.Getenv("MB_PRIMARY_URLS"))
	if len(primary) == 0 {
		primary = splitCSV(os.Getenv("MB_RELAY_URL"))
	}
	secondary := splitCSV(os.Getenv("MB_SECONDARY_URLS"))
	ghRepo := strings.TrimSpace(os.Getenv("MB_GH_REPO"))
	ghToken := envOr("MB_GH_TOKEN", envOr("GH_TOKEN", ""))

	sc, err := client.NewSmartClient(client.RouterConfig{
		PrimaryURLs:   primary,
		SecondaryURLs: secondary,
		IngressToken:  tok,
		GHRepo:        ghRepo,
		GHToken:       ghToken,
		StateFile:     strings.TrimSpace(os.Getenv("MB_STATE_FILE")),
		FailThreshold:  envIntOr("MB_FAIL_THRESHOLD", 2),
		ProbeInterval:  time.Duration(envIntOr("MB_PROBE_INTERVAL", 120)) * time.Second,
		GHFallbackMode: strings.TrimSpace(os.Getenv("MB_GH_FALLBACK_MODE")),
		GHMaxJobs:      envIntOr("MB_GH_MAX_JOBS", 2),
		GHWindow:       time.Duration(envIntOr("MB_GH_WINDOW", 600)) * time.Second,
	})
	if err != nil {
		fatal(err)
	}
	return sc
}

func cmdKeygen() {
	mk, err := crypto.GenerateKey()
	if err != nil {
		fatal(err)
	}
	tok, err := crypto.RandomHex(32)
	if err != nil {
		fatal(err)
	}
	fmt.Printf("# Save to ~/.secrets/mailbox.env (chmod 600) — NEVER commit to Git\n")
	fmt.Printf("MB_PRIMARY_URLS=https://mb.example.com\n")
	fmt.Printf("MB_SECONDARY_URLS=https://mb-standby.example.com\n")
	fmt.Printf("MB_GH_REPO=your-user/your-private-mb-bus\n")
	fmt.Printf("MB_INGRESS_TOKEN=%s\n", tok)
	fmt.Printf("MB_MASTER_KEY=%s\n", hex.EncodeToString(mk))
}

func cmdDerive(args []string) {
	fs := flag.NewFlagSet("derive", flag.ExitOnError)
	queue := fs.String("queue", "", "Queue or node name (e.g. home, work, ii, pool:linux)")
	masterHex := fs.String("master", strings.TrimSpace(os.Getenv("MB_MASTER_KEY")), "64-hex master key (defaults to MB_MASTER_KEY)")
	_ = fs.Parse(args)

	if *queue == "" || *masterHex == "" {
		fatal(fmt.Errorf("usage: mb derive -queue <name> (requires MB_MASTER_KEY or -master)"))
	}
	mk, err := crypto.ParseKeyHex(*masterHex)
	if err != nil {
		fatal(err)
	}
	dk, err := crypto.DeriveQueueKey(mk, *queue)
	if err != nil {
		fatal(err)
	}
	fmt.Println(hex.EncodeToString(dk))
}

func cmdInvite(args []string) {
	fs := flag.NewFlagSet("invite", flag.ExitOnError)
	node := fs.String("node", "", "New device node name (e.g. mby, mac, vps2)")
	pools := fs.String("pools", "", "Optional comma-separated shared pools (e.g. pool:windows or pool:linux)")
	relays := fs.String("relays", envOr("MB_WORKER_RELAYS", "https://mb.example.com,https://mb-standby.example.com"), "Comma-separated primary,secondary relay URLs for the worker")
	relayURL := fs.String("relay", "", "Optional single relay URL override (legacy)")
	cwd := fs.String("cwd", "", "Optional default_cwd override for the new node")
	masterHex := fs.String("master", strings.TrimSpace(os.Getenv("MB_MASTER_KEY")), "64-hex master key (defaults to MB_MASTER_KEY)")
	ingress := fs.String("token", strings.TrimSpace(os.Getenv("MB_INGRESS_TOKEN")), "Relay anti-flood ingress token (defaults to MB_INGRESS_TOKEN)")
	_ = fs.Parse(args)

	n := strings.TrimSpace(*node)
	if n == "" || *masterHex == "" {
		fatal(fmt.Errorf("usage: mb invite -node <name> [-pools pool:linux] [-relays url1,url2] (requires MB_MASTER_KEY)"))
	}
	mk, err := crypto.ParseKeyHex(*masterHex)
	if err != nil {
		fatal(err)
	}
	queues := map[string]string{}
	dk, err := crypto.DeriveQueueKey(mk, n)
	if err != nil {
		fatal(err)
	}
	queues[n] = hex.EncodeToString(dk)
	if strings.TrimSpace(*pools) != "" {
		for _, p := range strings.Split(*pools, ",") {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			pk, err := crypto.DeriveQueueKey(mk, p)
			if err != nil {
				fatal(err)
			}
			queues[p] = hex.EncodeToString(pk)
		}
	}

	relayList := splitCSV(*relays)
	if strings.TrimSpace(*relayURL) != "" {
		relayList = splitCSV(*relayURL)
	}
	bundle := map[string]any{
		"relay_urls":    relayList,
		"ingress_token": strings.TrimSpace(*ingress),
		"node_name":     n,
		"queues":        queues,
		"concurrency":   8,
	}
	if len(relayList) > 0 {
		bundle["relay_url"] = relayList[0]
	}
	if strings.TrimSpace(*cwd) != "" {
		bundle["default_cwd"] = strings.TrimSpace(*cwd)
	}
	raw, err := json.Marshal(bundle)
	if err != nil {
		fatal(err)
	}
	tok := "mbjoin_" + base64.RawURLEncoding.EncodeToString(raw)
	fmt.Println(tok)
}

func cmdRoute(args []string) {
	fs := flag.NewFlagSet("route", flag.ExitOnError)
	reset := fs.Bool("reset", false, "Reset persisted failover state back to primary")
	_ = fs.Parse(args)

	sc := buildSmartClient("", "")
	if *reset {
		if err := sc.ResetState(); err != nil {
			fatal(err)
		}
		printJSON(map[string]any{"ok": true, "reset": true, "state": sc.LoadState()})
		return
	}
	printJSON(map[string]any{
		"ok":         true,
		"state_file": envOr("MB_STATE_FILE", client.DefaultStateFile()),
		"state":      sc.LoadState(),
	})
}

func cmdStatus(args []string) {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	relayURL := fs.String("relay", "", "Override relay URL (single endpoint)")
	token := fs.String("token", "", "Override MB_INGRESS_TOKEN")
	_ = fs.Parse(args)

	sc := buildSmartClient(*relayURL, *token)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	res, err := sc.Status(ctx)
	if err != nil {
		fatal(err)
	}
	out := map[string]any{
		"ok":     true,
		"route":  res.Route,
		"queues": res.Queues,
	}
	if len(res.Beacons) > 0 {
		out["beacons"] = res.Beacons
	}
	if res.Note != "" {
		out["note"] = res.Note
	}
	printJSON(out)
}

func cmdPing(args []string) {
	fs := flag.NewFlagSet("ping", flag.ExitOnError)
	to := fs.String("to", "home", "Target node or pool queue")
	keyHex := fs.String("key", "", "Optional explicit 64-hex queue key")
	relayURL := fs.String("relay", "", "Override relay URL (single endpoint)")
	token := fs.String("token", "", "Override MB_INGRESS_TOKEN")
	timeoutSec := fs.Int("timeout", 25, "Timeout seconds")
	_ = fs.Parse(args)

	key, err := resolveQueueKey(*to, *keyHex)
	if err != nil {
		fatal(err)
	}
	sc := buildSmartClient(*relayURL, *token)
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(*timeoutSec+10)*time.Second)
	defer cancel()

	reply, route, err := sc.RoundTrip(ctx, key, *to, defaultSenderID(), "ping", map[string]any{}, 60, time.Duration(*timeoutSec)*time.Second)
	if err != nil {
		fatal(err)
	}
	var pr protocol.PingResponse
	_ = json.Unmarshal(reply.Body, &pr)
	printJSON(map[string]any{
		"ok":        pr.OK,
		"route":     route,
		"rtt_ms":    time.Since(start).Milliseconds(),
		"responded": pr,
	})
}

func cmdExec(args []string) {
	fs := flag.NewFlagSet("exec", flag.ExitOnError)
	to := fs.String("to", "home", "Target node or pool queue (e.g. home, work, ii, pool:linux)")
	shell := fs.String("shell", "", "Shell override (git-bash, powershell, wsl, bash)")
	cwd := fs.String("cwd", "", "Working directory on target node")
	timeoutSec := fs.Int("timeout", 90, "Command execution timeout seconds (5..600)")
	weight := fs.String("weight", "normal", "Task resource weight: light (fast-lane), normal, or heavy")
	ttlSec := fs.Int("ttl", 120, "Queue message TTL seconds (allow offline queueing)")
	useStdin := fs.Bool("stdin", false, "Read command/script from stdin")
	scriptFile := fs.String("f", "", "Read command/script from local file")
	asJSON := fs.Bool("json", false, "Print raw JSON response")
	keyHex := fs.String("key", "", "Optional explicit 64-hex queue key")
	relayURL := fs.String("relay", "", "Override relay URL (single endpoint)")
	token := fs.String("token", "", "Override MB_INGRESS_TOKEN")
	_ = fs.Parse(args)

	var cmdStr string
	if *useStdin || *scriptFile != "" {
		raw, err := readInputBytes(*useStdin, *scriptFile)
		if err != nil {
			fatal(err)
		}
		cmdStr = strings.TrimSpace(strings.TrimPrefix(string(raw), "\uFEFF"))
	} else {
		cmdStr = strings.TrimSpace(strings.Join(fs.Args(), " "))
	}
	if cmdStr == "" {
		fatal(fmt.Errorf("missing command string (pass args, -stdin, or -f <script>)"))
	}
	key, err := resolveQueueKey(*to, *keyHex)
	if err != nil {
		fatal(err)
	}
	sc := buildSmartClient(*relayURL, *token)

	waitTotal := time.Duration(*timeoutSec+20) * time.Second
	if time.Duration(*ttlSec)*time.Second > waitTotal {
		waitTotal = time.Duration(*ttlSec+10) * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), waitTotal+10*time.Second)
	defer cancel()

	reqBody := protocol.ExecRequest{
		Cmd:     cmdStr,
		Shell:   *shell,
		Cwd:     *cwd,
		Timeout: *timeoutSec,
		Weight:  strings.TrimSpace(*weight),
	}
	reply, route, err := sc.RoundTrip(ctx, key, *to, defaultSenderID(), "exec", reqBody, *ttlSec, waitTotal)
	if err != nil {
		fatal(err)
	}

	var er protocol.ExecResponse
	if err := json.Unmarshal(reply.Body, &er); err != nil {
		fatal(fmt.Errorf("decode exec response: %w", err))
	}
	if *asJSON {
		printJSON(map[string]any{
			"route":    route,
			"response": er,
		})
		if !er.OK {
			os.Exit(1)
		}
		return
	}
	if er.Output != "" {
		fmt.Println(er.Output)
	}
	if er.Error != "" {
		fmt.Fprintln(os.Stderr, "ERROR:", er.Error)
	}
	if er.ExitCode != 0 {
		os.Exit(er.ExitCode)
	}
	if !er.OK {
		os.Exit(1)
	}
}

func parseStepFlag(spec string, idx int) protocol.BatchStep {
	spec = strings.TrimSpace(spec)
	if name, cmd, ok := strings.Cut(spec, "::"); ok {
		name = strings.TrimSpace(name)
		cmd = strings.TrimSpace(cmd)
		if name != "" && cmd != "" {
			return protocol.BatchStep{Name: name, Cmd: cmd}
		}
	}
	return protocol.BatchStep{
		Name: fmt.Sprintf("step-%d", idx+1),
		Cmd:  spec,
	}
}

func cmdBatch(args []string) {
	fs := flag.NewFlagSet("batch", flag.ExitOnError)
	to := fs.String("to", "home", "Target node or pool queue (e.g. home, work, ii, pool:linux)")
	shell := fs.String("shell", "", "Default shell for steps (git-bash, powershell, wsl, bash)")
	cwd := fs.String("cwd", "", "Default working directory for steps")
	stopOnError := fs.Bool("stop-on-error", false, "Stop executing remaining steps after first failure")
	timeoutSec := fs.Int("timeout", 180, "Overall batch timeout seconds (10..600)")
	weight := fs.String("weight", "normal", "Task resource weight: light (fast-lane), normal, or heavy")
	maxBytes := fs.Int("max-bytes", 16384, "Default per-step output cap in bytes (512..65536)")
	ttlSec := fs.Int("ttl", 180, "Queue message TTL seconds")
	useStdin := fs.Bool("stdin", false, "Read JSON BatchRequest or []BatchStep from stdin")
	specFile := fs.String("f", "", "Read JSON BatchRequest or []BatchStep from local file")
	asJSON := fs.Bool("json", false, "Print raw JSON response")
	keyHex := fs.String("key", "", "Optional explicit 64-hex queue key")
	relayURL := fs.String("relay", "", "Override relay URL (single endpoint)")
	token := fs.String("token", "", "Override MB_INGRESS_TOKEN")
	var stepFlags stringSliceFlag
	fs.Var(&stepFlags, "step", "Repeatable step command ('cmd' or 'name::cmd')")
	_ = fs.Parse(args)

	var reqBody protocol.BatchRequest
	if *useStdin || *specFile != "" {
		raw, err := readInputBytes(*useStdin, *specFile)
		if err != nil {
			fatal(err)
		}
		trimmed := bytes.TrimSpace(bytes.TrimPrefix(raw, []byte("\uFEFF")))
		if len(trimmed) == 0 {
			fatal(fmt.Errorf("empty batch JSON input"))
		}
		if trimmed[0] == '[' {
			if err := json.Unmarshal(trimmed, &reqBody.Steps); err != nil {
				fatal(fmt.Errorf("decode batch steps JSON array: %w", err))
			}
		} else {
			if err := json.Unmarshal(trimmed, &reqBody); err != nil {
				fatal(fmt.Errorf("decode batch request JSON: %w", err))
			}
		}
	}
	for i, s := range stepFlags {
		reqBody.Steps = append(reqBody.Steps, parseStepFlag(s, len(reqBody.Steps)+i))
	}
	if len(reqBody.Steps) == 0 {
		fatal(fmt.Errorf("missing batch steps (pass one or more -step, -stdin, or -f <json>)"))
	}
	if reqBody.Shell == "" {
		reqBody.Shell = *shell
	}
	if reqBody.Cwd == "" {
		reqBody.Cwd = *cwd
	}
	if *stopOnError {
		reqBody.StopOnError = true
	}
	if reqBody.Timeout == 0 {
		reqBody.Timeout = *timeoutSec
	}
	if reqBody.MaxBytes == 0 {
		reqBody.MaxBytes = *maxBytes
	}
	if reqBody.Weight == "" {
		reqBody.Weight = strings.TrimSpace(*weight)
	}

	key, err := resolveQueueKey(*to, *keyHex)
	if err != nil {
		fatal(err)
	}
	sc := buildSmartClient(*relayURL, *token)

	waitSec := reqBody.Timeout
	if waitSec <= 0 {
		waitSec = 180
	}
	waitTotal := time.Duration(waitSec+20) * time.Second
	if time.Duration(*ttlSec)*time.Second > waitTotal {
		waitTotal = time.Duration(*ttlSec+10) * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), waitTotal+5*time.Second)
	defer cancel()

	reply, _, err := sc.RoundTrip(ctx, key, *to, defaultSenderID(), "batch", reqBody, *ttlSec, waitTotal)
	if err != nil {
		fatal(err)
	}

	var br protocol.BatchResponse
	if err := json.Unmarshal(reply.Body, &br); err != nil {
		fatal(fmt.Errorf("decode batch response: %w", err))
	}
	if *asJSON {
		printJSON(br)
		if !br.OK {
			os.Exit(1)
		}
		return
	}

	if br.Error != "" {
		fmt.Fprintln(os.Stderr, "ERROR:", br.Error)
	}
	firstNonZero := 0
	total := len(reqBody.Steps)
	for _, r := range br.Results {
		truncNote := ""
		if r.Truncated {
			truncNote = ", truncated"
		}
		fmt.Printf("=== [%d/%d] %s (exit=%d, %dms%s) ===\n", r.Index+1, total, r.Name, r.ExitCode, r.DurationMs, truncNote)
		if r.Output != "" {
			fmt.Println(r.Output)
		}
		if r.Error != "" {
			fmt.Fprintln(os.Stderr, "ERROR:", r.Error)
		}
		if r.ExitCode != 0 && firstNonZero == 0 {
			firstNonZero = r.ExitCode
		}
	}
	if br.StoppedEarly {
		fmt.Fprintf(os.Stderr, "[batch stopped early after %d/%d steps]\n", len(br.Results), total)
	}
	if firstNonZero != 0 {
		os.Exit(firstNonZero)
	}
	if !br.OK {
		os.Exit(1)
	}
}

func cmdHTTP(args []string) {
	fs := flag.NewFlagSet("http", flag.ExitOnError)
	to := fs.String("to", "home", "Target node queue")
	service := fs.String("service", "", "Whitelisted local service name (e.g. app-api, metrics)")
	method := fs.String("method", "GET", "HTTP method")
	path := fs.String("path", "/", "Request path")
	body := fs.String("body", "", "Optional request body")
	timeoutSec := fs.Int("timeout", 45, "Timeout seconds")
	keyHex := fs.String("key", "", "Optional explicit 64-hex queue key")
	relayURL := fs.String("relay", "", "Override relay URL (single endpoint)")
	token := fs.String("token", "", "Override MB_INGRESS_TOKEN")
	_ = fs.Parse(args)

	if *service == "" {
		fatal(fmt.Errorf("missing -service"))
	}
	key, err := resolveQueueKey(*to, *keyHex)
	if err != nil {
		fatal(err)
	}
	sc := buildSmartClient(*relayURL, *token)
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(*timeoutSec+15)*time.Second)
	defer cancel()

	reqBody := protocol.HTTPLocalRequest{
		Service: *service,
		Method:  *method,
		Path:    *path,
		Body:    *body,
		Timeout: *timeoutSec,
	}
	reply, _, err := sc.RoundTrip(ctx, key, *to, defaultSenderID(), "http_local", reqBody, 90, time.Duration(*timeoutSec+10)*time.Second)
	if err != nil {
		fatal(err)
	}
	var hr protocol.HTTPLocalResponse
	if err := json.Unmarshal(reply.Body, &hr); err != nil {
		fatal(err)
	}
	printJSON(hr)
	if !hr.OK {
		os.Exit(1)
	}
}

func cmdVersion() {
	fmt.Printf("mb %s\n", version.String())
}

func cmdSelfUpdate(args []string) {
	fs := flag.NewFlagSet("self-update", flag.ExitOnError)
	tag := fs.String("tag", "", "Release tag to install (default: latest)")
	repo := fs.String("repo", "", "GitHub repository owner/repo (default: nieyuanhong/mb)")
	token := fs.String("token", "", "Optional GitHub token (defaults to MB_GH_TOKEN / GH_TOKEN / gh auth token)")
	force := fs.Bool("force", false, "Update even if already on target tag")
	dryRun := fs.Bool("dry-run", false, "Check release metadata only without downloading")
	_ = fs.Parse(args)

	exePath, err := os.Executable()
	if err != nil {
		fatal(fmt.Errorf("resolve executable path: %w", err))
	}
	if resolved, err := filepath.EvalSymlinks(exePath); err == nil {
		exePath = resolved
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	res, err := updater.Apply(ctx, updater.Options{
		Repo:           *repo,
		Tag:            *tag,
		AssetName:      updater.ExpectedAssetName("mb"),
		TargetPath:     exePath,
		CurrentVersion: version.Version,
		Token:          *token,
		Force:          *force,
		DryRun:         *dryRun,
		VerifyFn: func(newBin string) error {
			vctx, vcancel := context.WithTimeout(ctx, 5*time.Second)
			defer vcancel()
			out, err := exec.CommandContext(vctx, newBin, "version").CombinedOutput()
			if err != nil || strings.TrimSpace(string(out)) == "" {
				return fmt.Errorf("new mb version check failed: %v (%s)", err, strings.TrimSpace(string(out)))
			}
			return nil
		},
	})
	if err != nil {
		fatal(err)
	}
	printJSON(res)
}

func cmdUpgrade(args []string) {
	fs := flag.NewFlagSet("upgrade", flag.ExitOnError)
	to := fs.String("to", "home", "Target node queue (e.g. home, work, ii)")
	tag := fs.String("tag", "", "Release tag to install (default: latest)")
	repo := fs.String("repo", "", "GitHub repository owner/repo (default: nieyuanhong/mb)")
	force := fs.Bool("force", false, "Force upgrade even if already on target tag")
	dryRun := fs.Bool("dry-run", false, "Check release metadata only without downloading")
	noCLI := fs.Bool("no-cli", false, "Skip updating companion mb CLI binary on target node")
	timeoutSec := fs.Int("timeout", 240, "Upgrade round-trip timeout seconds")
	verifyAfter := fs.Bool("verify", true, "After restart, ping target node to confirm it came back online")
	keyHex := fs.String("key", "", "Optional explicit 64-hex queue key")
	relayURL := fs.String("relay", "", "Override relay URL (single endpoint)")
	token := fs.String("token", "", "Override MB_INGRESS_TOKEN")
	_ = fs.Parse(args)

	key, err := resolveQueueKey(*to, *keyHex)
	if err != nil {
		fatal(err)
	}
	sc := buildSmartClient(*relayURL, *token)
	waitTotal := time.Duration(*timeoutSec) * time.Second
	ctx, cancel := context.WithTimeout(context.Background(), waitTotal+15*time.Second)
	defer cancel()

	reqBody := protocol.UpgradeRequest{
		Repo:       *repo,
		Tag:        *tag,
		Force:      *force,
		DryRun:     *dryRun,
		IncludeCLI: !*noCLI,
	}
	reply, route, err := sc.RoundTrip(ctx, key, *to, defaultSenderID(), "upgrade", reqBody, *timeoutSec, waitTotal)
	if err != nil {
		fatal(err)
	}
	var ur protocol.UpgradeResponse
	if err := json.Unmarshal(reply.Body, &ur); err != nil {
		fatal(fmt.Errorf("decode upgrade response: %w", err))
	}

	out := map[string]any{
		"route":    route,
		"response": ur,
	}

	if ur.OK && ur.Restarting && *verifyAfter {
		time.Sleep(4 * time.Second)
		pctx, pcancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer pcancel()
		if pReply, _, pErr := sc.RoundTrip(pctx, key, *to, defaultSenderID(), "ping", map[string]any{}, 30, 15*time.Second); pErr == nil {
			var pr protocol.PingResponse
			_ = json.Unmarshal(pReply.Body, &pr)
			out["post_restart_ping"] = pr
		} else {
			out["post_restart_ping_error"] = pErr.Error()
		}
	}

	printJSON(out)
	if !ur.OK {
		os.Exit(1)
	}
}

func printJSON(v any) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "ERROR:", err)
	os.Exit(1)
}
