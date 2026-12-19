# mb — Zero-Trust E2EE Blind Mailbox

**Zero-dependency, Zero-Trust End-to-End Encrypted (E2EE) Blind Mailbox** for cross-device remote execution, structured batching, and local HTTP proxying — across Linux, Windows, and cloud sandboxes, with **zero inbound ports** and **zero SSH exposure**.

## Why `mb`?

- **Pure Go 1.24 stdlib (`go.mod` has zero external dependencies)**: Single static binaries (`~6 MB`) for Linux and Windows (`CGO_ENABLED=0`).
- **True Blind Relay**: All payloads are encrypted end-to-end with **AES-256-GCM** + **HKDF-SHA256** per-queue keys + ephemeral reply keys. The relay holds **zero** E2EE keys.
- **Zero Inbound Ports**: Workers only make outbound HTTPS long-polls. Put `mb-relay` behind a **Cloudflare Named Tunnel** on your own domain (e.g. `https://mb.example.com`) and every device can reach every other device from anywhere.
- **Multi-Route Failover**: Supports ordered `primary → secondary` relays with sticky failover, automatic recovery probing, and optional encrypted GitHub Issue Tier-3 fallback (`mb-bus`).
- **Built for AI Agents & Automation**:
  - `mb ping -to <node>`: reports OS, hostname, `default_shell`, `default_cwd`, and running `version`.
  - `mb exec -stdin` / `-f <script>`: avoids shell quote-escaping headaches.
  - `mb batch`: multiple steps in one RTT with per-step exit codes, output quotas, and optional `-stop-on-error`.
  - `mb put` / `mb get`: atomic E2EE file upload & download (gzip + 192 KiB chunking + SHA-256 verification, up to 4 MiB, with worker-side path guards and optional `file_allowed_roots`).
  - `mb preset`: SHA-256-locked local allowlisted script runner (`approve` / `list` / `run` / `log`) with direct argv execution, `args_regex` validation, non-blocking locks, hard timeouts, and full log capture.
  - `mb test`: decoupled temporary test channel (`bind` / `wait` / `status` / `cancel`) — drop scripts into `tests/rightnow/`, reconcile by SHA-256, and read `.reports/<job_id>.json` without naming devices.
  - **Tiered Concurrency & Real-Time Resource Guard**: default `concurrency` raised to `8`, fast-lane (`-weight light` + `ping`/`test_status`/`test_cancel`) bypasses heavy slots, and real-time host memory watermarks (`max_mem_pct`, `min_avail_mem_mb`) protect workers from overload.
- **Safe Self-Update with Automatic Rollback**: `mb self-update` and `mb upgrade -to <node>` verify `SHA256SUMS.txt`, run pre-swap `-self-test -probe`, and keep/restore the previous binary if anything fails.

## Quick Start

### 1. Generate Keys (Once, on a Trusted Machine)

```bash
mb keygen
```

This outputs a fresh `MB_MASTER_KEY` (keep private, never put on relays or workers) and `MB_INGRESS_TOKEN` (anti-flood token shared with your relay).

### 2. Run a Blind Relay (with Your Own Cloudflare Domain)

Run `mb-relay` on any small VPS, home server, or container (see `deploy/docker/` and `deploy/windows/`):

```bash
mb-relay -listen 127.0.0.1:18792 -token "$MB_INGRESS_TOKEN"
```

Bind a **Cloudflare Named Tunnel** (e.g. `https://mb.example.com`) to `http://127.0.0.1:18792` so your relay has a permanent HTTPS endpoint without opening any firewall port. You can seamlessly switch domains later by adding the new URL to `relay_urls` / `MB_PRIMARY_URLS` first and retiring the old one after nodes connect.

### 3. Join Devices (One-Step Invite, Zero Master Key on Workers)

Generate a scoped invite token containing **only** that device's derived queue key(s):

```bash
mb invite -node devbox -pools pool:linux -relays "https://mb.example.com"
```

On the target machine, run `deploy/join.sh` (Linux) or `deploy/join.ps1` (Windows), or create `~/.secrets/mb-worker.json`:

```json
{
  "relay_urls": ["https://mb.example.com"],
  "ingress_token": "<MB_INGRESS_TOKEN>",
  "node_name": "devbox",
  "queues": {
    "devbox": "<derived-64-hex-key>",
    "pool:linux": "<derived-64-hex-pool-key>"
  },
  "default_shell": "bash",
  "default_cwd": "/workspace",
  "local_http_allowlist": {
    "app-api": "http://127.0.0.1:8080"
  }
}
```

### 4. Use `mb` from Any Client / Sandbox

Configure `~/.secrets/mailbox.env` (`chmod 600`):

```env
MB_PRIMARY_URLS=https://mb.example.com
MB_INGRESS_TOKEN=<MB_INGRESS_TOKEN>
MB_MASTER_KEY=<MB_MASTER_KEY>
```

Run commands across your fleet:

```bash
mb status
mb ping -to devbox

# Execute commands (or pass multi-line scripts via -stdin / -f)
mb exec -to devbox "git status -sb"
mb exec -to devbox -stdin << 'EOF'
uname -a
uptime
EOF

# Structured batch execution in a single round-trip
mb batch -to devbox -stop-on-error \
  -step "status::git status -sb" \
  -step "test::go test ./..."

# Atomic E2EE file upload / download (works over existing 512 KiB relays)
mb put -to devbox -mkdir ./patch.diff /workspace/project/patch.diff
mb get -to devbox /workspace/project/test.log - > ./test.log

# Proxy to a whitelisted local HTTP service on the node
mb http -to devbox -service app-api -path /health

# Self-update CLI or remotely upgrade a worker (SHA256 + -self-test -probe + rollback)
mb version
mb self-update
mb upgrade -to devbox
```

## `mb put` / `mb get` Path Resolution

In `internal/worker/file.go` (`resolveAndValidateFilePath`), remote paths are resolved strictly as follows:

- **No `~` expansion**: Paths starting with `~` are **not** expanded to the home directory and are treated as relative paths.
- **Absolute paths**: Used directly (subject to the denied-path policy, symlink resolution via `EvalSymlinks`, and optional `file_allowed_roots`).
- **Relative paths**: Joined against the first non-empty base directory in order:
  1. Request `-cwd`
  2. Worker config `default_cwd` (`mb-worker.json`; `/workspace` is only a README example, not hardcoded)
  3. Worker process `os.Getwd()` (e.g. systemd `WorkingDirectory`)

**Recommendation**: Always pass explicit absolute paths (or an explicit `-cwd` with a relative path) to `mb put` / `mb get`.

## Preset Runner (`mb preset`)

`mb preset` executes pre-approved, SHA-256-locked local scripts via direct argv `exec` (no shell interpolation), keeping sensitive or repetitive operations allowlisted on-host.

### Config Isolation (`presets.toml`)

Config directory resolution precedence:
1. `--config-dir <dir>` flag
2. `MB_CONFIG_DIR` environment variable
3. Binary-name default: `~/.config/mb-next/` when invoked as `mb-next` (for side-by-side testing), otherwise `~/.config/mb/`.

Each entry in `presets.toml` is stored under `[presets.<name>]` and written atomically (`0600`):
- `name`: preset identifier (`[a-zA-Z0-9._-]`, 1–64 chars)
- `script`: absolute path to executable script
- `sha256`: lowercase hex SHA-256 digest locked at approval time
- `cwd`: working directory (defaults to the script's parent directory)
- `timeout_sec`: hard timeout in seconds (default `60`, range `1`–`3600`)
- `args_regex`: optional regex that every `--arg` value must match (if omitted, passing any arg is rejected)
- `enabled`: boolean (default `true`)

### Subcommands

```bash
# Approve a script and lock its SHA-256
mb preset approve git-status /abs/path/to/git-status.sh --cwd /abs/repo --timeout 30
mb preset approve cargo-test /abs/path/to/cargo-test.sh --timeout 300 --args-regex '^[a-zA-Z0-9_:-]+$'

# List approved presets
mb preset list

# Run a preset (verifies enabled, sha256, args_regex; acquires non-blocking per-preset lock;
# enforces timeout_sec hard kill; writes full stdout+stderr to logs/<job_id>.log; returns tail 30 lines)
mb preset run git-status
mb preset run cargo-test --arg core::unit_1

# Read full or trailing log for a job
mb preset log <job_id>
mb preset log <job_id> --tail 50

# Side-by-side isolated test using mb-next binary
MB_CONFIG_DIR=~/.config/mb-next mb-next preset list
```

Machine-readable error codes returned on failure: `not_found`, `disabled`, `sha256_mismatch`, `invalid_arg`, `busy`, `timeout`, `exec_failed`, `invalid_input`.

## 3-Tier Remote Execution Pattern

1. **Tier 1 — Allowlisted Presets (`mb preset`)**: Preferred for sensitive, stateful, or high-frequency operations (builds, tests, fast-forward pulls, restarts). Scripts live on-host, are SHA-256-locked via `presets.toml`, accept only regex-validated `--arg` values, hold a non-blocking lock, and enforce hard timeouts (`1`–`3600s`).
2. **Tier 2 — Short Read-Only `mb exec` / `mb batch`**: Lightweight inspections, status checks, and diagnostics within the 64 KiB output cap.
3. **No Zero-Approval Auto-Exec**: Never automatically execute arbitrary scripts pushed over `mb put` without explicit human approval (`mb preset approve` locks the script's exact SHA-256).

## Decoupled Test Channel & Resource Guard (`mb test`)

For short-lived, high-frequency verification scripts, `mb` provides a producer–consumer test channel plus tiered concurrency & host memory guards:

- **Producer (LLM / developer)** only writes scripts into `tests/rightnow/` (`.py`, `.ps1`, `.cmd`, `.sh`) and runs `mb test wait` / `mb test status` / `mb test cancel <job_id>` without specifying target nodes.
- **One-time project binding**: `mb test bind -pool <queue>` writes `.mb-test-binding.json`.
- **Opt-in consumer security**: `worker.json` defaults `"enable_test_consumer": false` (physically rejects `test_run` with `403`); enable `"enable_test_consumer": true` on isolated sandbox nodes (or on other nodes when explicitly requested).
- **Tiered concurrency**: default `concurrency` is `8`; `-weight light` and control-plane commands (`ping`, `test_status`, `test_cancel`) use a fast-lane that never blocks on heavy builds; `normal`/`heavy` tasks check real-time host memory (`max_mem_pct`, `min_avail_mem_mb`).

See the full architecture guide, `worker.json` reference, GitHub 15s fallback comparison, and copy-pasteable LLM usage examples in **[docs/TEST-CHANNEL-GUIDE.md](./docs/TEST-CHANNEL-GUIDE.md)**.

## Building from Source

```bash
go test -v -count=1 ./...
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o dist/mb ./cmd/mb
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o dist/mb-worker ./cmd/mb-worker
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o dist/mb-relay ./cmd/mb-relay
```

Pushing a `v*` tag triggers `.github/workflows/release.yml` to run all tests, cross-compile Linux/Windows binaries, generate `SHA256SUMS.txt`, and publish a GitHub Release automatically.

## License

[MIT](./LICENSE)
