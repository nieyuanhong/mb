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
- **Safe Self-Update with Automatic Rollback**: `# Atomic E2EE file upload / download (works over existing 512 KiB relays)
mb put -to devbox -mkdir ./patch.diff /workspace/project/patch.diff
mb get -to devbox /workspace/project/test.log - > ./test.log

mb self-update` and `mb upgrade -to <node>` verify `SHA256SUMS.txt`, run pre-swap `-self-test -probe`, and keep/restore the previous binary if anything fails.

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

# Proxy to a whitelisted local HTTP service on the node
mb http -to devbox -service app-api -path /health

# Self-update CLI or remotely upgrade a worker (SHA256 + -self-test -probe + rollback)
mb version
mb self-update
mb upgrade -to devbox
```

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
