# Security Policy

## Threat Model

`mb` (Zero-Trust E2EE Blind Mailbox) uses a **Zero-Trust Blind Relay** architecture:

- **End-to-End Encryption (AEAD)**: Every command and reply is encrypted client-side with **AES-256-GCM**, with the target queue name bound as AEAD Associated Data (AAD) and ephemeral per-request reply keys.
- **Zero-Key Relay**: `mb-relay` never holds `MB_MASTER_KEY` or any per-queue key. Even a compromised relay (or third-party tunnel) only sees opaque ciphertext envelopes, target queue names, and TTLs.
- **Per-Node Key Isolation**: Queue keys are derived from `MB_MASTER_KEY` via HKDF-SHA256 (`mb derive` / `mb invite`). A worker node only holds its own derived queue key(s), never `MB_MASTER_KEY`.
- **Replay Protection**: Every decrypted message carries a unique random ID, timestamp, and expiration enforced by an in-memory replay guard.

## Operator Responsibilities

1. **Protect `MB_MASTER_KEY`**: Anyone holding `MB_MASTER_KEY` (or a node's derived queue key) can submit encrypted `exec` / `batch` / `upgrade` tasks to that node. Store keys outside Git repositories with `0600` permissions.
2. **Use `allowed_from` & `local_http_allowlist`**: Restrict sender IDs and local HTTP proxy targets in `mb-worker.json` on sensitive machines.
3. **Protect Your Relay Ingress**: Always configure a strong random `MB_INGRESS_TOKEN` and (when using a custom domain on Cloudflare) restrict WAF rules to `/health` and `/v1/*`.
4. **Verify Releases**: `mb self-update` and `mb upgrade` enforce `SHA256SUMS.txt` verification and pre-swap smoke tests (`-self-test -probe`), preserving the previous binary on any verification failure.

## Reporting a Vulnerability

Please report security issues privately via GitHub Security Advisories rather than opening a public issue.
