#!/usr/bin/env bash
# One-step join script for any new Linux node (Debian/Ubuntu/Alpine).
# Usage:
#   bash join.sh <mbjoin_...> [optional_path_to_mb-worker-linux-amd64]
set -euo pipefail

INVITE="${1:-}"
LOCAL_BIN="${2:-}"
if [[ -z "$INVITE" || "$INVITE" != mbjoin_* ]]; then
  echo "Usage: bash join.sh mbjoin_<token> [local_mb_worker_binary]" >&2
  exit 2
fi

B64="${INVITE#mbjoin_}"
# Pad base64url -> standard base64
MOD=$(( ${#B64} % 4 ))
if [[ $MOD -eq 2 ]]; then B64="${B64}=="; elif [[ $MOD -eq 3 ]]; then B64="${B64}="; fi
JSON_CFG="$(printf '%s' "$B64" | tr '_-' '/+' | base64 -d)"

SECRETS_DIR="${HOME}/.secrets"
BIN_DIR="${HOME}/.local/bin"
CFG_PATH="${SECRETS_DIR}/mb-worker.json"
WORKER_BIN="${BIN_DIR}/mb-worker"
mkdir -p "$SECRETS_DIR" "$BIN_DIR"
chmod 700 "$SECRETS_DIR"

printf '%s\n' "$JSON_CFG" > "$CFG_PATH"
chmod 600 "$CFG_PATH"

if [[ -n "$LOCAL_BIN" && -f "$LOCAL_BIN" ]]; then
  install -m 0755 "$LOCAL_BIN" "$WORKER_BIN"
elif command -v gh >/dev/null 2>&1; then
  gh release download latest -R nieyuanhong/mb -p "mb-worker-linux-amd64" -O "$WORKER_BIN" --clobber
  chmod 0755 "$WORKER_BIN"
else
  echo "ERROR: provide path to mb-worker-linux-amd64 as arg 2 (or install/auth gh CLI)." >&2
  exit 1
fi

if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
  if [[ "$(id -u)" -eq 0 ]]; then
    cat > /etc/systemd/system/mb-worker.service <<EOF
[Unit]
Description=Blind Mailbox E2EE Worker
After=network-online.target

[Service]
Type=simple
ExecStart=${WORKER_BIN} -config ${CFG_PATH}
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable --now mb-worker.service
    systemctl is-active mb-worker.service
  else
    mkdir -p "${HOME}/.config/systemd/user"
    cat > "${HOME}/.config/systemd/user/mb-worker.service" <<EOF
[Unit]
Description=Blind Mailbox E2EE Worker
After=network-online.target

[Service]
Type=simple
ExecStart=${WORKER_BIN} -config ${CFG_PATH}
Restart=always
RestartSec=3

[Install]
WantedBy=default.target
EOF
    systemctl --user daemon-reload
    systemctl --user enable --now mb-worker.service
    systemctl --user is-active mb-worker.service
  fi
elif command -v rc-service >/dev/null 2>&1; then
  cat > /etc/init.d/mb-worker <<EOF
#!/sbin/openrc-run
name="mb-worker"
supervisor="supervise-daemon"
command="${WORKER_BIN}"
command_args="-config ${CFG_PATH}"
respawn_delay=3
respawn_max=0
depend() { need net; }
EOF
  chmod +x /etc/init.d/mb-worker
  rc-update add mb-worker default 2>/dev/null || true
  rc-service mb-worker restart
else
  nohup "$WORKER_BIN" -config "$CFG_PATH" >/tmp/mb-worker.log 2>&1 &
  echo "Started mb-worker in background (no systemd/OpenRC detected)."
fi
echo "Joined mailbox group successfully!"
