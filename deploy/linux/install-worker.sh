#!/usr/bin/env bash
# Install mb-worker (pure outbound E2EE mailbox worker) on Linux (systemd).
set -euo pipefail

BIN_SRC="${1:-./mb-worker-linux-amd64}"
CFG_PATH="${2:-$HOME/.secrets/mb-worker.json}"
INSTALL_BIN="${HOME}/.local/bin/mb-worker"

mkdir -p "$(dirname "$INSTALL_BIN")" "$(dirname "$CFG_PATH")"
install -m 0755 "$BIN_SRC" "$INSTALL_BIN"

if [ ! -f "$CFG_PATH" ]; then
  echo "ERROR: create $CFG_PATH first (see mailbox/README.md)" >&2
  exit 1
fi
chmod 600 "$CFG_PATH"

UNIT_DIR="${HOME}/.config/systemd/user"
mkdir -p "$UNIT_DIR"
cat > "${UNIT_DIR}/mb-worker.service" <<EOF
[Unit]
Description=Blind Mailbox E2EE Worker (outbound only)
After=network-online.target

[Service]
Type=simple
ExecStart=${INSTALL_BIN} -config ${CFG_PATH}
Restart=always
RestartSec=3

[Install]
WantedBy=default.target
EOF

systemctl --user daemon-reload
systemctl --user enable --now mb-worker.service
systemctl --user status --no-pager mb-worker.service
