#!/bin/sh
set -eu

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
  echo "usage: log-tail.sh <log_file> [lines<=200]" >&2
  exit 2
fi

log_file="$1"
lines="${2:-30}"

case "$log_file" in
  ""|-*)
    echo "error: invalid log file path: $log_file" >&2
    exit 2
    ;;
esac

case "$lines" in
  ''|*[!0-9]*)
    echo "error: lines must be a positive integer (1..200): $lines" >&2
    exit 2
    ;;
esac

if [ "$lines" -lt 1 ] || [ "$lines" -gt 200 ]; then
  echo "error: lines out of range (1..200): $lines" >&2
  exit 2
fi

if [ -L "$log_file" ]; then
  echo "error: symlinks are not allowed: $log_file" >&2
  exit 2
fi

if [ ! -f "$log_file" ]; then
  echo "error: regular file required: $log_file" >&2
  exit 2
fi

if command -v realpath >/dev/null 2>&1; then
  resolved="$(realpath "$log_file")"
elif command -v readlink >/dev/null 2>&1; then
  resolved="$(readlink -f "$log_file")"
else
  resolved="$log_file"
fi

lower="$(printf '%s' "$resolved" | tr '[:upper:]' '[:lower:]')"
case "$lower" in
  /etc/*|*/.secrets/*|*/.secrets|*/.ssh/*|*/.ssh|*/.gnupg/*|*/.gnupg|*/.aws/*|*/.aws|*/.config/gh/*|*/.config/gh|*/mailbox.env|*/mb-worker.json|*/mb-client.json|*/hosts.yml|*/.env|*/.env.*|*/id_rsa*|*/id_ed25519*)
    echo "error: path blocked by sensitive-file policy: $log_file" >&2
    exit 2
    ;;
esac

exec tail -n "$lines" -- "$resolved"
