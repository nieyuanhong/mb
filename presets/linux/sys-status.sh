#!/bin/sh
set -eu

if [ "$#" -ne 0 ]; then
  echo "usage: sys-status.sh (no arguments accepted)" >&2
  exit 2
fi

echo "host: $(hostname 2>/dev/null || uname -n)"
echo "uptime: $(uptime -p 2>/dev/null || uptime)"

if [ -r /proc/loadavg ]; then
  read -r l1 l2 l3 _ < /proc/loadavg
  echo "loadavg: $l1 $l2 $l3"
fi

echo "memory:"
if command -v free >/dev/null 2>&1; then
  free -h
elif [ -r /proc/meminfo ]; then
  grep -E '^(MemTotal|MemFree|MemAvailable|SwapTotal|SwapFree):' /proc/meminfo || true
else
  echo "  unavailable"
fi

echo "disk(/):"
df -h /
