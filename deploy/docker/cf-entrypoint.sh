#!/bin/sh
set -eu

CF_PROXY_ADDR="${CF_PROXY_ADDR:-172.18.0.1:7890}"
CF_PROXY_PORTS="${CF_PROXY_PORTS:-443}"
CF_ORIGIN_URL="${CF_ORIGIN_URL:-http://172.18.0.1:18792}"
CF_PROTOCOL="${CF_PROTOCOL:-auto}"
CF_UID=65532

if [ -n "${CF_PROXY_ADDR}" ]; then
  /usr/local/bin/mb-tproxy -listen 127.0.0.1:12345 -proxy "${CF_PROXY_ADDR}" &
  sleep 0.2

  iptables -t nat -N MB_TPROXY 2>/dev/null || iptables -t nat -F MB_TPROXY
  iptables -t nat -A MB_TPROXY -d 127.0.0.0/8 -j RETURN
  iptables -t nat -A MB_TPROXY -d 10.0.0.0/8 -j RETURN
  iptables -t nat -A MB_TPROXY -d 172.16.0.0/12 -j RETURN
  iptables -t nat -A MB_TPROXY -d 192.168.0.0/16 -j RETURN
  iptables -t nat -A MB_TPROXY -d 100.64.0.0/10 -j RETURN

  OLD_IFS="$IFS"
  IFS=','
  for p in ${CF_PROXY_PORTS}; do
    p="$(echo "$p" | tr -d '[:space:]')"
    [ -n "$p" ] && iptables -t nat -A MB_TPROXY -p tcp --dport "$p" -j REDIRECT --to-ports 12345
  done
  IFS="$OLD_IFS"

  iptables -t nat -D OUTPUT -m owner --uid-owner "${CF_UID}" -p tcp -j MB_TPROXY 2>/dev/null || true
  iptables -t nat -A OUTPUT -m owner --uid-owner "${CF_UID}" -p tcp -j MB_TPROXY
  echo "[cf-entrypoint] transparent proxy active: uid=${CF_UID} ports=${CF_PROXY_PORTS} -> ${CF_PROXY_ADDR}"
fi

if [ -n "${CF_TUNNEL_TOKEN:-}" ]; then
  exec su-exec "${CF_UID}:${CF_UID}" /usr/local/bin/cloudflared tunnel \
    --no-autoupdate \
    --protocol "${CF_PROTOCOL}" \
    --metrics 0.0.0.0:20241 \
    run --token "${CF_TUNNEL_TOKEN}"
fi

exec su-exec "${CF_UID}:${CF_UID}" /usr/local/bin/cloudflared tunnel \
  --no-autoupdate \
  --protocol "${CF_PROTOCOL}" \
  --metrics 0.0.0.0:20241 \
  --url "${CF_ORIGIN_URL}"
