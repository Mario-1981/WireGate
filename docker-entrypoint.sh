#!/bin/bash
set -euo pipefail

mkdir -p "${WIREGATE_DATA_DIR:-/app/data}" "${WG_CONFIG_DIR:-/etc/wireguard}"

# Aktiviere IPv4- und IPv6-Forwarding im Container-Namespace (falls privilegiert / NET_ADMIN)
sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
sysctl -w net.ipv6.conf.all.disable_ipv6=0 >/dev/null 2>&1 || true
sysctl -w net.ipv6.conf.all.forwarding=1 >/dev/null 2>&1 || true

# Falls /dev/net/tun fehlt (z. B. minimale Container-Runtimes), bei Bedarf anlegen
if [ ! -e /dev/net/tun ]; then
  mkdir -p /dev/net >/dev/null 2>&1 || true
  mknod /dev/net/tun c 10 200 >/dev/null 2>&1 || true
fi

exec "$@"
