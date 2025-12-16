#!/usr/bin/env bash
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "run as root" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# Ensure we start from a clean slate to avoid "File exists" errors
bash "$SCRIPT_DIR/lab_down.sh" >/dev/null 2>&1 || true
for link in veth_c veth_r1c veth_r1 veth_r2 veth_r2i veth_inet veth_r2v veth_vpn; do
  ip link del "$link" 2>/dev/null || true
done

NS_CLIENT=ns_client
NS_R1=ns_r1
NS_R2=ns_r2
NS_INET=ns_inet
NS_VPN=ns_vpn

create_ns() {
  local ns=$1
  ip netns add "$ns" 2>/dev/null || true
}

create_ns "$NS_CLIENT"
create_ns "$NS_R1"
create_ns "$NS_R2"
create_ns "$NS_INET"
create_ns "$NS_VPN"

safe_del_link() {
  local name=$1
  ip link del "$name" 2>/dev/null || true
  # also try inside namespaces in case link was left there
  for ns in "$NS_CLIENT" "$NS_R1" "$NS_R2" "$NS_INET" "$NS_VPN"; do
    ip -n "$ns" link del "$name" 2>/dev/null || true
  done
}

# ensure stale links are gone before creating new pairs
for l in veth_c veth_r1c veth_r1 veth_r2 veth_r2i veth_inet veth_r2v veth_vpn; do
  safe_del_link "$l"
done

ensure_route() {
  local ns=$1
  shift
  ip -n "$ns" route replace "$@"
}

create_pair() {
  local a=$1 b=$2 nsa=$3 nsb=$4
  safe_del_link "$a"
  safe_del_link "$b"
  if ! ip link add "$a" type veth peer name "$b"; then
    # retry once after aggressive delete
    safe_del_link "$a"; safe_del_link "$b"
    ip link add "$a" type veth peer name "$b"
  fi
  ip link set "$a" netns "$nsa"
  ip link set "$b" netns "$nsb"
}

# veth pairs
create_pair veth_c veth_r1c "$NS_CLIENT" "$NS_R1"
create_pair veth_r1 veth_r2 "$NS_R1" "$NS_R2"
create_pair veth_r2i veth_inet "$NS_R2" "$NS_INET"
create_pair veth_r2v veth_vpn "$NS_R2" "$NS_VPN"

# addresses
ip -n "$NS_CLIENT" addr add 10.10.0.2/24 dev veth_c
ip -n "$NS_R1" addr add 10.10.0.1/24 dev veth_r1c
ip -n "$NS_R1" addr add 10.20.0.1/24 dev veth_r1
ip -n "$NS_R2" addr add 10.20.0.2/24 dev veth_r2
ip -n "$NS_R2" addr add 10.30.0.1/24 dev veth_r2i
ip -n "$NS_INET" addr add 10.30.0.2/24 dev veth_inet
ip -n "$NS_R2" addr add 10.40.0.1/24 dev veth_r2v
ip -n "$NS_VPN" addr add 10.40.0.2/24 dev veth_vpn

# links up
for ns in "$NS_CLIENT" "$NS_R1" "$NS_R2" "$NS_INET" "$NS_VPN"; do
  ip -n "$ns" link set lo up
done
ip -n "$NS_CLIENT" link set veth_c up
ip -n "$NS_R1" link set veth_r1c up
ip -n "$NS_R1" link set veth_r1 up
ip -n "$NS_R2" link set veth_r2 up
ip -n "$NS_R2" link set veth_r2i up
ip -n "$NS_INET" link set veth_inet up
ip -n "$NS_R2" link set veth_r2v up
ip -n "$NS_VPN" link set veth_vpn up

# routes (connected /24s already have kernel routes; use replace to stay idempotent)
ensure_route "$NS_CLIENT" default via 10.10.0.1
ensure_route "$NS_R1" default via 10.20.0.2
ensure_route "$NS_R2" 10.10.0.0/24 via 10.20.0.1 dev veth_r2
ensure_route "$NS_R2" default via 10.30.0.2
ensure_route "$NS_INET" default via 10.30.0.1
ensure_route "$NS_VPN" default via 10.40.0.1
ensure_route "$NS_VPN" 10.10.0.0/24 via 10.40.0.1 dev veth_vpn

sysctl -w net.ipv4.ip_forward=1 >/dev/null
ip netns exec "$NS_R1" sysctl -w net.ipv4.ip_forward=1 >/dev/null
ip netns exec "$NS_R2" sysctl -w net.ipv4.ip_forward=1 >/dev/null
ip netns exec "$NS_VPN" sysctl -w net.ipv4.ip_forward=1 >/dev/null
# disable rp_filter to avoid asymmetric drops
sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null
ip netns exec "$NS_R1" sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null
ip netns exec "$NS_R2" sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null
ip netns exec "$NS_VPN" sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null

# start simple http server in inet
if command -v python3 >/dev/null 2>&1; then
  ip netns exec "$NS_INET" sh -c "nohup python3 -m http.server 8080 >/tmp/inet_http.log 2>&1 &"
else
  echo "[warn] python3 not found, skipping http server in $NS_INET"
fi
echo "lab up. client -> r1(sensor) -> r2 -> inet/vpn"
echo "[debug] ns_r2 routes:"
ip netns exec "$NS_R2" ip r
echo "[debug] ns_vpn routes:"
ip netns exec "$NS_VPN" ip r
