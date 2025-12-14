#!/usr/bin/env bash
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "run as root" >&2
  exit 1
fi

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

# veth pairs
ip link add veth_c type veth peer name veth_r1c
ip link set veth_c netns "$NS_CLIENT"
ip link set veth_r1c netns "$NS_R1"

ip link add veth_r1 type veth peer name veth_r2
ip link set veth_r1 netns "$NS_R1"
ip link set veth_r2 netns "$NS_R2"

ip link add veth_r2i type veth peer name veth_inet
ip link set veth_r2i netns "$NS_R2"
ip link set veth_inet netns "$NS_INET"

ip link add veth_r2v type veth peer name veth_vpn
ip link set veth_r2v netns "$NS_R2"
ip link set veth_vpn netns "$NS_VPN"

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

# routes
ip -n "$NS_CLIENT" route add default via 10.10.0.1
ip -n "$NS_R1" route add default via 10.20.0.2
ip -n "$NS_R2" route add 10.30.0.0/24 dev veth_r2i
ip -n "$NS_R2" route add 10.40.0.0/24 dev veth_r2v
ip -n "$NS_R2" route add default via 10.30.0.2
ip -n "$NS_INET" route add default via 10.30.0.1
ip -n "$NS_VPN" route add default via 10.40.0.1

sysctl -w net.ipv4.ip_forward=1 >/dev/null
ip netns exec "$NS_R1" sysctl -w net.ipv4.ip_forward=1 >/dev/null
ip netns exec "$NS_R2" sysctl -w net.ipv4.ip_forward=1 >/dev/null
ip netns exec "$NS_VPN" sysctl -w net.ipv4.ip_forward=1 >/dev/null

# start simple http server in inet
ip netns exec "$NS_INET" sh -c "nohup python3 -m http.server 8080 >/tmp/inet_http.log 2>&1 &"
echo "lab up. client -> r1(sensor) -> r2 -> inet/vpn"
