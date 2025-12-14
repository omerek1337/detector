#!/usr/bin/env bash
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "run as root" >&2
  exit 1
fi

PCAP_DIR=${PCAP_DIR:-pcaps}
mkdir -p "$PCAP_DIR"

NS_CLIENT=ns_client
NS_R1=ns_r1
NS_R2=ns_r2
NS_INET=ns_inet
NS_VPN=ns_vpn

tcpdump_netns() {
  local ns=$1
  local file=$2
  ip netns exec "$ns" sh -c "timeout 20 tcpdump -i any -w $file -nn ip" >/dev/null 2>&1 &
  echo $!
}

baseline() {
  echo "[baseline] capturing at $PCAP_DIR/baseline.pcap"
  local pid
  pid=$(tcpdump_netns "$NS_R2" "$PCAP_DIR/baseline.pcap")
  sleep 1
  ip netns exec "$NS_CLIENT" curl -s -o /tmp/resp_baseline http://10.30.0.2:8080/ || true
  sleep 1
  kill "$pid" || true
  wait "$pid" 2>/dev/null || true
}

openvpn_udp() {
  if ! command -v openvpn >/dev/null 2>&1; then
    echo "[openvpn] openvpn not found, skipping"
    return
  fi
  echo "[openvpn] setting up static-key tunnel"
  local key=/tmp/ovpn_static.key
  openvpn --genkey --secret "$key"
  ip netns exec "$NS_VPN" sh -c "nohup openvpn --dev tun --ifconfig 10.200.0.1 10.200.0.2 --secret $key --proto udp --port 1194 --local 10.40.0.2 --daemon --log /tmp/ovpn_server.log" 
  ip netns exec "$NS_CLIENT" sh -c "nohup openvpn --dev tun --ifconfig 10.200.0.2 10.200.0.1 --secret $key --proto udp --remote 10.40.0.2 --port 1194 --daemon --log /tmp/ovpn_client.log"
  sleep 5
  ip netns exec "$NS_CLIENT" ip route add 10.30.0.0/24 via 10.200.0.1 dev tun0 || true

  local pid
  pid=$(tcpdump_netns "$NS_R2" "$PCAP_DIR/openvpn_udp.pcap")
  sleep 1
  ip netns exec "$NS_CLIENT" curl -s -o /tmp/resp_vpn http://10.30.0.2:8080/ || true
  sleep 1
  kill "$pid" || true
  wait "$pid" 2>/dev/null || true
  ip netns exec "$NS_CLIENT" pkill openvpn || true
  ip netns exec "$NS_VPN" pkill openvpn || true
}

variations() {
  echo "[variations] applying netem + mtu + ttl tweaks"
  ip netns exec "$NS_R2" tc qdisc add dev veth_r2 root netem delay 80ms 20ms loss 2% reorder 10% || true
  ip netns exec "$NS_CLIENT" ip link set dev veth_c mtu 1200 || true
  ip netns exec "$NS_CLIENT" sysctl -w net.ipv4.ip_default_ttl=50 >/dev/null

  local pid
  pid=$(tcpdump_netns "$NS_R2" "$PCAP_DIR/variation.pcap")
  sleep 1
  ip netns exec "$NS_CLIENT" curl -s -o /tmp/resp_var http://10.30.0.2:8080/ || true
  sleep 1
  kill "$pid" || true
  wait "$pid" 2>/dev/null || true

  ip netns exec "$NS_R2" tc qdisc del dev veth_r2 root netem || true
  ip netns exec "$NS_CLIENT" ip link set dev veth_c mtu 1500 || true
  ip netns exec "$NS_CLIENT" sysctl -w net.ipv4.ip_default_ttl=64 >/dev/null
}

echo "Running scenarios..."
baseline
openvpn_udp
variations
echo "Scenarios complete. PCAPs in $PCAP_DIR"
