#!/usr/bin/env bash
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "run as root" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NS_CLIENT=${NS_CLIENT:-ns_client}
NS_VPN=${NS_VPN:-ns_vpn}
OVPN_DEV=${OVPN_DEV:-tun0}
DURATION=${DURATION:-40}         # seconds of tunneled traffic
BASELINE_REQ=${BASELINE_REQ:-12} # number of baseline curls
HTTP_URL=${HTTP_URL:-http://10.30.0.2:8080/}

ensure_lab_netns() {
  if ! ip netns list 2>/dev/null | grep -q "\<$NS_CLIENT\>"; then
    echo "[live-traffic] namespaces not found, running lab_up first"
    bash "$SCRIPT_DIR/lab_up.sh"
  fi
}

ensure_tun() {
  local ns=$1
  ip netns exec "$ns" sh -c 'if [ ! -e /dev/net/tun ]; then mkdir -p /dev/net && mknod /dev/net/tun c 10 200; fi'
}

wait_for_tun() {
  local ns=$1
  local timeout=${2:-20}
  local i=0
  while [ $i -lt "$timeout" ]; do
    if ip netns exec "$ns" ip link show "$OVPN_DEV" >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
    i=$((i+1))
  done
  return 1
}

traffic_loop() {
  local ns=$1
  local label=$2
  local count=$3
  for i in $(seq 1 "$count"); do
    ip netns exec "$ns" curl -s -o "/tmp/live_${label}_${i}" "$HTTP_URL" >/dev/null 2>&1 || true
    sleep 1
  done
}

run_baseline() {
  echo "[live-traffic] baseline curls ($BASELINE_REQ requests)"
  traffic_loop "$NS_CLIENT" baseline "$BASELINE_REQ"
}

run_openvpn_tunnel() {
  ensure_tun "$NS_CLIENT"
  ensure_tun "$NS_VPN"
  local pki_dir
  pki_dir=$(mktemp -d /tmp/ovpn_pki_live.XXXXXX)
  local ca_crt="$pki_dir/ca.crt"
  local ca_key="$pki_dir/ca.key"
  local server_crt="$pki_dir/server.crt"
  local server_key="$pki_dir/server.key"
  local client_crt="$pki_dir/client.crt"
  local client_key="$pki_dir/client.key"
  local dh_param="$pki_dir/dh.pem"

  openssl req -x509 -nodes -newkey rsa:2048 -keyout "$ca_key" -out "$ca_crt" -days 1 -subj "/CN=live-ovpn-ca" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" >/dev/null 2>&1
  gen_cert() {
    local name=$1
    local key=$2
    local csr=$3
    local crt=$4
    local eku=$5
    local ext="$pki_dir/${name}.ext"
    openssl req -new -nodes -newkey rsa:2048 -keyout "$key" -out "$csr" -subj "/CN=$name" \
      -addext "extendedKeyUsage=$eku" -addext "keyUsage=digitalSignature,keyEncipherment" >/dev/null 2>&1
    cat >"$ext" <<EOF
[v3_ext]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = $eku
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
EOF
    openssl x509 -req -in "$csr" -CA "$ca_crt" -CAkey "$ca_key" -CAcreateserial -out "$crt" -days 1 -sha256 \
      -extfile "$ext" -extensions v3_ext >/dev/null 2>&1
  }
  gen_cert server "$server_key" "$pki_dir/server.csr" "$server_crt" "serverAuth"
  gen_cert client "$client_key" "$pki_dir/client.csr" "$client_crt" "clientAuth"

  echo "[live-traffic] generating DH params (2048)"
  if ! openssl dhparam -out "$dh_param" 2048 >/dev/null 2>&1; then
    echo "[live-traffic] failed to generate dh params"
    rm -rf "$pki_dir"
    return
  fi

  local data_ciphers="AES-256-GCM:AES-256-CBC"
  local keepalive="--keepalive 5 20"
  echo "[live-traffic] starting OpenVPN server/client"
  if ! ip netns exec "$NS_VPN" sh -c "nohup openvpn --dev $OVPN_DEV --dev-type tun --ifconfig 10.200.0.1 10.200.0.2 --tls-server --ca $ca_crt --cert $server_crt --key $server_key --dh $dh_param --proto udp --port 1194 --local 10.40.0.2 --data-ciphers $data_ciphers --auth SHA256 ${keepalive} --daemon --log /tmp/ovpn_server.log"; then
    echo "[live-traffic] server failed"
    ip netns exec "$NS_VPN" tail -n 40 /tmp/ovpn_server.log 2>/dev/null || true
    rm -rf "$pki_dir"
    return
  fi
  if ! ip netns exec "$NS_CLIENT" sh -c "nohup openvpn --dev $OVPN_DEV --dev-type tun --ifconfig 10.200.0.2 10.200.0.1 --tls-client --ca $ca_crt --cert $client_crt --key $client_key --remote 10.40.0.2 --proto udp --port 1194 --nobind --data-ciphers $data_ciphers --auth SHA256 ${keepalive} --remote-cert-tls server --daemon --log /tmp/ovpn_client.log"; then
    echo "[live-traffic] client failed"
    ip netns exec "$NS_CLIENT" tail -n 40 /tmp/ovpn_client.log 2>/dev/null || true
    ip netns exec "$NS_VPN" pkill openvpn || true
    rm -rf "$pki_dir"
    return
  fi

  if ! wait_for_tun "$NS_CLIENT" 20 || ! wait_for_tun "$NS_VPN" 20; then
    echo "[live-traffic] tun did not appear"
    ip netns exec "$NS_CLIENT" tail -n 40 /tmp/ovpn_client.log 2>/dev/null || true
    ip netns exec "$NS_VPN" tail -n 40 /tmp/ovpn_server.log 2>/dev/null || true
    ip netns exec "$NS_CLIENT" pkill openvpn || true
    ip netns exec "$NS_VPN" pkill openvpn || true
    rm -rf "$pki_dir"
    return
  fi
  ip netns exec "$NS_CLIENT" ip route add 10.30.0.0/24 via 10.200.0.1 dev "$OVPN_DEV" >/dev/null 2>&1 || true

  echo "[live-traffic] sending tunneled traffic for ~${DURATION}s"
  traffic_loop "$NS_CLIENT" vpn "$DURATION"
  ip netns exec "$NS_CLIENT" pkill openvpn || true
  ip netns exec "$NS_VPN" pkill openvpn || true
  rm -rf "$pki_dir"
}

ensure_lab_netns
run_baseline
sleep 2
run_openvpn_tunnel
echo "[live-traffic] done. Check metrics via: ip netns exec ns_r1 curl -s http://127.0.0.1:9102/metrics | head"
