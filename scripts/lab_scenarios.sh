#!/usr/bin/env bash
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "run as root" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PCAP_DIR=${PCAP_DIR:-pcaps}
PCAP_IF=${PCAP_IF:-veth_r2} # capture on a concrete iface to avoid SLL2 cooked headers
OVPN_DEV=${OVPN_DEV:-tun0}
HTTP_URL=${HTTP_URL:-http://10.30.0.2:8080/}
CURL_MAX_TIME=${CURL_MAX_TIME:-4}
CURL_CONNECT_TIMEOUT=${CURL_CONNECT_TIMEOUT:-2}
VPN_TRAFFIC_SECONDS=${VPN_TRAFFIC_SECONDS:-30}
VPN_REQUEST_INTERVAL=${VPN_REQUEST_INTERVAL:-1}
OPENVPN_SESSIONS=${OPENVPN_SESSIONS:-3}
OPENVPN_CLIENT_LPORT_BASE=${OPENVPN_CLIENT_LPORT_BASE:-11940}
OPENVPN_CAPTURE_SECONDS=${OPENVPN_CAPTURE_SECONDS:-90}
mkdir -p "$PCAP_DIR"

NS_CLIENT=ns_client
NS_R1=ns_r1
NS_R2=ns_r2
NS_INET=ns_inet
NS_VPN=ns_vpn

ensure_lab_netns() {
  if ! ip netns list 2>/dev/null | grep -q "\<$NS_CLIENT\>"; then
    echo "[lab] namespaces not found, running lab_up first"
    bash "$SCRIPT_DIR/lab_up.sh"
  fi
}
ensure_lab_netns

ensure_tun() {
  local ns=$1
  ip netns exec "$ns" sh -c 'if [ ! -e /dev/net/tun ]; then mkdir -p /dev/net && mknod /dev/net/tun c 10 200; fi'
}

wait_for_tun() {
  local ns=$1
  local timeout=${2:-15}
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

tcpdump_netns() {
  local ns=$1
  local file=$2
  local dur=${3:-20}
  ip netns exec "$ns" sh -c "timeout ${dur} tcpdump -i ${PCAP_IF} -w $file -nn ip" >/dev/null 2>&1 &
  echo $!
}

baseline() {
  echo "[baseline] capturing at $PCAP_DIR/baseline.pcap"
  local pid
  pid=$(tcpdump_netns "$NS_R2" "$PCAP_DIR/baseline.pcap" 20)
  sleep 1
  ip netns exec "$NS_CLIENT" curl -s --max-time "$CURL_MAX_TIME" --connect-timeout "$CURL_CONNECT_TIMEOUT" -o /tmp/resp_baseline "$HTTP_URL" || true
  sleep 1
  kill "$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true
}

openvpn_udp() {
  if ! command -v openvpn >/dev/null 2>&1; then
    echo "[openvpn] openvpn not found, skipping"
    return
  fi
  if [ ! -e /dev/net/tun ]; then
    echo "[openvpn] /dev/net/tun not present. Run container with --privileged or --device /dev/net/tun. Skipping."
    return
  fi
  ensure_tun "$NS_CLIENT"
  ensure_tun "$NS_VPN"
  echo "[openvpn] setting up TLS tunnel (no deprecated --secret)"
  local pki_dir
  pki_dir=$(mktemp -d /tmp/ovpn_pki.XXXXXX)
  local ca_crt="$pki_dir/ca.crt"
  local ca_key="$pki_dir/ca.key"
  local server_crt="$pki_dir/server.crt"
  local server_key="$pki_dir/server.key"
  local client_crt="$pki_dir/client.crt"
  local client_key="$pki_dir/client.key"
  # allow reusing pre-generated DH to avoid slow regen; set OPENVPN_DH to reuse
  local dh_param="${OPENVPN_DH:-$pki_dir/dh.pem}"

  # generate a tiny throwaway PKI for TLS mode
  openssl req -x509 -nodes -newkey rsa:2048 -keyout "$ca_key" -out "$ca_crt" -days 1 -subj "/CN=lab-ovpn-ca" \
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
  # quick DH params for TLS key exchange (OpenSSL 3 defaults require >=2048)
  if [ ! -s "$dh_param" ]; then
    echo "[openvpn] generating DH params (2048) at $dh_param"
    if ! openssl dhparam -dsaparam -out "$dh_param" 2048 >/dev/null 2>&1; then
      echo "[openvpn] failed to generate dh params"
      rm -rf "$pki_dir"
      return
    fi
  else
    echo "[openvpn] reusing DH params at $dh_param"
  fi

  local data_ciphers="AES-256-GCM:AES-256-CBC"
  local keepalive="--keepalive 5 20"
  if ! ip netns exec "$NS_VPN" sh -c "nohup openvpn --dev $OVPN_DEV --dev-type tun --ifconfig 10.200.0.1 10.200.0.2 --tls-server --ca $ca_crt --cert $server_crt --key $server_key --dh $dh_param --proto udp --port 1194 --local 10.40.0.2 --data-ciphers $data_ciphers --auth SHA256 ${keepalive} --daemon --log /tmp/ovpn_server.log"; then
    echo "[openvpn] server failed to start"
    ip netns exec "$NS_VPN" tail -n 40 /tmp/ovpn_server.log 2>/dev/null || true
    rm -rf "$pki_dir"
    return
  fi
  local capture_pid
  capture_pid=$(tcpdump_netns "$NS_R2" "$PCAP_DIR/openvpn_udp.pcap" "$OPENVPN_CAPTURE_SECONDS")
  sleep 2

  run_client_session() {
    local idx=$1
    local lport=$((OPENVPN_CLIENT_LPORT_BASE + idx))
    if ! ip netns exec "$NS_CLIENT" sh -c "nohup openvpn --dev $OVPN_DEV --dev-type tun --ifconfig 10.200.0.2 10.200.0.1 --tls-client --ca $ca_crt --cert $client_crt --key $client_key --remote 10.40.0.2 --proto udp --port 1194 --lport ${lport} --data-ciphers $data_ciphers --auth SHA256 ${keepalive} --remote-cert-tls server --daemon --log /tmp/ovpn_client.log"; then
      echo "[openvpn] client failed to start (session $idx)"
      ip netns exec "$NS_CLIENT" tail -n 40 /tmp/ovpn_client.log 2>/dev/null || true
      return 1
    fi
    if wait_for_tun "$NS_CLIENT" 15; then
      ip netns exec "$NS_CLIENT" ip route replace 10.30.0.0/24 via 10.200.0.1 dev "$OVPN_DEV" || \
        ip netns exec "$NS_CLIENT" ip route add 10.30.0.0/24 via 10.200.0.1 dev "$OVPN_DEV" || true
    else
      echo "[openvpn] tun0 did not appear (session $idx); logs:"
      ip netns exec "$NS_CLIENT" tail -n 40 /tmp/ovpn_client.log 2>/dev/null || true
      return 1
    fi
    local end=$((SECONDS + VPN_TRAFFIC_SECONDS))
    local i=1
    while [ $SECONDS -lt $end ]; do
      ip netns exec "$NS_CLIENT" curl -s --max-time "$CURL_MAX_TIME" --connect-timeout "$CURL_CONNECT_TIMEOUT" \
        -o "/tmp/resp_vpn_${idx}_$i" "$HTTP_URL" >/dev/null 2>&1 || true
      i=$((i+1))
      sleep "$VPN_REQUEST_INTERVAL"
    done
    ip netns exec "$NS_CLIENT" pkill openvpn || true
    ip netns exec "$NS_CLIENT" ip link del "$OVPN_DEV" 2>/dev/null || true
    return 0
  }

  for s in $(seq 0 $((OPENVPN_SESSIONS-1))); do
    echo "[openvpn] client session $((s+1))/$OPENVPN_SESSIONS (lport $((OPENVPN_CLIENT_LPORT_BASE + s)))"
    run_client_session "$s"
    sleep 1
  done

  kill "$capture_pid" 2>/dev/null || true
  wait "$capture_pid" 2>/dev/null || true
  ip netns exec "$NS_VPN" pkill openvpn || true
  rm -rf "$pki_dir"
}

variations() {
  echo "[variations] applying netem + mtu + ttl tweaks"
  ip netns exec "$NS_R2" tc qdisc add dev veth_r2 root netem delay 80ms 20ms loss 2% reorder 10% || true
  ip netns exec "$NS_CLIENT" ip link set dev veth_c mtu 1200 || true
  ip netns exec "$NS_CLIENT" sysctl -w net.ipv4.ip_default_ttl=50 >/dev/null

  local pid
  pid=$(tcpdump_netns "$NS_R2" "$PCAP_DIR/variation.pcap" 20)
  sleep 1
  ip netns exec "$NS_CLIENT" curl -s --max-time "$CURL_MAX_TIME" --connect-timeout "$CURL_CONNECT_TIMEOUT" -o /tmp/resp_var "$HTTP_URL" || true
  sleep 1
  kill "$pid" 2>/dev/null || true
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
