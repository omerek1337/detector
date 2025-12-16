#!/usr/bin/env bash
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "run as root" >&2
  exit 1
fi

NS_R1=${NS_R1:-ns_r1}
IFACE=${IFACE:-veth_r1}
CONFIG=${CONFIG:-config.sample.yaml}
OUT=${OUT:-live.jsonl}
BPF=${BPF:-ip}

if ! ip netns list 2>/dev/null | grep -q "\<$NS_R1\>"; then
  echo "netns $NS_R1 not found. Run scripts/lab_up.sh first." >&2
  exit 1
fi

echo "[live] starting sensor in $NS_R1 on iface=$IFACE bpf='$BPF' out=$OUT"
echo "[live] metrics: ip netns exec $NS_R1 curl -s http://127.0.0.1:9102/metrics | head"
ip netns exec "$NS_R1" ./vpn-detector live --config "$CONFIG" --iface "$IFACE" --bpf "$BPF" --out "$OUT"
