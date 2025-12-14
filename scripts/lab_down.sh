#!/usr/bin/env bash
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "run as root" >&2
  exit 1
fi

for ns in ns_client ns_r1 ns_r2 ns_inet ns_vpn; do
  ip netns del "$ns" 2>/dev/null || true
done
echo "lab namespaces removed"
