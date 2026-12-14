#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
root=$(pwd -P)
prefix="$root/snort-local"
export SNORT_LUA_PATH="$prefix/etc/snort"
export LD_LIBRARY_PATH="$prefix/lib:$prefix/lib64${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
exec ./netscope --pcap examples/offline.pcap --local-ip 192.0.2.25,2001:db8::25 \
  --snort-bin "$prefix/bin/snort" --snort-config "$SNORT_LUA_PATH/snort.lua" \
  --snort-rules examples/offline.rules --port 0 --open
