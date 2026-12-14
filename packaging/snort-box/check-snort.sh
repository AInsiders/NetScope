#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
root=$(pwd -P)
prefix="$root/snort-local"
export SNORT_LUA_PATH="$prefix/etc/snort"
export LD_LIBRARY_PATH="$prefix/lib:$prefix/lib64${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
"$prefix/bin/snort" -V
"$prefix/bin/snort" -q -y -c "$SNORT_LUA_PATH/snort.lua" -R examples/offline.rules \
  -r examples/offline.pcap -A alert_json \
  --lua "alert_json = {file=false, fields='timestamp proto src_addr src_port dst_addr dst_port rule action msg class priority'}" \
  | tee offline-results.ndjson
grep -q 'NetScope offline DNS check' offline-results.ndjson
echo 'PASS  Snort recognized the harmless DNS test in the sample PCAP.'
echo 'The alert in offline-results.ndjson is ready to import in NetScope.'
