#!/bin/sh
# Keep SQLite logs, reviews, paired extension and unrelated files.
set -eu
[ "$(id -u)" != 0 ] || { echo 'Run as the account that installed NetScope.' >&2; exit 1; }
case "$HOME" in /*) ;; *) exit 1 ;; esac
prefix="$HOME/.local"
share="$prefix/share/netscope"
[ ! -L "$share" ] && [ ! -L "$share/examples" ] && [ -f "$share/installed-by-netscope" ] || {
 echo 'NetScope user installation not found. For a Debian package use your software manager.' >&2
 exit 1
}
[ "$(cat "$share/installed-by-netscope")" = NetScope ] || exit 1
rm -f -- "$prefix/bin/netscope" "$prefix/share/icons/hicolor/scalable/apps/netscope.svg"
for name in monitor home protection check replay; do
  rm -f -- "$prefix/share/applications/netscope-$name.desktop"
done
for name in alerts.ndjson snort3.ndjson offline.pcap offline.rules indicator-check.ndjson test-fingerprint.txt; do
  rm -f -- "$share/examples/$name"
done
rm -f -- "$share/Third-party notices.txt" "$share/Getting started.txt" "$share/Data sources.txt" "$share/NetScope-Quick-Start.pdf" "$share/installed-by-netscope" "$share/uninstall.sh"
rmdir "$share/examples" "$share" 2>/dev/null || :
echo 'NetScope program files removed. Local profiles and reports were preserved.'
