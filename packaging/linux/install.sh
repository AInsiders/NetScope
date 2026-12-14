#!/bin/sh
# Install for the current user. The --stage option is for Debian packaging only.
set -eu
umask 022
cd "$(dirname "$0")"
fail(){ printf '%s\n' "$*" >&2; exit 1; }
case "$#" in
  0)
    [ "$(id -u)" != 0 ] || fail 'Use a regular desktop account for this installer. No sudo is needed.'
    case "$HOME" in /*) ;; *) fail 'HOME must be an absolute path.' ;; esac
    case "$HOME" in *[!A-Za-z0-9_./@\ -]*) fail 'Use the portable archive for this home directory name.' ;; esac
    [ "$(uname -m)" = x86_64 ] || fail 'This package requires x86-64 Linux.'
    dest=""
    prefix="$HOME/.local"
    ;;
  2)
    [ "$1" = --stage ] && [ -n "$2" ] && [ "$2" != / ] && [ -d "$2" ] || fail 'Expected an existing package staging directory.'
    dest=$2
    prefix=/usr
    ;;
  *) fail 'Run ./install.sh without arguments.' ;;
esac
binary="$prefix/bin/netscope"
assets="$prefix/share/netscope"
binFile="$dest$binary"
share="$dest$assets"
apps="$dest$prefix/share/applications"
icons="$dest$prefix/share/icons/hicolor/scalable/apps"
[ ! -L "$share" ] && [ ! -L "$binFile" ] || fail 'A link already uses the installation location.'
if [ -e "$binFile" ] || [ -e "$share" ]; then
  [ -f "$share/installed-by-netscope" ] || fail 'An unrelated installation uses this location. Nothing was replaced.'
fi
if [ -z "$dest" ]; then
  echo 'Running NetScope offline checks before installation...'
  ./netscope --self-test
fi
install -d -m 755 "$share" "$share/examples"
mkdir -p "$dest$prefix/bin" "$apps" "$icons"
for name in alerts.ndjson snort3.ndjson offline.pcap offline.rules indicator-check.ndjson test-fingerprint.txt; do
  install -m 644 "examples/$name" "$share/examples/$name"
done
install -m 644 netscope.svg "$icons/netscope.svg"
install -m 644 THIRD_PARTY_NOTICES.txt "$share/Third-party notices.txt"
install -m 644 "Getting started.txt" "$share/Getting started.txt"
install -m 644 docs/NetScope-Quick-Start.pdf "$share/NetScope-Quick-Start.pdf"
install -m 644 docs/DATA-SOURCES.md "$share/Data sources.txt"
if [ -z "$dest" ]; then
  install -m 755 uninstall.sh "$share/uninstall.sh"
fi
# Replace the executable atomically on upgrades and never touch user state.
new=$(mktemp "$dest$prefix/bin/.netscope-new.XXXXXXXX")
trap 'rm -f -- "$new"' EXIT
install -m 755 netscope "$new"
mv -f -- "$new" "$binFile"
trap - EXIT
entry(){
  cat > "$apps/netscope-$1.desktop" <<END
[Desktop Entry]
Type=Application
Name=NetScope $2
Comment=$3
Exec="$binary" $4
Icon=netscope
Terminal=true
Categories=Network;Monitor;
Keywords=Network;Monitor;Firewall;Security;Snort;
StartupNotify=false
END
}
entry monitor 'Monitor' 'Read adapter totals and TCP connections with no firewall changes' '--observe --open'
entry home 'Home Network' 'Find your router and watch devices with guided setup' '--home --open'
entry protection 'Protection' 'Monitor downloads and enable automatic TCP blocking when permitted' '--autopilot --open'
entry check 'System Check' 'Check required and optional components on this device' '--doctor --save-report --open'
entry replay 'Offline Replay' 'Analyze the harmless local demonstration capture' "--pcap \"$assets/examples/offline.pcap\" --local-ip 192.0.2.25,2001:db8::25 --port 0 --open"
printf 'NetScope\n' > "$share/installed-by-netscope"
if [ -z "$dest" ]; then
  echo 'NetScope is installed for this user. No monitoring or filtering has started.'
  echo "Open NetScope Monitor from Applications or run \"$binary\" --observe --open"
  echo "Choose NetScope Home Network for guided router setup."
  echo "Check optional components with \"$binary\" --doctor"
  echo "Local instructions are in \"$share/Getting started.txt\"."
  echo "To remove program files, run sh \"$share/uninstall.sh\"."
fi
