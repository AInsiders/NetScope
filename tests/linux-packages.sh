#!/usr/bin/env bash
# Test installers in isolation. No root, no daemon, no host package changes.
set -euo pipefail
release=$(realpath "${1:-build/release}")
root=$(cd "$(dirname "$0")/.." && pwd)
test "$(id -u)" != 0
sandbox=$(mktemp -d)
trap 'rm -rf -- "$sandbox"' EXIT
cd "$sandbox"
export HOME="$sandbox/Test User"
export XDG_CACHE_HOME="$HOME/.cache" XDG_DATA_HOME="$HOME/.local/share" XDG_CONFIG_HOME="$HOME/.config"
mkdir -p "$XDG_CONFIG_HOME/NetScope" "$HOME/Downloads"
echo "preserve" >"$XDG_CONFIG_HOME/NetScope/traffic.sqlite"
installer="$release/NetScope-Setup-Linux-x64.run"
deb="$release/NetScope-Setup-Linux-x64.deb"
sh "$installer" --check | grep 'All 14 checks passed'
test ! -e "$HOME/.local"
# Corrupt a temporary copy without executing any payload.
head -c -1024 "$installer" > truncated.run
if sh truncated.run --check >log 2>&1; then echo 'Accepted bad installer' >&2; exit 1; fi
grep -Fi 'verification failed' log
sh "$installer"
app="$HOME/.local/bin/netscope"
cmp "$app" "$root/build/linux/netscope"
"$app" --version
"$app" --doctor --save-report
grep -F '1622315 file hashes' "$XDG_CACHE_HOME/NetScope/system-check.txt"
test "$(find "$XDG_DATA_HOME/applications" -name 'netscope-*.desktop' | wc -l)" = 5
desktop-file-validate "$XDG_DATA_HOME"/applications/netscope-*.desktop
grep -F -- '--observe --open' "$XDG_DATA_HOME/applications/netscope-monitor.desktop"
grep -F -- '--autopilot --open' "$XDG_DATA_HOME/applications/netscope-protection.desktop"
grep -F -- '--home --open' "$XDG_DATA_HOME/applications/netscope-home.desktop"
cmp "$XDG_DATA_HOME/netscope/NetScope-Quick-Start.pdf" "$release/NetScope-Quick-Start.pdf"
touch "$XDG_DATA_HOME/netscope/extra"
sh "$installer" |grep 'is installed'
sh "$XDG_DATA_HOME/netscope/uninstall.sh"
test ! -e "$app"
test -e "$XDG_DATA_HOME/netscope/extra"
test "$(cat "$XDG_CONFIG_HOME/NetScope/traffic.sqlite")" = preserve
test ! -e "$XDG_DATA_HOME/applications/netscope-protection.desktop"
test ! -e "$XDG_DATA_HOME/applications/netscope-home.desktop"
test ! -e "$XDG_DATA_HOME/netscope/NetScope-Quick-Start.pdf"
echo 'PASS  Linux verification, install, reinstall, desktop shortcuts, removal and data preservation'
dpkg-deb --info "$deb"
test "$(dpkg-deb --field "$deb" Architecture)" = amd64
dpkg-deb --extract "$deb" extract
dpkg-deb --control "$deb" control
test ! -e control/postinst
test ! -e control/preinst
cmp extract/usr/bin/netscope "$root/build/linux/netscope"
extract/usr/bin/netscope --self-test | grep 'All 14 checks passed'
desktop-file-validate extract/usr/share/applications/netscope-*.desktop
test -x extract/usr/bin/netscope
test -f extract/usr/share/netscope/examples/offline.pcap
test -f extract/usr/share/doc/netscope/copyright
grep -F -- '--pcap "/usr/share/netscope/examples/offline.pcap"' extract/usr/share/applications/netscope-replay.desktop
echo 'PASS  Debian package metadata, extracted files, launchers and offline tests'
# Exercise actual dpkg operations using a completely separate unprivileged
# root directory and package manager database, with no maintainer scripts.
mkdir -p dpkg-root/var/lib/dpkg/{updates,info,triggers} dpkg-root/var/log
touch dpkg-root/var/lib/dpkg/{status,available}
sandbox_dpkg() {
 dpkg --root="$sandbox/dpkg-root" --admindir="$sandbox/dpkg-root/var/lib/dpkg" --log="$sandbox/dpkg-root/var/log/dpkg.log" --no-triggers --force-not-root "$@"
}
sandbox_dpkg --install "$deb"
cmp dpkg-root/usr/bin/netscope "$root/build/linux/netscope"
sandbox_dpkg --remove netscope
test ! -e dpkg-root/usr/bin/netscope
test ! -e dpkg-root/usr/share/applications/netscope-monitor.desktop
echo 'PASS  isolated dpkg install and removal'
