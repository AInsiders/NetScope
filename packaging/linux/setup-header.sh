#!/bin/sh
# Self-extract the verified portable package into a disposable directory.
set -eu
umask 077
case "$#" in
  0) action=install ;;
  1) case "$1" in
      --check) action=check ;;
      --help) echo 'Run with sh to install for the current user. --check verifies the archive and runs only offline checks.'; exit 0 ;;
      *) echo 'Unknown option. Use --help.' >&2; exit 2 ;;
     esac ;;
  *) echo 'Use --help for usage.' >&2; exit 2 ;;
esac
[ "$(uname -m)" = x86_64 ] || { echo 'Requires x86-64 Linux.' >&2; exit 1; }
if [ "$action" = install ] && [ "$(id -u)" = 0 ]; then
 echo 'Run from a regular desktop account, without sudo.' >&2; exit 1
fi
for tool in awk tail sha256sum tar gzip mktemp install; do
 command -v "$tool" >/dev/null || { echo "Missing required tool $tool" >&2; exit 1; }
done
tmp=$(mktemp -d -- "/tmp/netscope-setup.XXXXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
trap 'exit 1' HUP INT TERM
start=$(LC_ALL=C awk '/^__NETSCOPE_PAYLOAD__$/{print NR+1;exit}' "$0")
[ -n "$start" ] || { echo 'Incomplete installer.' >&2; exit 1; }
tail -n +"$start" -- "$0" > "$tmp/payload.tgz"
echo '@SHA256@  payload.tgz' | (cd "$tmp" && sha256sum --check --status -) || {
 echo 'Installer verification failed. Obtain a fresh copy.' >&2; exit 1
}
tar -xzf "$tmp/payload.tgz" -C "$tmp"
dir="$tmp/NetScope-Linux-x64"
if [ "$action" = check ]; then
 "$dir/netscope" --self-test
else
 sh "$dir/install.sh"
fi
exit 0
__NETSCOPE_PAYLOAD__
