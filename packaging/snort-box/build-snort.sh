#!/usr/bin/env bash
# Build upstream Snort 3 and LibDAQ into this folder. No system installation,
# package downloads, network interfaces, services or firewall commands.
set -euo pipefail
cd "$(dirname "$0")"
root=$(pwd -P)
for tool in cmake ninja make pkg-config autoreconf libtoolize flex bison tar sha256sum; do
    command -v "$tool" >/dev/null || { echo "Required build tool missing: $tool" >&2; exit 1; }
done
sha256sum --check SHA256SUMS
prefix="$root/snort-local"
if test -e "$prefix"; then
    echo 'The snort-local directory already exists. Use a fresh copy of the kit for a new build.' >&2
    exit 1
fi
work=$(mktemp -d "$root/build.XXXXXXXX")
echo "Build directory: $work"
jobs=${JOBS:-2}
mkdir "$work/daq" "$work/snort"
tar -xzf daq.tar.gz --strip-components=1 -C "$work/daq"
tar -xzf snort3.tar.gz --strip-components=1 -C "$work/snort"
(
    cd "$work/daq"
    ./bootstrap
    ./configure --prefix="$prefix"
    make -j"$jobs"
    make install
)
export PKG_CONFIG_PATH="$prefix/lib/pkgconfig:$prefix/lib64/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
export CMAKE_PREFIX_PATH="$prefix${CMAKE_PREFIX_PATH:+:$CMAKE_PREFIX_PATH}"
export LD_LIBRARY_PATH="$prefix/lib:$prefix/lib64${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
cmake -S "$work/snort" -B "$work/snort-build" -G Ninja \
    -DCMAKE_INSTALL_PREFIX="$prefix" -DCMAKE_POLICY_VERSION_MINIMUM=3.5 \
    -DENABLE_STATIC_DAQ=ON -DCMAKE_BUILD_TYPE=Release
ninja -C "$work/snort-build" -j"$jobs" install
./check-snort.sh
