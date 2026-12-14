# NetScope Snort lab for Linux x64

This optional kit builds Snort 3.13.3.0 and LibDAQ 3.0.29 from the included upstream source archives. It includes the Linux NetScope executable, a local rule and a generated 86-packet capture. The scripts operate inside the extracted folder. They do not run a package installer, open a live adapter or use the host firewall.

If you only want to inspect alerts, open **examples/snort3.ndjson** in NetScope's Snort IDS import dialog. Windows users can do that directly with the installed Windows program. The Linux source build is optional.

## Build requirements

Use a Linux x64 build host with Bash, tar, coreutils, CMake, Ninja, Make, a C++17 compiler, pkg-config, Autoconf, Automake, libtool, Flex 2.6+, Bison, and development headers for dnet or dumbnet, hwloc, LuaJIT, OpenSSL, libpcap, PCRE2 and zlib. Allow several GB of free space for the C++ build. Use a normal account and extract into a writable folder with a simple path. The kit includes upstream source. You need the local toolchain and development dependencies separately.

## Offline exercise

~~~sh
sha256sum --check SHA256SUMS
./build-snort.sh
./open-lab.sh
~~~

The build script checks both archives, builds into a new working directory, installs to **snort-local** inside this folder and runs **check-snort.sh**. It defaults to two parallel build jobs. To adjust this, set JOBS before starting. A successful check writes **offline-results.ndjson** with the alert **NetScope offline DNS check** and signature **1:1001001:1**.

The lab launcher runs the same capture through NetScope and the freshly built Snort 3. Open the Snort IDS tab with **All time** selected. Use Ctrl+C to close the dashboard. To recheck an existing build run **./check-snort.sh**. To rebuild use a fresh extraction. No credentials, live rules or real traffic are needed.

The test rule recognizes a specific harmless DNS label. It is only for verification. No production signature collection is provided.

## Origins and licensing

- [Snort 3](https://github.com/snort3/snort3) source snapshot 8c5d93c, version 3.13.3.0. The archive is **snort3.tar.gz**.
- [LibDAQ](https://github.com/snort3/libdaq) source snapshot c8d4083, version 3.0.29. The archive is **daq.tar.gz**.
- Each original archive contains its upstream copyright notices, README, COPYING and LICENSE. The two accompanying license files reproduce the upstream license terms. NetScope runs the separately built Snort executable as a child process and reads JSON output. The NetScope binary has its own third-party notices.
