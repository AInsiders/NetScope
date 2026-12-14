# Build and test

The application is a Go local service with an embedded React and TypeScript dashboard. The release source archive includes a built dashboard, a Windows resource object and reproducible sample traffic. Ordinary Go builds need the Go modules in the module cache or access to their download sources. Node is needed only for rebuilding the dashboard.

## Source preview

For `v1.1.0-source.1`, follow the [build-only instructions](../README.md#build-from-source) first. The dashboard and resource files in that archive are the inputs to the recorded binary hashes. Rebuilding the frontend or generating new resources can change the executable. The optional development and packaging steps below run programs and test workflows. Use a disposable test environment for them.

## Local development

Use Go 1.26 or newer, Node.js 24 and npm. Build the frontend before the first Go build if the web/dist directory is absent.

~~~sh
cd web
npm ci
npm run build
cd ..
go mod verify
go test ./...
go build -trimpath -o build/netscope .
./build/netscope --self-test
./build/netscope --port 0 --open
~~~

The last command uses generated records. For frontend development, start the demo on its default loopback port 7331 and use **npm run dev** from web. Vite proxies the local API. The dashboard ships its icons, map and fonts locally. **npm run world** regenerates the land mask. **npm run format** formats the UI source. The Go service embeds the production assets at compile time. Rebuild the executable after changing the web bundle.

## Release builds on Linux x64

Use Python 3.12+, Bash, Go 1.26, Node 24, npm, dpkg-deb, GNU core utilities and the msitools wixl utility. Install desktop-file-utils to validate launcher files. Put the resource compiler on PATH before invoking the script.

~~~sh
go install github.com/tc-hib/go-winres@v0.3.3
export PATH="$(go env GOPATH)/bin:$PATH"
./scripts/build.sh
python3 scripts/package.py --out build/release
~~~

The standard build uses the checked-in threat indexes and PDF. The packaging step also verifies the snapshot and runs the Linux installer in package-staging mode in a temporary folder. It never runs a host installation. The build verifies modules, generates resources and notices, cross-compiles x64 application binaries, runs the Linux self-test, and compiles the per-user MSI. No code-signing key is embedded. Each MSI build receives fresh packaging metadata. The packaged binaries are unsigned.

To additionally package the Snort lab, supply a directory containing **snort3.tar.gz** and **daq.tar.gz** using **--snort-sources**. The packaging script checks the pinned archive digests in packaging/snort-box/SHA256SUMS. The optional lab release already includes these original archives and license texts. Its build instructions are in [the lab guide](../packaging/snort-box/README.md).

## Data, guide and repeatability

- Run `python3 scripts/verify_snapshot.py` before publishing a new archive. The release includes the SHA-256 index and license information, packaged web assets, Go dependency lockfile and compiled Windows icon resource. Standard release builds require no external data service.
- Optional data maintenance uses `scripts/extract_ember.py` on the 13 pinned EMBER2024 metadata archives. This processes feature and label data only. `scripts/build_threatdb.py` accepts a working directory containing the verified upstream files. See `scripts/ember2024.json` and `threatdb/sources.json` for source information. New live feeds can differ from the pinned sources. Never use the partial data mode for a release.
- To regenerate the three-page guide, install the Python packages reportlab, pypdf, fonttools and brotli. With the web dependencies present, run `python3 scripts/guide.py`. The resulting PDF in docs is copied to both installers. The router image is a screenshot of the private UI against a mock gateway. `tests/private_browser.py` can regenerate it.
- To verify the Go binaries independently, extract the source archive and build with Go 1.26.12 using `CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -mod=readonly -buildvcs=false -trimpath -ldflags '-s -w' -o netscope .` or the equivalent with `GOOS=windows`. Preserve the bundled assets and compare the resulting hashes with the [verification record](VERIFICATION.md).

## Automated checks

The ordinary test suite uses in-memory or temporary databases and simulated firewall implementations. It does not collect traffic from a live interface. Use the following checks from the project root.

~~~sh
go vet ./...
GOOS=windows GOARCH=amd64 go vet ./...
NETSCOPE_STRESS=1 go test -count=1 -race -cover -timeout 240s ./...
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go test -c -o build/windows-tests.exe .
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go test -c -o build/home-tests.exe ./home
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go test -c -o build/db-tests.exe ./threatdb
~~~

Run the Windows test executables from their corresponding source package directories in a dedicated test environment. The optional **NETSCOPE_TEST_DIALOG=1** check launches the application's own file chooser and selects a temporary test file. **NETSCOPE_STRESS=1** adds a synthetic 100,000-record history test. The test signatures use a generated capture. To regenerate it, use **python3 scripts/make_fixture.py**.

For a published dependency check, use govulncheck on both the source and release binaries. The release used golang.org/x/vuln/cmd/govulncheck v1.11.0. A scan requires access to a Go vulnerability database.

~~~sh
govulncheck ./...
GOOS=windows GOARCH=amd64 govulncheck ./...
govulncheck -mode=binary build/linux/netscope
govulncheck -mode=binary build/windows/NetScope.exe
(cd web && npm audit)
~~~

The browser suite needs the Python package Playwright and a local Chromium executable. It starts short-lived local demo and replay sessions, verifies the GUI, and closes them. Set CHROMIUM to a different executable path when needed. NETSCOPE_SCREENSHOTS can specify a directory for the test screenshots.

~~~sh
NETSCOPE_BIN=build/linux/netscope CHROMIUM=/usr/bin/chromium python3 tests/browser.py
~~~

For the optional integration test, set NETSCOPE_TEST_SNORT to a trusted Snort 3 binary and NETSCOPE_TEST_SNORT_CONFIG to its trusted snort.lua. Export SNORT_LUA_PATH when required. The Go suite and browser suite then also evaluate the included PCAP using the real Snort engine. The test does not start Snort on a live interface.

The two private flows have their own loopback harnesses. `tests/private_browser.py` uses an in-memory account and mock router. `tests/companion.py` needs an isolated Chrome for Testing binary that permits unpacked extensions. A managed browser may prohibit this. The extension test uses a disposable profile, Chromium's local declarative rule checker and a controlled feed timestamp. It does not browse to a listed site. The Linux installer tests need desktop-file-validate and dpkg. Use an unprivileged test account.

~~~sh
python3 tests/private_browser.py
CHROMIUM=/path/to/chrome-for-testing python3 tests/companion.py
bash tests/linux-packages.sh build/release
~~~

## Implementation guide

| Files | Role |
| --- | --- |
| main.go, app.go, api.go | Session lifecycle, local authorization, settings, event processing and API |
| capture*.go, observe*.go | Linux and Windows input readers, DNS and TLS name extraction, packet replay and aggregation |
| ids*.go, picker*.go | Snort, Suricata, rotation-aware file watching and the Windows log picker |
| model.go, learning.go | Normal traffic profiles, classifier, review rewards and separate setting preferences |
| store.go, stats.go, filters.go | SQLite schema, event queries, saved filters and dashboard metrics |
| firewall.go, protection*.go | Manual host IP controls, temporary TCP filtering, exclusions and release |
| threatdb, intel.go, updates.go, downloads*.go | Local indexes, matching, feed updates and file checks |
| decisions.go | Persistent lists, review transactions and corrected feedback |
| family.go, companion.go, browser_guard.go, companion | PIN, policy, signed browser rules and extension |
| home, home_network.go, home_demo.go | Passive device inventory, gateway integrations, protected actions and practice data |
| web/src | Dashboard, charts, map, search, review and controls |
| packaging, scripts, tests | Installer definition, optional Snort kit, builds and verification |
