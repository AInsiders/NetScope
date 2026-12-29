# NetScope

**Local-first network monitoring and threat research for Windows and Linux.**

## Downloads and source

| Platform | Build | Download |
| --- | --- | --- |
| Windows 10/11 x64 | Desktop 1.2.3 (recommended MSI) | [Windows installer](https://github.com/AInsiders/NetScope/releases/download/v1.2.3/NetScope-Setup-x64.msi) · [Release and checksums](https://github.com/AInsiders/NetScope/releases/tag/v1.2.3) |
| Windows x64 | Desktop 1.2.3 standalone application | [EXE](https://github.com/AInsiders/NetScope/releases/download/v1.2.3/NetScope-Desktop-1.2.3-Windows-x64.exe) · [Executable checksum](https://github.com/AInsiders/NetScope/releases/download/v1.2.3/SHA256SUMS-1.2.3-Windows-exe.txt) |
| Linux x86-64 | 1.1.0 portable evaluation | [Linux archive](https://github.com/AInsiders/NetScope/releases/download/v1.1.0-source.1/NetScope-1.1.0-Linux-x64.tar.gz) · [Checksums](https://github.com/AInsiders/NetScope/releases/download/v1.1.0-source.1/SHA256SUMS-1.1.0-platforms.txt) |
| Windows x64 | Legacy 1.1.0 portable evaluation | [EXE](https://github.com/AInsiders/NetScope/releases/download/v1.1.0-source.1/NetScope-1.1.0-Windows-x64.exe) · [Checksums](https://github.com/AInsiders/NetScope/releases/download/v1.1.0-source.1/SHA256SUMS-1.1.0-platforms.txt) |

[All releases](https://github.com/AInsiders/NetScope/releases) · [Desktop 1.2.3 source](https://github.com/AInsiders/NetScope/tree/v1.2.3) · [Linux / legacy source](https://github.com/AInsiders/NetScope/tree/v1.1.0-source.1)

These are **unsigned evaluation builds**, not certified production security software. Windows Desktop 1.2.3 uses WebView2 and has Windows-specific features; Linux remains on 1.1.0. macOS, Android and iOS builds are not available. The standalone Windows executable is the same binary shipped inside the MSI; use the installer for normal installation and upgrades. Review the release verification notes and use isolated evaluation first. Public source visibility does not grant a new software license; retain all included third-party notices.

## Original 1.1.0 source and operating guide

A local dashboard for Windows 10/11 x64 and Linux x86-64. Review inbound and outbound activity, monitor Snort or Suricata, check new downloads and use your decisions to improve alert ranking. The local AI, indicator database, web UI and SQLite storage are built in. You do not need an AI account, API key or separate database server.

**Source preview · v1.1.0-source.1**

This repository starts a new Git history from the verified NetScope 1.1.0 source. It includes the dashboard, offline indicators, sample data and documentation. The original installer and Snort-lab packages remain outside this source preview. Reproducible portable Windows and Linux applications are now separately listed as release assets.

Use this preview for source review and isolated evaluation. Production deployment still requires native runtime testing on the intended systems.

[Build instructions](docs/BUILD.md) · [Verification record](docs/VERIFICATION.md) · [Operating guide](docs/OPERATIONS.md) · [Data sources](docs/DATA-SOURCES.md)

![NetScope dashboard showing simulated traffic](docs/Network-overview.png)

## Check your download

Download `NetScope-1.1.0-source.1.zip` and `SHA256SUMS.txt` from the [source release](https://github.com/AInsiders/NetScope/releases/tag/v1.1.0-source.1). GitHub also generates its own archives, which use different filenames and checksums.

In PowerShell, run `Get-FileHash -Algorithm SHA256 .\NetScope-1.1.0-source.1.zip` and compare the entire digest with the ZIP entry in `SHA256SUMS.txt`. On Linux, run `sha256sum -c SHA256SUMS.txt` from the directory containing both files. Stop if the hashes differ.

## Build from source

Extract the ZIP to a new directory. Open a terminal in the folder containing `go.mod` and use a standard user account. Both x64 builds below use Go 1.26.12 and the bundled dashboard. The first build needs network access to retrieve the pinned Go modules unless the module cache is populated. Stop on any error.

**Windows x64 · PowerShell**

~~~powershell
go mod download
go mod verify
$env:CGO_ENABLED = '0'
go build -mod=readonly -buildvcs=false -trimpath -ldflags '-s -w' -o NetScope.exe .
Get-FileHash -Algorithm SHA256 .\NetScope.exe
~~~

**Linux x64 · shell**

~~~sh
go mod download
go mod verify
CGO_ENABLED=0 go build -mod=readonly -buildvcs=false -trimpath -ldflags '-s -w' -o netscope .
sha256sum netscope
~~~

The [illustrated guide](docs/NetScope-Quick-Start.pdf) also covers separate installer editions. For this source release, use the build instructions above. Review the [verification limits](docs/VERIFICATION.md) before deployment.

## Choose a mode

Start with **Demo** for simulated data. Use **Monitor** for read-only local observation on a device you administer. **Protection** can change real traffic when it has permission. Keep it off on systems where losing connectivity would interrupt work. Keep private dashboard links confidential. Each live or replay session uses a fresh key on loopback. Stop the process before switching modes.

| Launcher or flag | What happens |
| --- | --- |
| **Offline Replay** | Inspect the included 86-packet IPv4/IPv6 example. No live access, firewall, router or permanent training. |
| **Demo**, no mode flag | Explore simulated traffic, router, IDS and firewall actions. Use sample data only. Sessions may be shared if hosted. |
| **Monitor** · `--observe` | Read adapter totals and TCP snapshots. No host firewall writes. Short connections can be missed. |
| **Home Network** · `--home` | Monitor with device watch and the PIN-protected router wizard. No host firewall writes. |
| **Protection** · `--autopilot` | Monitor, watch new downloads, update network lists, detect devices and automatically block eligible new TCP connections where permitted. Reviewing an alert or model ranking alone never changes your router. |
| `--live` | Capture host packet metadata with the required permissions. Use `--iface` to select an adapter. Without a selected adapter, NetScope can fall back to TCP observation. |

Append `--open` to a CLI mode to launch the browser. If it cannot open, use the printed private link on the same computer. On Linux, an elevated process prints the link for a standard user's browser. **Settings** shows which inputs and protections are actually available. A previously paired browser can keep enforcing its own saved rules even after the monitor closes.

## What can be protected

- **This computer.** Automatic blocking starts enabled in Protection mode unless previously paused. It requires the Windows Filtering Platform with administrator rights or Linux nftables with network administration permission. Blocks are scoped to one public peer, direction and TCP service for ten minutes. Manual firewall rules are broader. See [operating instructions and recovery](docs/OPERATIONS.md).
- **Browser profiles.** Open **Parental controls** in a private live session. Create a separate 6 to 12 digit PIN. Use **Setup guide** to pair NetScope Family in each Chrome or Edge profile that allows local extensions. Threat site blocking starts on when paired. Website categories, custom restrictions, schedules and exceptions start off. See [browser setup](docs/OPERATIONS.md#browser-and-parental-controls).
- **Downloads.** Enabled by default in Protection. Newly completed or changed files up to 256 MiB in the watched directory are checked against 1,622,315 malware SHA-256 fingerprints. No samples are shipped. No files are executed, uploaded, quarantined or deleted by the checker. Use **Threat library** to manually check an existing file or the included harmless `test-fingerprint.txt`.
- **Home devices.** Device watch flags unfamiliar devices for review. On compatible FRITZ!Box models, a parent can pause or resume an eligible device. OpenWrt and UniFi integrations provide inventory. The guide also supports other common brands and provider apps. See [router capabilities and requirements](docs/HOME-NETWORK.md).

This monitor sees traffic available to its own operating system. Device inventory does not provide visibility into all traffic between other devices. VPNs, packet loss, short sessions, encrypted DNS, TLS and hidden hostnames can limit coverage. No model can guarantee detection of every zero-day, phishing attempt or malicious file. Keep your operating system, browser, antivirus and IDS rules current.

## Investigate and filter

- The overview shows inbound and outbound traffic, alerts, and reported blocks. The graph uses completed intervals. Totals also include the current partial interval. Click a card to open the corresponding log.
- Search addresses, domains, applications, protocols, signatures and ports. **Filters** combines source, destination or remote IPv4/IPv6 CIDRs, direction, status, service, detection source, severity, review status, byte limits, signature, application, adapter, country, ports and local times. A port list such as **53,443,8000-8080** matches either endpoint.
- Use **Save filter** to name a set of search conditions. Up to 32 sets are stored locally. The time selector and paging position stay independent. Remove a saved filter using the trash button and confirm.
- Pause freezes the table while capture continues. **Export** includes all matching pages as CSV in UTC. Treat exports as private data.
- **Threats** defaults to pending reviews ordered by AI priority. A sensor alert or a high score is evidence for investigation. Inspect the peer, application, rule, time and explanation before deciding.
- A live **Rule match** means a managed block applies to a packet that was visible to capture. A reported **Blocked** event records an explicit IDS drop, block or reject. Neither value establishes the delivery outcome of every packet.
- The local overview lists active peers when no map database is configured. To enable geography, supply **--geo-db** with a local GeoIP City MMDB file and optionally **--location** with approximate latitude and longitude. No online geolocation lookup is performed.

## How the AI learns

NetScope builds a local baseline of peers and services. It learns volume patterns when per-connection measurements exist. After 64 baseline samples it can flag unusual changes for review. It also checks concentrated inbound port activity, phishing indicators in visible names, matching file hashes and IDS evidence. The [data guide](docs/DATA-SOURCES.md) explains the source, age and limitations of the preloaded library.

- **Mark safe** adds a whitelist decision. **Confirm threat** adds a blacklist decision. Check the target in **Decision lists**. Depending on the event, a decision can apply to a file hash, host, IP or a connection context. A matching whitelist entry takes priority over the automatic policy. It does not override a manual firewall rule.
- A local online classifier adjusts related risk scores. A LinUCB contextual bandit learns which records should get priority. A match between the original recommendation and the review earns +1, a correction earns -1. Feedback updates review ranking. The AI does not experiment with real access or invent firewall rules.
- Moving a trained entry in **Decision lists** with feedback enabled replaces the training example and replays the rewards. Removing a trained entry there withdraws its stored example. Manually entering an address without any observed case creates policy only. **Mark reviewed without training** simply closes the pending item.
- **AI engine** compares agreement for the latest 20 scored reviews with the preceding 20. It measures agreement with the records you chose to review. Selection bias and mistakes can lower quality. There is no guarantee of steadily increasing accuracy.
- Changes to supported monitoring and detection options teach a separate preference model. Suggestions require your choice. Baseline learning and reinforcement learning have separate switches. **Reset learning** clears model state, training examples and preferences but preserves explicit lists, traffic history, router settings and firewall rules.

## IDS and support files

The [operations guide](docs/OPERATIONS.md) covers Snort 3, Suricata, a local indicator file, adapters, protection, family setup and recovery. The separate **NetScope-Snort-Lab-x64.tar.gz** is an optional offline Linux kit with verified Snort and LibDAQ source archives, build scripts and a harmless example rule. A maintained production rule set and a separate IDS installation are required for real Snort alerts. The [lab instructions](packaging/snort-box/README.md) list the build dependencies.

## Privacy and removal

Live metadata, model state, lists, settings and labels use a local SQLite file. Windows uses `%LOCALAPPDATA%\NetScope\traffic.sqlite`. Linux uses `$XDG_CONFIG_HOME/NetScope/traffic.sqlite` or `~/.config/NetScope/traffic.sqlite`. You can specify `--db`. Treat databases, exports, browser pairing files, reports and backups as private. Stop the monitor before backing up. The data is not encrypted by the application. Use OS protections and disk encryption.

Traffic, counters and audit records default to seven days. Lowering retention can purge older records immediately. Rules, decisions, training examples, learned weights and settings have separate lifetimes. A host name, device address, process name or IDS message can reveal private activity. Live mode stores metadata rather than raw packets. There is no remote AI training. Protection can contact two public HTTPS list sources. The browser companion communicates locally. A paired router receives local management requests only.

Before removing the program, resume any paused devices, remove manual host blocks and remove paired browser extensions. Then stop monitoring. Use **Installed apps** on Windows, your package manager for a .deb, or `sh ~/.local/share/netscope/uninstall.sh` for a user install. Removing the app preserves your local profile and reports. Delete private data separately only if you no longer need it.

[Build and test](docs/BUILD.md) · [Verification](docs/VERIFICATION.md) · [Third-party notices](THIRD_PARTY_NOTICES.txt)

