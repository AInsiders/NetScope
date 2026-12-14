# NetScope 1.1.0

A local dashboard for Windows 10/11 x64 and Linux x86-64. Review inbound and outbound activity, monitor Snort or Suricata, check new downloads and use your decisions to improve alert ranking. The local AI, indicator database, web UI and SQLite storage are built in. You do not need an AI account, API key or separate database server.

**First time here?** Read the [three-page quick start](docs/NetScope-Quick-Start.pdf). Use **NetScope Home Network → Router setup → I’m not sure → Show me how** for help with an unfamiliar router.

## Install once

| System | File | How to start |
| --- | --- | --- |
| Windows 10 or 11, 64-bit | `NetScope-Setup-x64.msi` | Open the MSI and use the NetScope folder in Start. It installs under `%LOCALAPPDATA%\NetScope` for this user and runs 14 offline checks. |
| Debian or Ubuntu, amd64 | `NetScope-Setup-Linux-x64.deb` | Open with the software manager, or run `sudo apt install ./NetScope-Setup-Linux-x64.deb`. It installs `/usr/bin/netscope` and desktop launchers. |
| Other x86-64 Linux desktops | `NetScope-Setup-Linux-x64.run` | In the download directory, run `sh NetScope-Setup-Linux-x64.run` as a normal user. It checks and installs under `~/.local`. Add `--check` to run the checks without installing. |
| Portable Windows or Linux | `NetScope-Windows-x64.zip` or `NetScope-Linux-x64.tar.gz` | Extract first. On Windows use the named command files. On Linux use `./start.sh` to observe or `./netscope --home --open` for the router wizard. |

These are unsigned local builds. Use a trusted copy, compare the hashes with `SHA256SUMS.txt` and follow your normal software security policy. For Windows, `Get-FileHash .\NetScope-Setup-x64.msi` reports SHA-256. On Linux, `sha256sum NetScope-Setup-Linux-x64.run` reports the installer hash. A checksum checks the bytes, and does not establish the publisher’s identity.

Setup adds no packet driver, scheduled task, service, browser extension, firewall rule or router setting. No monitoring starts at boot. Use the **Monitor** launcher during a remote session. Avoid changing a network driver, firewall, browser filter or router that your connection relies on.

## Choose a mode

Open **NetScope System Check** first for a local dependency report. The dashboard opens in your default browser. Keep the console open and keep the private link secret. Each live or replay session uses a new access key and listens only on loopback. Use Ctrl+C in the console to stop before switching modes. One live instance at a time can use a given profile.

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

The [operations guide](docs/OPERATIONS.md) covers Snort 3, Suricata, a local indicator file, adapters, protection, family setup and recovery. **NetScope-Snort-Lab-x64.tar.gz** is an optional offline Linux kit with verified Snort and LibDAQ source archives, build scripts and a harmless example rule. A maintained production rule set and a separate IDS installation are required for real Snort alerts. The [lab instructions](packaging/snort-box/README.md) list the build dependencies.

## Privacy and removal

Live metadata, model state, lists, settings and labels use a local SQLite file. Windows uses `%LOCALAPPDATA%\NetScope\traffic.sqlite`. Linux uses `$XDG_CONFIG_HOME/NetScope/traffic.sqlite` or `~/.config/NetScope/traffic.sqlite`. You can specify `--db`. Treat databases, exports, browser pairing files, reports and backups as private. Stop the monitor before backing up. The data is not encrypted by the application. Use OS protections and disk encryption.

Traffic, counters and audit records default to seven days. Lowering retention can purge older records immediately. Rules, decisions, training examples, learned weights and settings have separate lifetimes. A host name, device address, process name or IDS message can reveal private activity. Live mode stores metadata rather than raw packets. There is no remote AI training. Protection can contact two public HTTPS list sources. The browser companion communicates locally. A paired router receives local management requests only.

Before removing the program, resume any paused devices, remove manual host blocks and remove paired browser extensions. Then stop monitoring. Use **Installed apps** on Windows, your package manager for a .deb, or `sh ~/.local/share/netscope/uninstall.sh` for a user install. Removing the app preserves your local profile and reports. Delete private data separately only if you no longer need it.

[Build and test](docs/BUILD.md) · [Verification](docs/VERIFICATION.md) · [Third-party notices](THIRD_PARTY_NOTICES.txt)

