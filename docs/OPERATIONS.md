# Traffic, protection and recovery

## Start with a sample

Use **Offline Replay** in the Windows Start menu or run the following in the Linux release directory.

~~~
./netscope --pcap examples/offline.pcap --local-ip 192.0.2.25,2001:db8::25 --port 0 --open
~~~

This capture contains ordinary synthetic DNS traffic, a deliberately suspicious example hostname and an IPv6 exchange. There are no requests to those names or addresses. Look for **verify-account-login.example** in the traffic log. Examine the event time, DNS resolver, query and reason. A warning about a queried hostname is a reason to review the name. Blocking the DNS resolver itself could disrupt unrelated lookups.

Use **Snort IDS → Import log** with **snort3.ndjson** to inspect the real Snort test result. Use **alerts.ndjson** for additional sample Snort and Suricata alerts. Imports preserve available timestamps and cannot trigger automatic firewall rules. Select **All time** to review historical records. The importer accepts files up to 8 MiB and lines up to 256 KiB.

## Connect existing IDS software

The Windows **Monitor** shortcut supports **Snort IDS → Choose log** for a local fixed drive. Select a trusted Snort JSON or fast alert file, or a Suricata EVE JSON log. Each launch requires a new selection. To connect a fixed file at startup, substitute your own log path.

~~~powershell
& "$env:LOCALAPPDATA\NetScope\NetScope.exe" --observe --open --ids-log "C:\Snort\log\alert.ids"
~~~

On Linux the equivalent is

~~~sh
./netscope --observe --ids-log /var/log/suricata/eve.json --open
~~~

The log watcher starts at the current end, buffers incomplete lines, and handles detected rotation or truncation. The IDS switch stops and resumes the watcher. Resuming starts at the new end. Import any missed alerts separately. Turning off the watcher leaves external software running. Check **Settings → System health** for data source errors and rejected lines.

Snort JSON should include the protocol, timestamp, source and destination addresses and ports or address/port pairs, a rule identifier or message, priority and action. The integrated Snort 3 command selects these fields. Suricata EVE events need an alert object. Non-alert EVE records are skipped. The app interprets Snort local timestamps in the monitor's timezone. When no year is present it infers the most recent plausible year. Invalid timestamps use reception time for display and cannot initiate auto-blocking.

## Run an installed Snort 3

The command below uses your trusted Snort 3 configuration and the harmless rule against the supplied file. Use your local config path. Set SNORT_LUA_PATH to the directory containing snort.lua and its included files if required.

~~~sh
./netscope --pcap examples/offline.pcap --local-ip 192.0.2.25,2001:db8::25 \
  --snort-config /etc/snort/snort.lua --snort-rules examples/offline.rules --port 0 --open
~~~

For a prepared Linux host with packet-capture permission, a passive Snort 3 process can read one named interface.

~~~sh
./netscope --live --iface eth0 --snort-config /etc/snort/snort.lua --open
~~~

The config must load appropriate, maintained production rules. **--snort-bin** specifies the executable if needed. NetScope reads JSON alerts from the process. The IDS switch starts and stops only that managed child. Use either a managed process or a watched log. Do not point a privileged process at an untrusted executable, configuration, rule file or log. The Windows installer includes the log reader. Snort, Npcap and commercial rules are separate.

## Trusted indicators

Use **--indicators** with a trusted local UTF-8 text file. Each line contains one exact IP address or one exact domain without a URL scheme or path. A hash mark starts a comment. Entries are read at launch. Domains are matched case-insensitively against visible names. A domain match alone cannot block its resolver. IP reputation can change, so review stale lists and shared services carefully. No reputation lookup leaves this computer.

## Host coverage and dependencies

Use **NetScope System Check** or `netscope --doctor` to see the local prerequisite report. It does not install software, open a live capture or contact the router. Missing optional components reduce the available coverage. In a live session, use **Settings** to check the active data source and any permission messages.

| Feature | Windows 10/11 x64 | Linux x86-64 |
| --- | --- | --- |
| Dashboard, storage and AI | Current desktop browser, Windows shell and local per-user data directory. | Current browser, writable user config and cache directories. xdg-utils opens the browser and reports. |
| Monitor, Home Network | Windows IP Helper. TCP application name and PID are optional. | Readable procfs network counters and TCP tables. Process attribution is unavailable here. |
| Host packet capture | A separately installed, authorized [Npcap](https://npcap.com/) driver with capture permission. | AF_PACKET and CAP_NET_RAW. |
| Temporary blocks | Windows Filtering Platform, Base Filtering Engine and administrator rights. | nftables utility, kernel timeout sets and CAP_NET_ADMIN available to nft. |
| Manual IP blocks | Administrator rights, Defender Firewall, Windows PowerShell and NetSecurity. | iptables and/or ip6tables with effective network administration privileges. |
| Browser and family rules | Chrome or Edge 120+ with local extensions permitted. | Same browser requirements and permission for local extensions. |
| Live IDS | Existing readable alert log or a separate Snort 3 installation with DAQ and trusted rules. | Same. The optional Linux lab includes source archives for a local offline build. |

The Linux .run installer needs sh, awk, coreutils, tar, gzip, a writable home folder and a location where temporary programs may execute. It uses /tmp. On systems that prohibit this, extract the Linux portable archive under your user account and launch `./install.sh`. The prebuilt executables include the web app, Go runtime and SQLite driver. They do not require Node, Python or a standalone SQL server.

**Monitor** samples adapter totals and the OS TCP table about every two seconds. It estimates direction and can miss short sessions. It has no per-connection byte measurement or UDP connection inventory. Aggregate counters can include UDP or traffic that never appears in the connection log. **Home Network** adds automatic device review and optional router pairing to this observation mode.

**Packet mode** groups inbound and outbound IP traffic into short flow summaries. To select only one adapter use `--iface`. With no selection the monitor uses available adapters and can fall back to OS statistics when capture is unavailable. Loopback is excluded. Some virtual or tunnel adapters can double-count bytes. Hostname extraction is limited to visible protocols, such as DNS and supported TLS handshakes. No TLS decryption is performed. Other computers' sessions are not automatically visible to this computer. For a device inventory, read [Home network](HOME-NETWORK.md).

## Automatic and manual enforcement

**Use Monitor whenever losing connectivity would interrupt your work.** Real blocking always carries some risk. Use Protection only from a computer you administer with local console access. No installer grants elevated permissions or changes the network.

On Windows, use **NetScope Protection** as administrator. On Linux, use a verified administrator-controlled installation with nftables and appropriate privileges. Never elevate a binary, configuration or script that other users can modify. The per-user Linux launcher can run monitoring and download checks without elevated privileges. The dashboard displays unavailable protections. If running as a different account, recheck the selected profile, downloads folder and browser pairing.

The following commands show how to exclude management addresses for a locally administered session. Replace the example addresses with the real addresses of systems you rely on. The `--protect` option accepts comma-separated individual addresses or CIDR ranges. It applies to host IP blocking and device pause checks, and does not change browser rules.

~~~powershell
& "$env:LOCALAPPDATA\NetScope\NetScope.exe" --autopilot --protect "192.168.1.1,192.168.1.10" --open
~~~

~~~sh
/usr/bin/netscope --autopilot --protect 192.168.1.1,192.168.1.10
~~~

- The Protection launcher starts **Auto-block**, the local download watcher and network list refresh enabled by default. It remembers when you pause these options. Check **Settings** and **Firewall** to verify the current session. With missing permissions, real enforcement can be unavailable even while traffic is observed.
- An automatic rule applies to one eligible public peer, one service port and one direction of **new TCP connections** for ten minutes. It is a response to observed evidence, so the first connection can get through. A new event can qualify for another rule. One active automatic rule per peer, at most eight new rules per minute and 64 active rules bound the impact.
- Possible immediate triggers include matching user blacklist decisions on eligible activity, trusted local indicators, combined current hostname and IP evidence, or an exact listed file hash supplied by a live supported Suricata event. A listed IP or an outbound listed hostname alone, or a critical IDS alert alone, normally requires matching evidence at distinct times within two minutes. Family decisions, anomalies, AI scores, URL appearance and a DNS query alone cannot trigger an automatic TCP block.
- The app protects detected TCP peers present at startup. It excludes private and reserved addresses, this machine, name-resolution ports and several common management services from automatic blocking. If the startup connection snapshot cannot be read, temporary blocking is unavailable. No exclusion list can anticipate all dependencies. Shared cloud endpoints and remote access can still be affected.
- **Trust IP** exempts the peer from future automatic host action. A whitelist match can release a related automatic block. Neither can override manual or third-party firewall rules. **Block IP** is a separate, broader manual action for one address in both directions. A manual block can interrupt active traffic and can outlast the app.
- The advanced `--live --firewall` mode enables manual controls. Its automatic switch begins off. The separate `--autopilot` launcher is the default-on protection mode.

## Downloads and network lists

The watcher starts with an inventory and checks **new or changed files** at the top level of the monitored folder. It does not scan your whole disk or retroactively check existing files. It skips incomplete downloads, symlinks, nonregular files, empty files and files larger than 256 MiB. It checks a stable version before reporting the SHA-256 result. Large directories over 25,000 entries or a folder your account cannot open can disable this feature. Choose a trusted absolute folder with `--watch-dir` if needed. Use a local folder, particularly in an elevated session.

A positive hash is a reason to review a file with up-to-date endpoint protection. NetScope never runs or deletes files. A file might run before the watcher sees it. The bundled file database, categories and descriptive catalogs change when you update the app. See [data sources](DATA-SOURCES.md).

In Protection, the optional updater uses HTTPS for the full HaGeZi [domain list](https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.txt) and [IP list](https://raw.githubusercontent.com/hagezi/dns-blocklists/main/ips/tif.txt). It checks for a refresh after eight hours and validates size, format, date and counts before replacing the pair. No individual queries for observed hosts or files are sent. If an update fails, the last usable list stays available. Shared network indicators older than 72 hours are for review only. An offline system or incorrect clock can therefore reduce protection. Use the refresh control in Protection to retry.

## Browser and parental controls

The paired NetScope Family companion runs in a specific Chrome or Edge profile. Its two switches are independent. **Threat site blocking** defaults on for a new pairing. **Website restrictions** default off. Neither takes effect in a browser until you install the companion there. If you only need family rules, turn off Threat site blocking and save before pairing.

1. Start Monitor, Home Network or Protection on a stable local port. The default is 7331. Open **Parental controls** and set a 6 to 12 digit PIN. The same PIN authorizes the protected Home Network actions. Use a unique PIN. Five incorrect attempts lock access for five minutes. Unlocked access expires after five minutes.
2. Choose categories, enter custom hostnames one per line and select **Use schedule** if appropriate. Choose the days on which a window **starts**. A Sunday 21:00 to 07:00 window ends Monday morning. The browser uses its local clock. Up to eight windows and 100 entries per custom list are supported. Exceptions include subdomains and take priority over category and custom family restrictions.
3. Try a hostname, weekday and time under the preview. The preview checks family policy without visiting a site. It evaluates the unsaved edits and does not test separate threat rules. Select **Save changes**.
4. Open **Setup guide**, download the private NetScope Family ZIP and extract to a permanent local folder. Only if local extensions are permitted, open **Extensions** in Chrome or Edge, choose **Developer mode → Load unpacked**, and select the folder containing manifest.json. Follow your organization's policy if developer mode is unavailable. Do not share the ZIP or its contents.
5. Open NetScope Family and choose **Check for changes**. Confirm the expected status in the extension. Policies normally sync within a minute. The first use can take longer to compile the site list. Keep the same dashboard port. The status in NetScope reflects the most recent local sync, so verify each profile individually.
6. To test a harmless rule, restrict `example.invalid` and add `study.example.invalid` as an allowed site. Use **Check family rules**. The second name is an exception. Remove the example entries when finished.

**Threat site blocking** applies outside family hours. It uses the current local domain list and supported domain entries from **Decision lists**. Browser blocks include subdomains. A whitelist exception takes a name out of the matching group. A separately listed child can still be blocked. A family permission cannot override a threat block. Conversely, a whitelist decision cannot override family restrictions. Host IP rules, service contexts and file hashes do not become browser domain rules.

The browser enforces navigation and embedded-frame rules locally. The extension needs storage, alarms, declarative network rules and access to its loopback synchronization endpoint. The paired file contains a private key for authenticated policy sync and a copy of family site preferences. It contains neither the parent PIN nor the dashboard access token. NetScope does not receive visited URLs or browsing history from the extension.

During an outage, the last verified family policy and personal domain list can remain active. Expired community entries are removed on the next browser alarm or sync. A suspended profile may delay updates. A profile using an old port or profile database must be paired again. To remove these controls, switch both off, save, verify sync, then remove the extension from each profile. Changing the parent PIN does not revoke previously paired extensions. A local user able to remove extensions, use another browser or edit the local profile can bypass these controls. They do not cover other devices or all apps.

## Recover access or uninstall

- **Temporary host block** — Open **Firewall** and remove the temporary rule. Check **Decision lists** for repeat triggers. Pausing Auto-block requests removal of temporary rules. Ctrl+C ends the session. Dynamic Windows filters are owned by the process, and Linux uses timeout sets so individual elements expire even after an abnormal exit. Verify actual host status if a change fails.
- **Manual host rule** — Remove the individual managed rule in **Firewall** with appropriate privileges. Manual IP rules can survive program shutdown. Linux managers or reboots can also change OS rules independently. Keep the originating database until you have checked the system firewall.
- **Browser rule** — Check **Parental controls** and **Decision lists**, save the correction and refresh NetScope Family. Closing the local program alone does not remove browser rules.
- **Paused network device** — Use **Home network → Paused → Resume**. When unavailable, use the router's own app or settings. Review any other schedules or access profiles there.

For a complete removal of **recorded NetScope host blocks**, first stop the running process. Use the same OS identity, database and necessary OS privileges. If you used `--db`, supply that same path. Only use these commands when you intend to release all recorded NetScope blocks.

~~~powershell
& "$env:LOCALAPPDATA\NetScope\NetScope.exe" --live --firewall --unblock-all
~~~

~~~sh
/usr/bin/netscope --live --firewall --unblock-all
~~~

These commands do not change the router, other security products or browser policies. After recovery, uninstall using the same installation method. Preserve a private backup if you need the local history.

