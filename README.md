# NetScope Desktop 1.2.3

A private Windows x64 evaluation build for defensive network monitoring. Read [Getting started](packaging/windows/desktop-start.txt) before installing. This build is unsigned. Use it on an authorized test system and verify the MSI against the release manifest.

## Use the Windows app

Install the machine-wide MSI with Windows administrator approval. Start NetScope normally as the installing administrator, set a 12-digit PIN or a password of at least 13 characters and confirm the Windows setup prompt. There is no recovery code. Each launch requires the secret. Use the lock icon near Settings to protect the window without ending the session.

- **Traffic log** shows observed connections with app location, direction, available Windows transfer events, name hints and plain-language evidence. Saved + live includes up to 30 days, 100,000 records or 64 MiB of encrypted history. Clear history is in Settings.
- **Devices** separates verified NetScope PCs from local Windows neighbor records. Use matching codes on both PCs to pair. A managing PC sees app activity counts. Only the sharing PC can approve specific files for temporary pauses. Private and Domain profiles are eligible automatically. Public profiles require an explicit exception in the app. No Internet relay or discovery scan is used.
- **Protection** uses an elevated helper for Windows network events and short-lived Windows Filtering Platform rules. The main window remains unelevated. Existing Windows policies remain in force. The app does not create a tunnel, change IP addresses, replace a VPN or decrypt encrypted sessions.
- **AI learning** runs locally. The model learns patterns, scores unusual behavior and updates rankings from reviewed decisions. Automatic TCP blocks require confirmed evidence or repeated fresh threat-list matches. A high model score alone cannot start a rule.
- **IDS logs** accepts supported local Snort and Suricata output. No IDS engine, capture driver, remote administration agent, background service or demo launcher is installed.

The in-process WebView2 handler checks a fresh renderer session on each protected API request. The lock uses Argon2id, a random salt, a machine-level verifier and delayed retries. Private files use authenticated encryption plus Windows account protection. The lock cannot prevent Windows administrators from managing the PC, or a user from ending their own process. Closing NetScope stops protection and sharing. Keep antivirus, Windows Firewall and operating system updates enabled.

## Checking apps and teaching the AI

Select **Check app** on a current connection or **Threat library → Check file**. The local model can flag Windows programs that have no matching fingerprint. **AI learning → Check network apps automatically** is optional and initially off. It reads verified local files up to 256 MiB as their connections are observed. Warnings require review. Keep Windows antivirus enabled.

**Looks normal** and **Looks suspicious** teach a pattern without changing access or closing a warning. Open **AI learning** to withdraw a recent lesson or review what the model has learned. For behavior, ransom-note names and file extensions, use **Threat library**. Read [how learning and detection work](docs/LOCAL-DETECTION.md) for measured results, storage limits and missed threats.

## Approving future connections

1. In **Traffic log**, check individual rows or use the checkbox next to **Time** to select the page. You can select across pages, up to 500 records. Monitoring continues while the table stays still. Filtering starts a fresh selection.
2. Choose **Approve connections** for a remote IP, direction, TCP or UDP and service port across apps. For incoming traffic the service port is on this PC. New sender ports still match. An IP can be reassigned to a different device.
3. For broader access, choose **Approve entire apps**. You can also select apps directly in **Applications** or use **Choose app** for an installed executable. Check the exact folder. All local network and Internet addresses and ports are covered for that path, including a replacement file at that path. Different paths with the same filename stay separate.
4. Review the list before confirming. Duplicate matches count once. Missing or unverifiable records are skipped. The app checks again on confirmation. Historical records and imported IDS reports cannot grant access.
5. In **Protection**, search saved permissions, select entries to remove or use **Preview impact** before restricting access. Up to 256 unique permissions are saved locally. You can make changes while the switch is off or after confirming the trial.

**Only allow approved connections** starts off. Saving an approval leaves it off. In **Incoming only** or **Both directions**, future matches pass the approved-only check automatically in the selected directions. Confirmed edits also apply to the running session. During the 30-second trial, finish the trial before editing. Keep at least one applicable permission while the switch is on. Threat blocks, managed pauses and Windows policy remain independent. An approval does not mark an alert safe.

## Understanding the counters

**Open threats** counts pending and confirmed alerts in the selected time window. **Active blocks** counts current NetScope automatic rules across the session. Select a counter to see the underlying items. An expired rule, a duplicate alert or a past Windows denial is never an active block.

Choose **Mark safe** to close matching alerts and release matching automatic blocks, including after a mistaken confirmation. The match follows the decision shown in the review panel. It does not override independent Windows rules, approved-only mode or a pause on a paired PC. **Close report without training** dismisses just one report. **Undo** releases one automatic rule for this session. A confirmed or pending alert can still need review after a rule ends.

A verified fresh list replacement retires alerts based solely on entries that disappeared. An unavailable update cannot clear an independent IDS signal or a user confirmation. **History** preserves original evidence and the latest review status. Saved records from prior sessions are historical and excluded from live totals.

## Build

Use Windows x64, PowerShell 7, Go 1.26.12, Node.js 22.23.1, npm 10.9.8, Python 3.11, go-winres v0.3.3 and WiX Toolset 3.14.1. The initial build downloads dependencies. The desktop needs WebView2. Use a fresh destination directory.

```powershell
.\scripts\desktop-windows.ps1 -Winres 'C:\tools\go-winres.exe' -WixDirectory 'C:\tools\wix'
```

The build verifies dependencies, compiles the UI, runs local tests, checks the embedded database and assets, and builds the MSI. It does not install the program or activate filtering. The standalone executable is a build intermediate. Access enrollment requires the machine installation. Cabinet timestamps and MSI package codes can differ between builds.

## Review and qualification

The only LAN service is a separate bounded NetScope protocol using mutual TLS 1.3 on verified adapters. The dashboard is never served on the network. Matching codes are derived from the negotiated TLS session. Reconnection requires the saved peer key and pairing binding. The renderer cannot supply arbitrary executable paths, firewall targets or shell commands. See [the deployment checklist](docs/WINDOWS-VALIDATION.md) before rolling out to multiple users.

## Source provenance

The Windows branch is derived from the verified private NetScope 1.1.0-source.1 snapshot and new desktop revisions. The original pre-import Git history was unavailable. This is a new desktop build. The source includes shared non-Windows code and offline test fixtures. Example logs and sample captures are excluded from the MSI. See [data attribution](docs/DATA-SOURCES.md), [third-party notices](THIRD_PARTY_NOTICES.txt) and [project goals](PROJECT_GOALS.md).
