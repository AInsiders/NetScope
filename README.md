# NetScope Desktop 1.2.1

A private Windows x64 evaluation build for defensive network monitoring. Read [Getting started](packaging/windows/desktop-start.txt) before installing. This build is unsigned. Use it on an authorized test system and verify the MSI against the release manifest.

## Use the Windows app

Install the machine-wide MSI with Windows administrator approval. Start NetScope normally as the installing administrator, set a 12-digit PIN or a password of at least 13 characters and confirm the Windows setup prompt. There is no recovery code. Each launch requires the secret. Use the lock icon near Settings to protect the window without ending the session.

- **Traffic log** shows observed connections with app location, direction, available Windows transfer events, name hints and plain-language evidence. Saved + live includes up to 30 days, 100,000 records or 64 MiB of encrypted history. Clear history is in Settings.
- **Devices** separates verified NetScope PCs from local Windows neighbor records. Use matching codes on both PCs to pair. A managing PC sees app activity counts. Only the sharing PC can approve specific files for temporary pauses. Private and Domain profiles are eligible automatically. Public profiles require an explicit exception in the app. No Internet relay or discovery scan is used.
- **Protection** uses an elevated helper for Windows network events and short-lived Windows Filtering Platform rules. The main window remains unelevated. Existing Windows policies remain in force. The app does not create a tunnel, change IP addresses, replace a VPN or decrypt encrypted sessions.
- **AI learning** runs locally. The model learns patterns, scores unusual behavior and updates rankings from reviewed decisions. Automatic TCP blocks require confirmed evidence or repeated fresh threat-list matches. A high model score alone cannot start a rule.
- **IDS logs** accepts supported local Snort and Suricata output. No IDS engine, capture driver, remote administration agent, background service or demo launcher is installed.

The in-process WebView2 handler checks a fresh renderer session on each protected API request. The lock uses Argon2id, a random salt, a machine-level verifier and delayed retries. Private files use authenticated encryption plus Windows account protection. The lock cannot prevent Windows administrators from managing the PC, or a user from ending their own process. Closing NetScope stops protection and sharing. Keep antivirus, Windows Firewall and operating system updates enabled.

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
