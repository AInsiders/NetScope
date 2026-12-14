# NetScope Desktop 1.1.2

This source archive builds the local Windows x64 edition. See [Getting started](packaging/windows/desktop-start.txt) for controls, limits and local profile storage.

The Windows entry point is `desktop_windows.go`. It serves the bundled interface through an in-process WebView2 handler. It has no browser server, demo launcher, packet capture driver, scanning worker or startup service. The codebase also contains shared components, the upstream non-Windows entry point and offline test fixtures. None of the example logs or sample captures are installed.

## Build

Use a fresh extraction on Windows with PowerShell 7. Tools used for the verified build were Go 1.26.12, Node.js 22.23.1, npm 10.9.8, Python 3.11, go-winres v0.3.3 and WiX Toolset 3.14.1. The normal desktop runtime needs WebView2. WiX is optional for the portable application. The initial build downloads pinned Go and npm dependencies if they are missing from cache.

```powershell
.\scripts\desktop-windows.ps1 -Winres 'C:\tools\go-winres.exe' -WixDirectory 'C:\tools\wix'
```

The script verifies dependencies, compiles the app and runs offline tests. Its final executable check verifies the local database and embedded interface without starting monitoring or filtering. It never installs the software or enables protection. The output directory must be new. The WiX per-user directory notices are expected. MSI package identifiers and cabinet timestamps can vary on a rebuild.

## Review and release

The native helper uses Windows elevation, a private local pipe, real-time Windows network metadata and short-lived Windows Filtering Platform sessions. The renderer cannot submit a command, an arbitrary program path or an arbitrary firewall target. Approved-only restrictions are separate from automatic protection and require a timed confirmation. No driver or privileged background service is installed.

Review the desktop tests before shipping changes. Use an isolated Windows test machine to exercise live filters, recovery, network interruptions, declined elevation and service restarts. Code signing and live enforcement qualification are separate from local compilation. Do not use the source archive as an installer.

## Source provenance

This is a Windows desktop derivative of the private NetScope 1.1.0-source.1 package, with new local revisions. The original Git history is unavailable. This local Windows build is unsigned and has not been published. Third-party notices and bundled data attribution are included.
