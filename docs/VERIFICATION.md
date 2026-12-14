# NetScope 1.1.0 source verification

## v1.1.0-source.1

The source preview starts a new Git history. Its first commit preserves all 266 files from the 1.1.0 source package. Recreating that package from the extracted files yielded SHA-256 `ab92f5f64ea00023a3c34fc3ab618f45cdd3cc8c3cee39673d0f4a20267743c8`. The preview adds checkout safeguards and revises the documentation. Its download has a separate checksum.

The [build commands](../README.md#build-from-source) use the embedded assets and Go 1.26.12. Both resulting executable hashes matched the corresponding 1.1.0 build records.

| Build target | SHA-256 of compiled output |
| --- | --- |
| Windows x64 | `83a3276e3949953551939266ca21f421b75d7efd5bcc153f0aa326530cb01a40` |
| Linux x64 | `a2002b912ffdc0563375dfd8fa96a527e4fc3e50ae5a528865a3a79962c11017` |

The following checks passed on the source preview.

- Go verified the modules. Both targets passed `go vet`, application compilation and compilation of all three test packages.
- TypeScript passed `tsc --noEmit`. The npm lockfile audit and Go vulnerability checks on source and binaries reported no known findings at the time of review.
- Four stored threat data hashes and five expanded list hashes matched. The sample capture contained only the expected 86 synthetic packets.

**Deployment limits.** These checks did not execute the application, tests or installers. No binary or installer is distributed in this preview. Before production use, test the source build on the intended Windows and Linux versions in an isolated environment. Verify offline replay, access controls, upgrades, data retention and recovery. Keep live capture and enforcement disabled during initial evaluation. Sign and verify any future distributed executables or installers.

## Historical verification of the packaged editions

Release checks were run on 14 December 2026 in an isolated Linux workspace. The Windows x64 binaries ran under Wine 10. These results validate a local build and synthetic workflows. They do not establish compatibility with an individual physical PC, browser policy or router.

## Reproducible checks

| Area | Evidence |
| --- | --- |
| Linux x64 | Statically linked executable. 72 tests passed with Go race detection, including a 100,000-record synthetic traffic history, offline Snort 3 and PCAP replay. The two private browser fixtures run separately. |
| Windows x64 | 75 tests passed under Wine. Tests included the native log chooser, read-only connection data structures, file hash handling, Windows Filtering Platform rule conditions in memory and a 100,000-record history. The real Snort offline integration ran on Linux. |
| Windows installer | Fresh per-user MSI install, installed binary comparison, eight Start menu targets, guide, data sources, offline samples and System Check were checked. The installer ran [14 offline checks](Windows-offline-test.txt) and created no live traffic database. Upgrade from 1.0 retained the test profile marker. Uninstall removed program files and shortcuts while preserving user data and reports. |
| Linux setup | Tested the per-user .run verification, rejection of a truncated copy, fresh install and reinstall under a temporary home with spaces, five launchers, report, removal and preservation of unrelated files. Validated and installed the .deb with a separate dpkg root and administration database, then removed it. |
| Dashboard | Tested the Linux release and installed Windows program with Chromium. Exercised filters, CSV, pagination, rewards, corrections, library search, sample router controls, family schedules, IDS import, replay and simulated firewall controls. Checked layouts from 320 to 1,920 pixels. |
| Private dashboard | Separate loopback harness tested a private session, parent PIN creation, re-locking, failed browser and router inputs, secure pairing UI, device confirmation and returning to passive inventory. Only the device side of the connection was simulated. |
| Browser companion | Loaded the actual exported ZIP as an unpacked extension in an isolated Chrome for Testing profile. Verified authenticated sync, all five categories, the full current domain index, subdomain exceptions, correction, expiration and disable behavior. Used the browser's local rule tester without visiting listed sites. |
| Gateway support | Protocol fixtures for FRITZ!Box, OpenWrt and UniFi, plus synthetic route and neighbor data. Checked TLS pin mismatch, invalid and conflicting addresses, PIN lock, protected clients, network changes and external release of a pause. No physical router was contacted. |
| Detection | Verified 1,622,315 SHA-256 index entries, 837,364 domain records, 35,108 IPs and all five category sources against the packaged snapshot. Tested replacement and rollback of network data and detection with harmless markers. No malicious binaries were used. |
| Persistence | Reopened an older SQLite schema twice and checked that prior events, model history, decisions and a recorded rule survived migration without another reward. Checked training corrections and concurrent review transactions. |
| Snort | Built Snort 3.13.3.0 and LibDAQ 3.0.29 from the pinned source archives. The generated 86-packet capture produced the expected harmless DNS alert. Verified the result in the dashboard. |
| Dependencies | Go module verification, go vet for both targets, npm audit and govulncheck on source and both binaries completed without a known vulnerability finding at check time. These are point-in-time checks. |
| Release integrity | Compared extracted portable files with the built executables. Rebuilt the Linux and Windows binaries from the source release with cached modules and the same toolchain. Compared their bytes against the portable binaries. The release includes SHA256SUMS.txt. |

## Limits and safe checks on your device

There was no access to a physical Windows PC or the user's router. No real access restrictions, live packet capture, driver changes, DNS changes, startup services or host firewall writes were used to test this release. A simulated firewall match does not measure operating-system enforcement. The tests are functional checks and provide no detection-rate, false-positive or zero-day guarantee.

1. Verify your download and run **NetScope System Check**. Read any missing-component messages before using a live mode.
2. Try **Offline Replay**. Search the traffic log for `verify-account-login`. Review the reason and sample hostname without opening a site.
3. For a real read-only view, use **Monitor**. For the router guide, stop Monitor with Ctrl+C and use **Home Network**. On a computer you must keep online, leave changes to firewall, network, browser and router settings for a locally supervised session.
4. To repeat the offline checks, use **NetScope Offline Self-Test** on Windows or `netscope --self-test` on Linux. See [build and test](BUILD.md) to reproduce the longer tests.

## Example screens

These images contain generated or isolated fixture data.

[Overview](Network-overview.png) · [Review](Review-feedback.png) · [Home network](Home-network.png) · [Router wizard](Router-setup.png) · [Family controls](Family-controls.png)

