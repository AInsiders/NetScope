# Windows deployment checklist

Use two authorized, isolated Windows x64 test PCs. Before wider distribution, sign the MSI and application, confirm the signer and record the final SHA-256 checksums. Keep local keyboard access to both machines and obtain permission for monitoring and for each live policy test.

## Installation and access

- Verify the MSI against an independently obtained checksum. Install from a standard desktop with Windows administrator approval. Verify that the executable is under Program Files and the two shortcuts point to the installed product.
- Cancel elevation and confirm that no machine credential is created. Complete setup from an authorized administrator account using a disposable test secret. Never put the secret into command lines, support tickets or deployment logs.
- Try invalid lengths and mismatched entries. Verify that failed unlocks show no private records and that repeated failures delay another attempt. A second launch, a restart of NetScope and a Windows lock must require another unlock.
- Check a valid per-user learning profile from 1.1.x in an isolated upgrade test. Check the approved programs, learned choices and protection preference after migration. Test unreadable data with disposable files only.
- Verify that a standard account cannot remove the machine installation without administrator permission. Check the Windows administrator removal flow. Closing the app must release dynamic filters. Uninstall preserves user data and the verifier. This is not a password recovery mechanism.

## Resolution and block counts

- Use the offline mock session to compare Open threats with the Open filter, including grouped reports. Compare Active blocks with the automatic rules in Protection, including after expiry and Undo.
- Confirm an alert and mark it safe. Check matching alerts, grouped copies, open denials and automatic rules. Repeat for a different app and port on the same address to verify the scope stays narrow. Verify prior verdicts in History.
- Replace a list with a newer verified fixture and confirm that delisted evidence retires. Leave separate IDS evidence and manual confirmations intact. A failed or stale update must not retire alerts.
- Upgrade a test 1.2.0 machine and verify that existing access, learning, approved apps and history survive. Use disposable fixtures and do not export private activity.

## Continuous learning and local file checks

- Exercise new profiles past capacity with synthetic traffic. Confirm recently active entries and long-term totals survive. Confirm the active-minute baseline does not learn a flagged surge. Verify paused monitoring clears partial windows.
- With isolated test records, rate a pattern twice. The second vote must fail. Undo the first, inspect the priority of another similar record and confirm the original alert and access rules were unaffected. Repeat after a restart, after 100 further reviews, with feedback disabled and after a reset.
- Upgrade a disposable 1.2.2 profile and check its decision lists, learning, approvals, preferences, history and lock. Confirm automatic app checks start off. Test opt-in on a lab machine, turn it off during a read and check that no late warning appears.
- Use synthetic headers, damaged fixtures and a benign local program. Check both 32-bit and 64-bit readers. For a replaced, unsupported, inaccessible, remote or oversized program, verify that no unwarranted result is presented. Verify that no file is started, submitted to an external service, quarantined or used to generate a network rule.
- Search for a reported note filename, a behavior reference and a vulnerability associated with ransomware. Verify the distinction between reference material, an exact match and a model warning. Review the historical false-alarm and missed-detection results in [the model guide](LOCAL-DETECTION.md).

## Evidence and privacy

- Use known local test applications for long and short TCP connections, UDP replies, loopback and controlled inbound activity. Compare the observed direction, program path, PID, timestamps and endpoint counters with independent test records.
- Check process exits, shared Windows services, application replacement and unavailable file metadata. Approvals must not transfer to a reused process ID. Display estimates and missing measurements honestly.
- Import the sample IDS fixtures and verify that they do not enforce rules. Review an alert. Check that the model learns only when the corresponding controls are on.
- Confirm that no registry requests are sent without a user selecting the online lookup. Confirm that private and local addresses stay local and that disabling DNS cache matching stops new name associations.
- Close and reopen the app. Verify that earlier records are read-only, that the current session is separate and that clearing history removes the encrypted journal contents without deleting saved learning or rules. Erase any manually exported CSV files after the test.

## Pairing and protection

- On a Windows Public profile, verify that discovery is inactive without a matching local exception. On a controlled Private profile, verify that the same two NetScope IDs appear on the intended adapters. Check that an unknown or unconfirmed PC receives no name or app inventory.
- Compare the eight-digit codes and roles on both PCs. Reject an unwanted request. Confirm both sides on a new request. Reopen both apps and verify automatic reconnect after unlocking, including after a legitimate address change.
- Verify that a manager sees only approved categories of information. It must not receive paths, IP history, browsing details or packet contents. Revoke trust and check that reconnect stops.
- On a dedicated test app, check local grant, remote pause, confirmation, release and local revocation. Verify expiry after loss of reachability, process exit and changes to the monitored file. Never test on a remote-access tool, system component or production app.
- Keep approved-only mode off on production endpoints until a local administrator has tested the 30-second rollback and verified critical business connectivity. Check coexistence with the organization's VPN, endpoint protection and Windows policies. Neither pausing nor releasing a NetScope rule should override existing Windows blocks.

## Bulk approvals

- Use a disposable local test setup with synthetic traffic. Select records on multiple pages and with filters. Check that duplicate service matches are combined, ineligible records are explained, and changing filters clears the selection. Cancel and verify no approvals were added.
- Check incoming matches with a changing sender port. Check the opposite direction, another address, another service port and TCP versus UDP. Verify that only the intended pattern matches.
- Select two same-named applications in different folders. Verify the review shows both paths. Test cancellation, expired choices, changed files, reused process IDs, a stopped process and saved history. Reopen and check the saved list, then remove only the filtered entries.
- In an isolated Windows lab, verify that editing is unavailable during a trial. Check a confirmed session in each direction mode, including an outbound-only edit in incoming mode. Verify that unrelated Windows policy, managed pauses and independent threat rules are unchanged. Check failed updates, storage rollback, loss of the helper and the last applicable approval.

Document Windows and WebView2 versions, the installation scope, expected and observed results, and any gaps. Do not collect private packet data or user credentials in the test report.
