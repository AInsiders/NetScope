# NetScope project direction

NetScope is a defensive network monitor for people who want to understand what their Windows or Linux device is communicating with. Keep the main view simple enough for someone who does not know what an IP address or port is. Preserve technical detail in the record for investigation.

## Priorities

1. Watch inbound and outbound activity on the monitored device. Make source coverage, timing, blind spots, event loss and uncertainty visible.
2. Explain the local app, its executable, the other endpoint, likely service, connection result, evidence and a practical next step. Separate facts from inferences. Avoid guessing which browser tab, script or document initiated a request.
3. Keep searchable local history, advanced filters, clear toggles and user control over retention. Protect private metadata. Keep application paths out of ordinary CSV exports and learning examples.
4. Ingest and explain Snort and Suricata alerts. Connect corroborating IDS evidence to observed activity without treating a coincidental IP match as proof.
5. Learn a normal baseline and improve alert ranking with explicit feedback. Detect and surface unfamiliar patterns, potential phishing and possible novel attacks for review. Keep adapting when detailed profiles rotate. Let people correct training without changing access. Test local file models on later, independent data and disclose misses and false alarms. Avoid promises to recognize every zero-day.
6. Give the user explicit control over allow and block decisions. Require strong evidence for automatic enforcement, limit its scope, explain it and allow undo. Keep monitoring and enforcement independent.
7. Prioritize the current device. Show nearby NetScope PCs on trusted networks. Require matching-code approval on both PCs before sharing app summaries. Allow automatic reconnection only with verified keys. Keep app-level controls explicit and locally revocable.
8. Require Windows administrator approval for installation and removal. Require a unique local secret at launch. Protect saved metadata and credentials separately, with no fallback or recovery secret. Never hide the program from Windows or override the local administrator.

## Engineering boundaries

The current desktop package targets Windows x64. Preserve the shared engine and Linux compatibility while working toward comparable native coverage. State separately what has been built, what has been tested with fixtures, and what has been verified on a live platform. Keep the repository and releases private unless the owner changes that instruction.
