# How NetScope learns and checks Windows apps

## Start with the evidence

Choose a connection in **Traffic log** or **Threats**. Check the app, file location, direction, remote address and reason. A backup job can visit many computers quickly. A legitimate updater can reconnect on a schedule. Check those explanations before you change network access.

- **Looks normal** or **Looks suspicious** teaches the AI how to rank similar activity. It leaves access, the alert and its original evidence alone. Choose **AI learning** to undo a mistaken lesson.
- **Mark safe** and **Confirm threat** are decisions about a particular address and service, domain or fingerprint. These decisions can affect protection. Use **Decision lists** or withdraw a learned decision to correct it. A separate app approval is managed under **Protection**.
- **Check app** examines the program file on disk for a current, identifiable Windows connection. To check a file you select yourself, use **Threat library → Check file**. To search a note name, suspicious extension or family, open **Ransomware**. To research a behavior such as file encryption, open **Malware profiles**.
- Keep unfamiliar files closed. Review the publisher, path and timing and use up-to-date antivirus. A fingerprint hit, a familiar name and a model warning are different kinds of evidence. No result certifies safety. If files are unexpectedly being encrypted, [isolate the affected device and contact your support team](https://www.cisa.gov/stopransomware/ransomware-guide). Keep backups disconnected.

## What adapts locally

**Normal activity.** NetScope learns from eligible, unflagged observations and uses the direction and kind of service to summarize activity. Older detailed peer and service profiles rotate out as space is needed. Long-term totals and learned rate estimates persist in the local learning profile. A traffic type needs 25 completed active minute samples before its rate can produce a surge warning. Gaps, paused monitoring, clock uncertainty and short-lived connections can affect coverage.

**Unfamiliar behavior.** Local rules flag unusual connections across devices, regular reconnects, unusual port activity and sudden bursts. These checks can draw attention to an unknown address without a database match. They describe observable activity. They cannot prove file access, encryption, exploitation or who was at a computer.

**Feedback.** The local recommendation policy uses contextual bandits, a form of reinforcement learning. A review rewards agreement with the presented recommendation by +1 and penalizes disagreement by −1. A pattern lesson changes the review priority of similar traffic by up to 15 points. It cannot start a filter, erase evidence, train itself from a guess or lower the recorded severity. No randomized access decisions are tried on real connections. The separate reviewed-decision model learns correlations and can influence future anomaly scores. Withdrawing a learned decision recomputes the policy from the remaining examples.

Pattern feedback has no fixed lifetime quota. New feedback for a behavior discounts its previous rewards by 2% per lesson. The most recent 100 lessons can be individually undone. Older lessons are folded into a summary without names, addresses or file paths. The active model keeps up to 40,000 peer profiles, 8,192 service profiles and 20,000 feature weights, replacing old or weak entries to keep learning. Saved access decisions and rules have separate safety limits and are never silently evicted for training. **Reset learning** clears learned state and examples. Manage saved decisions, approvals, history and pairings separately.

## What stays fixed until an update

The Windows file classifier and file fingerprint library ship with the app. Only network baselines and reviewed feedback adapt on this PC. The model cannot learn that a file is safe from how often it runs. Windows checks do not execute the file or upload its contents. A manual picker computes a SHA-256 digest and, for supported files, 132 numeric measurements locally. The embedded model scores those measurements when a fingerprint is unfamiliar. A fingerprint match takes precedence. The exact digest can also be looked up on its own.

The model uses conventional x86 and x64 Windows headers and byte statistics, including for supported .NET programs. The reader can fall back to a fingerprint alone for unusual formats or damaged headers. The file limit is 256 MiB. Archives, PDFs, scripts, memory-only activity and unsupported formats have no comparable structural model here.

**AI learning → Check network apps automatically** is off initially. With your consent, a background worker checks verified program files seen on live connections while the required settings are enabled. It reads one at a time on local fixed drives. A changed, inaccessible, large or unidentified file can be skipped. Successful checks are normally reused for 12 hours within a session. Overload or simultaneous manual checks can delay or skip work. Warnings go to **Threats** for review. The session totals count checks and warnings that occurred. Live threat totals count only unresolved items. These checks never automatically block, delete or quarantine files. They complement endpoint protection.

## Measured file-model performance

These are model-only results on historical [EMBER2024](https://huggingface.co/datasets/joyce8/EMBER2024) feature records, with fingerprint lookup bypassed. They measure neither the entire app nor the likelihood that a warning on your PC is correct. Windows records were split by time. Each SHA-256 digest was used in just one partition. The first 48 weeks supplied 2,060,641 distinct training examples, including 1,028,712 malicious records and 12,628 ransomware-tagged records. Four more weeks supplied 165,049 calibration examples. The last 12 weeks supplied 511,020 test examples. The difficult challenge set was evaluated separately.

| Historical test | Low or Balanced | High |
|---|---:|---:|
| Malicious records flagged out of 252,748 | 165,016 (65.3%) | 193,685 (76.6%) |
| Benign records flagged out of 258,272 | 217 (0.084%) | 922 (0.357%) |
| Ransomware-tagged records flagged out of 1,868 | 1,024 (54.8%) | 1,451 (77.7%) |
| Difficult cases flagged out of 4,854 | 982 (20.2%) | 1,590 (32.8%) |

High sensitivity catches more of this dataset and raises more false alarms. Start with Balanced. High also increases the sensitivity of network detection. The ransomware rows are a subset of the malicious test records. Families can overlap between time periods. Labels can be wrong. The 2023–24 collection does not represent today's threat prevalence. Most challenge cases were missed by both settings. The measurements use precomputed metadata and do not test every real-world header parser or the ability to detect zero-days.

## Maintainer verification

Normal builds consume the supplied parameters and require no training. Run `python scripts/verify_snapshot.py` and `node web/scripts/check-file.mjs` from the project root. The Windows build runs both checks. `threatdb/data/file-model.json` records feature names, test counts by format, thresholds and the compressed model digest. `threatdb/data/research.json` records the research snapshot. See [data sources](DATA-SOURCES.md) for license details.

To repeat the study, place the seven named EMBER metadata ZIPs in a fresh cache using the publisher's dataset. Check the hashes in `scripts/ember2024.json`. Use a fresh, isolated Python 3.11 x64 environment on Windows with enough disk for the archives and intermediates. Run from the source root with an empty working directory outside the source tree.

```powershell
python -m pip install --only-binary=:all: --require-hashes -r scripts/training-requirements.txt
$study = Join-Path $env:TEMP 'NetScope-model-study'
New-Item -ItemType Directory -Path "$study\features"
python scripts/file_features.py "$study\cache" "$study\features" Win32_train.zip Win32_test.zip Win64_train.zip Win64_test.zip Dot_Net_train.zip Dot_Net_test.zip challenge.zip
python scripts/train_files.py "$study\features" "$study\candidate"
python scripts/build_research.py "$study\public-metadata" "$study\research" --fetch
```

The trainer averages 24 independently fitted sets of 112 boosted trees via their combined scores. Duplicated digests are assigned to the challenge, test, calibration or training partition in that order of precedence. Identifiers, names, week, behavior labels and family tags are excluded from the feature vector. Low and Balanced use the strictest per-format 99.9th percentile of benign calibration scores. The secondary High option was added after evaluating the original setting, using the 99th percentile on the same calibration records without refitting. Repeat evaluation on independent current data before relying on either threshold in a managed deployment.

The research builder retrieves pinned public indicator metadata only. Omit `--fetch` to work entirely from a verified cache. Compare the candidate reports, input provenance, reader behavior and exported model results before any release. Retain only reviewed artifacts in the source. Keep training caches, environment files, raw records and private user data outside the distribution.
