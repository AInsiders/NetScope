# What is in the library

This release contains a local snapshot prepared on 13 December 2026. The database contains hashes, names, labels, hostnames and IP addresses. There are no malicious executable samples in the package. Searching a record does not contact the listed site or address.

| Source | Included data | How NetScope uses it |
|---|---|---|
| [EMBER2024](https://huggingface.co/datasets/joyce8/EMBER2024) | 1,622,315 unique SHA-256 digests with a malicious label. 5,474 named families, with some files unlabeled by family | Exact checks of a selected file, newly completed files in the watched directory, and file hashes supplied by supported IDS events. |
| [HaGeZi Threat Intelligence Feeds](https://github.com/hagezi/dns-blocklists) | 837,364 domains and 35,108 addresses in the initial snapshot | Matches against visible hostnames and peer addresses. Protection mode can refresh these two lists. With browser threat blocking enabled, the paired companion also uses the current domain list. |
| [MITRE ATT&CK](https://attack.mitre.org/) and [MISP Galaxy](https://github.com/MISP/misp-galaxy) | 4,558 records from MITRE malware entries and the MISP Malpedia name and alias cluster | Searchable reference, with overlaps between sources. Names alone never cause blocks. |
| [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | 1,826 public entries from catalog 2026.12.11 | Search by CVE, vendor and product. This catalog does not inspect installed software. |
| [HaGeZi category lists](https://github.com/hagezi/dns-blocklists) and NetScope selections | 106,620 adult entries, 97,378 gambling, 8,079 social, 41 gaming and 39 video | Only for the optional parental controls. These sites do not train the malware model or trigger firewall actions. |

File coverage includes 963,225 Windows 32-bit, 320,814 Windows 64-bit, 160,829 .NET, 128,256 Android APK, 32,805 PDF and 16,386 ELF fingerprints. The underlying EMBER collection covers 2023–2024. Its research labels can have mistakes. Matching requires the exact same bytes. Modified files and newly discovered threats may be missed. Treat each positive as evidence to investigate with current antivirus software. A negative result does not certify that a file or website is safe.

The local file index, names, vulnerability catalog and family categories change when you update NetScope. The network lists alone can refresh independently. The initial counts above remain the baseline even when downloaded lists have a newer date. Unknown or stale indicators cannot independently trigger automatic host blocks. The browser removes stale feed entries on a sync or local alarm once the list reaches 72 hours. Personal domain decisions and family restrictions are independent of feed age.

## Licensing and reproducibility

- EMBER2024 is distributed under Apache-2.0. NetScope filtered the 13 verified feature metadata archives to malicious labels, extracted identifier and classification fields, removed duplicates and made a binary lookup table. See Robert J. Joyce, Gideon Miller, Phil Roth, Richard Zak, Elliott Zaresky-Williams, Hyrum Anderson, Edward Raff and James Holt, [EMBER2024 – A Benchmark Dataset for Holistic Evaluation of Malware Classifiers](https://arxiv.org/abs/2506.05074), KDD 2025.
- HaGeZi data is distributed under GPL-3.0 with the upstream disclaimer. The release contains the original unmodified text files compressed losslessly. The family companion includes these category source lists beside their converted browser rules. The corresponding original data, conversion code and full license are in NetScope-source.zip under threatdb/data, threatdb/licenses, threatdb/categories.go and companion.go. Retain the relevant licenses and source data when redistributing these lists.
- The MITRE records have been reduced to identifiers, names, aliases, platforms and update dates. © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation. ATT&CK is a registered trademark of The MITRE Corporation.
- MISP Galaxy JSON names and synonyms and the CISA public catalog are used under CC0 1.0. Descriptions have been reduced to the fields used by the dashboard. Inclusion does not imply endorsement.
- The accompanying third-party notices contain the license texts. The versioned release includes the exact output index and checksums, source links and verified input hashes in threatdb/sources.json, threatdb/data/manifest.json and scripts/ember2024.json. Some upstream lists change each day. A fresh copy may have different bytes.
- When a local browser is paired, its optional threat blocking receives converted hostname groups from the current HaGeZi domain list and user decisions. The initial source and license are in the source archive. For a refreshed feed the unmodified source is retained in the local SQLite network_cache row as gzip. The conversion is implemented in browser_guard.go. Hostname checks use the browser’s declarative rules, without sending browsing history to NetScope.
- The reserved host and text file provided for offline testing are separate synthetic indicators. They never trigger host blocking. Demo actions always use simulated rules.

## Windows desktop address context

The offline address index is generated by `scripts/build_networkdata.py`. `networkdata/manifest.json` records the retrieval sources, SHA-256 digests, dates, record counts and artifact digests. The desktop does not send observed connections to the data publishers.

- [IPtoASN](https://iptoasn.com/) combined IPv4 and IPv6 routing table, dated 2026-11-01. Released by the publisher under [Open Data Commons PDDL 1.0](https://opendatacommons.org/licenses/pddl/1-0/). The compiled index covers 579,453 ranges and 86,901 network labels. Routes can change. A country code describes registration data and cannot establish the location of a device or its user.
- [IEEE Registration Authority](https://regauth.standards.ieee.org/standards-ra-web/pub/view.html) public MA-L, MA-M and MA-S assignments, checked 2026-12-14. The index associates 54,087 hardware prefixes with registrant names. Registrations are informational. Locally administered addresses are excluded from vendor inference.
- IANA special-purpose IPv4 and IPv6 registries and [RDAP bootstrap data](https://data.iana.org/rdap/) are used to exclude special destinations and select regional address registries. Clicking a live registry lookup after reviewing the disclosure sends the chosen public IP to the named registry. Registry operators receive the normal connection metadata of that request.

Local neighbor and DNS caches can be incomplete, shared, randomized or stale. They are separate from the TLS keys used to authenticate paired PCs. The Windows desktop does not enable the upstream companion, browser integration or router-control components.

