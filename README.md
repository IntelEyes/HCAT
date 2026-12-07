# HCAT: Host Compromise Assessment Toolkit

Read-only compromise assessment for Windows and Linux/Unix hosts, with reasoned reports in PDF, HTML and CSV.
GPL-3.0. Author: Mohammad Makchudul Alam ([IntelEyes](https://github.com/IntelEyes)).

This repository holds two releases side by side. Each folder is complete on its own: download or copy one
folder, not files from both.

| Folder | Release | Use it when | Status |
|---|---|---|---|
| [`v2.0/`](v2.0) | **Current** (December 2026) | You are assessing more than one host, want network data (NetFlow, firewall, DNS, SIEM) correlated with host results, need attack paths, timelines, root cause and a response plan, or want to deploy across many hosts from one place | Linux script and HCAT Hub tested; Windows script syntax-checked, test on a non-critical server first |
| [`v1.0/`](v1.0) | First release (December 2026), kept unchanged | You only need the single-host scripts exactly as first published | Linux tested; Windows syntax-checked |

**New users: use [`v2.0/`](v2.0).** It contains everything in v1.0 (same checks and indicators, improved)
plus HCAT Hub and native deployment.

## Which file do I run?

| Task | v2.0 | v1.0 |
|---|---|---|
| Windows host | `v2.0/Run-HCA.cmd` (as administrator) | `v1.0/Run-HCA.cmd` |
| Linux/Unix host | `sudo sh v2.0/run-hca.sh` | `sudo sh v1.0/run-hca.sh` |
| Many Windows hosts | `v2.0/Deploy-HCA.ps1` | not available |
| Many Linux hosts, correlation, dashboard | `python3 v2.0/hub/hcat-hub.py` | `v1.0/hca-merge.py` (ranked list only) |
| Field guide | `v2.0/docs/HCAT-v2.0-Field-Guide.docx` | `v1.0/docs/HCAT-v1.0-Field-Guide.docx` |

Every script prints its version when it starts and records it in every report (`HCA v1.0` or `HCA v2.0`),
so results from the two releases can always be told apart.

## What changed in v2.0

- **HCAT Hub**: correlates many host reports with NetFlow/IPFIX, Zeek, Suricata, firewall, proxy, DNS,
  Windows event and SIEM data; attack graph and paths, infection order, lateral movement, compromised
  accounts, initial access, persistence, file purpose and execution analysis, timeline, root cause (NIST CSF
  2.0), NIST SP 800-61r3 response plan and SP 800-86 forensic record; dashboard with uploads.
- **Native deployment**: SSH push and pull from the hub, `Deploy-HCA.ps1` for Windows fleets, collection
  bundles and checksum-verified bootstrap commands, coverage tracking.
- **Host scripts**: file dossiers with static analysis and execution evidence, optional neutralised samples,
  optional upload, and they no longer flag their own earlier output.

Full details: [`v2.0/CHANGELOG.md`](v2.0/CHANGELOG.md).

## Verifying downloads

Each folder has its own `SHA256SUMS.txt`. From inside the folder: `sha256sum -c SHA256SUMS.txt`
(Linux) or `Get-FileHash <file> -Algorithm SHA256` (Windows).
