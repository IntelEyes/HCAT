# HCAT: Host Compromise Assessment Toolkit

Read-only compromise assessment for Windows and Linux/Unix hosts, with reasoned reports in PDF, HTML and CSV.
GPL-3.0. Author: Mohammad Makchudul Alam ([IntelEyes](https://github.com/IntelEyes)).

This repository holds several releases side by side. Each folder is complete on its own: download or copy one
folder, not files from both.

| Folder | Release | Use it when | Status |
|---|---|---|---|
| [`v2.2/`](v2.2) | **Current** (9 December 2026) | Everyone. Same as v2.1 plus checks for autonomous (agentic, ARTEX-style) attacks, cloud and Kubernetes abuse, this campaign's persistence, a network summary, machine-speed scoring in the hub, and the opt-in containment script `hcat-contain.sh` | Linux scripts, containment and HCAT Hub tested; Windows script syntax-checked, test on a non-critical server first |
| [`v2.1/`](v2.1) | Superseded by v2.2 (8 December 2026) | Kept unchanged for reference. It misses established external connections on Linux (fixed in 2.2) | As v2.2, without containment |
| [`v2.0/`](v2.0) | Superseded by v2.1 (7 December 2026) | Kept unchanged for reference. It can report files from HCAT's own folders as indicators; use v2.1 instead | As v2.1 |
| [`v1.0/`](v1.0) | First release (December 2026), kept unchanged | You only need the single-host scripts exactly as first published | Linux tested; Windows syntax-checked |

**Use [`v2.2/`](v2.2).** It contains everything in the earlier releases (same checks and indicators, improved),
HCAT Hub, native deployment, offline mode, the 2.1 accuracy fixes and the 2.2 agentic-attack checks and containment.

## Which file do I run?

| Task | v2.2 (use this) | v1.0 |
|---|---|---|
| Windows host | `v2.2/Run-HCA.cmd` (as administrator) | `v1.0/Run-HCA.cmd` |
| Linux/Unix host | `sudo sh v2.2/run-hca.sh` | `sudo sh v1.0/run-hca.sh` |
| Contain a Linux host (opt-in, dry run by default) | `sudo bash v2.2/hcat-contain.sh` | not available |
| Many Windows hosts | `v2.2/Deploy-HCA.ps1` | not available |
| Server nobody can log in to | `v2.2/hca-offline.sh` from rescue media | not available |
| Many Linux hosts, correlation, dashboard | `python3 v2.2/hub/hcat-hub.py` | `v1.0/hca-merge.py` (ranked list only) |
| Field guide | `v2.2/docs/HCAT-v2.2-Field-Guide.docx` | `v1.0/docs/HCAT-v1.0-Field-Guide.docx` |

v2.0 and v2.1 are laid out the same way as v2.2 if you need them.

Every script prints its version when it starts and records it in every report (`HCA v1.0`, `v2.0`, `v2.1` or `v2.2`),
so results from the two releases can always be told apart.

## What changed in v2.2

- **Autonomous (agentic) attack checks**, following the FBI reporting on ARTEX and the Barracuda intrusion:
  - accounts created seconds apart
  - spraying followed by an immediate logon
  - machine-speed bursts and fast fan-out to other hosts
  - cloud metadata, secret store and Kubernetes token abuse, and cloud keys in web roots
  - wallet hunting
  - webhook.site exfiltration
  - LLM API calls from shells
  - ARTEX user agents
- **Campaign persistence and network:**
  - rogue UID 0 accounts by name (new `account` indicator type)
  - the port 19443 proxy, overlay VPN sessions and hidden `.cache.*` executables
  - a network summary page
- **HCAT Hub** scores each source address for machine-speed behaviour.
- **`hcat-contain.sh`**: opt-in containment for Linux. It is a dry run by default and acts only on high-confidence items. Everything is archived to `DC_QUARANTINE_<host>_<time>.tar.gz` before it is moved. The assessment scripts stay read-only.
- Fix: 2.1 on Linux did not report established external connections.

Details: [`v2.2/CHANGELOG.md`](v2.2/CHANGELOG.md).

## What changed in v2.1

- HCAT no longer reports its own files: every copy of the toolkit, hub cases and earlier output are found at start-up,
  listed in `raw/excluded-hcat-copies.txt` and skipped by every check.
- Findings about the same artefact, account or address become one **incident thread** with a confidence level;
  single-check items are shown separately as unconfirmed. A **What happened, in order** section groups the threads
  into episodes in host local time.
- New **administrator lockout** checks (ATT&CK T1531) and **hypervisor** checks (Proxmox VE, Hyper-V).
- **Offline mode** (`hca-offline.sh`) for locked-out servers: examine a read-only mounted disk from rescue media.
- Context-aware checks: kernel taint explained by module, distribution backports for CVE-2024-6387, malformed hosts
  lines, system tools at high CPU. Details: [`v2.1/CHANGELOG.md`](v2.1/CHANGELOG.md).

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
