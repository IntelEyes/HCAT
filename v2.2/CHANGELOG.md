# Changelog

## 2.2 (2026-12-09)

### Autonomous (agentic) attack behaviour

These checks follow the FBI FLASH of 13 November 2026 on ARTEX, the FBI public service announcement on AI-powered
attacks and the public reporting on the Barracuda intrusion. Each is in the Linux, Windows and offline scripts unless
noted.

**Accounts and logons**
- Accounts created seconds apart. Linux reads the auth log, Windows reads event 4720. Shared naming patterns are noted.
- Password spraying (one source trying many accounts), and spraying followed by a successful logon. The report gives the seconds between the last failure and the success.
- One source logging in to many accounts.
- Machine-speed bursts: 20 or more sudo commands, or 20 or more logons, in one minute.

**Lateral movement**
- SSH and copy sessions to many hosts, from shell history, cron and running commands.
- Open admin sessions (SSH, SMB, RDP, WinRM, RPC, Proxmox) to five or more hosts at once.

**Cloud and Kubernetes** (Barracuda path)
- Instance metadata queries; secret store and cloud identity commands.
- Kubernetes service-account token reads, cluster-admin bindings and privileged workloads.
- Read-only `kubectl` listing of cluster-admin bindings, DaemonSets, CronJobs and admission webhooks created in the window (Linux only).
- Static pod manifest changes.
- Cloud and cluster credential files on the host (paths only, never copied).
- Cloud access keys exposed in web roots.

**Collection, exfiltration and command and control**
- Wallet, keystore, seed-phrase and xprv searches.
- Data sent to webhook.site and similar throwaway endpoints.
- LLM APIs (DeepSeek, GLM, Grok, Anthropic, OpenAI, OpenRouter, xcai.pro) called from shells, jobs or processes.
- ARTEX user agents (`artex`, `ARTEX`, `artex-auth-pentest`) in web logs.

### This campaign's persistence and network
- New indicator type `account` (regular expression on account name). The rogue UID 0 account `netops` is listed. A matched account with UID 0 is reported as a second root account.
- Port 19443 proxy listeners and connections.
- Live sessions with overlay (100.64.0.0/10) peers, and hosts holding an overlay address.
- Hidden `.cache.*` executables in temporary, `/opt`, `/usr/local`, web and home folders.
- `/usr/share/nginx` and `/srv` are included in the sweeps.
- New indicators:
  - addresses 216.23.83.149 and 43.205.80.165
  - the ARTEX host named in the FBI FLASH (MEDIUM; cloud addresses are reassigned)
  - xcai.pro
  - `tsrs_keys.json`, `ccd-cli`
  - Chisel, vshell and AdaptixC2 names
  - `artex-auth-pentest`, `tailsockssh-watch` and `pam_tunecheck` strings
- Network summary (`raw/network-summary.txt`): listeners, remote peers by address and port, half-open scans, overlay interfaces and sessions, campaign ports and attacker addresses.

### HCAT Hub
- Machine-speed actor scoring. Each source address is scored 0 to 100 on events per minute, the median gap between events, spraying, how soon a found credential is used, and how fast it reaches further hosts.
- Sources scoring 50 or more are labelled machine-speed.
- The Lateral movement tab now has a "Machine-speed actors" table and lists the agentic indicators reported by hosts. `machine-speed-actors.csv` is written, and a key judgement is added when the evidence supports it.

### Containment: `hcat-contain.sh` (new, Linux, opt-in)
- Separate from the assessment scripts, which stay read-only.
- Dry run by default. `--apply` acts only after the host name is typed, or given with `--confirm`.
- Acts only on high-confidence items. Records process evidence, copies running implant binaries, hashes and archives every item, then freezes and kills processes, comments out PAM lines before moving rogue modules, moves files to quarantine and locks accounts.
- Writes `/root/DC_QUARANTINE_<host>_<UTC time>.tar.gz` with a manifest, an action log and restore notes.
- `--block-ips` and `--tailscale-down` are optional.

### Fixes
- Linux: established connections were read from the wrong `ss` columns, so 2.1 never reported external connections or interpreters connected to the internet. Fixed.
- Linux hub export: each failed logon keeps its own time (2.1 gave them all the first time seen). The auth log is now read when the journal has no sshd entries.
- Hub: account names are no longer taken from words such as "shell" or "name" next to "UID 0" or "new user: name=".

## 2.1 (2026-12-08)

False positives and context, from field feedback on a Proxmox VE node:
- No more self-detection: every copy of HCAT on the host (downloaded repositories and ZIPs, collection bundles, hub
  installs and case folders, v1 fleet merges, earlier output and the working indicator folder) is found at start-up,
  listed in `raw/excluded-hcat-copies.txt` and excluded from every sweep (names, strings, temp folders, IP lists,
  hidden folders, operator files). Windows does the same.
- Incident threads: findings about the same file or folder, hash, process, campaign marker, account or address are
  joined into one thread with a confidence level (High, Medium, or one check only). Single-check items are listed as
  unconfirmed observations. `threads.csv` is written and each finding carries its thread.
- What happened, in order: corroborated threads grouped into episodes in host local time; file times older than the
  look-back window are treated as back-dated or copied and do not stretch the story.
- Account access removal (T1531): locked, expired or shell-less administrator accounts; administrator passwords
  changed in the window; account changes summarised per account with the logins just before them; /etc/nologin;
  sshd AllowUsers/DenyUsers changes; access.conf denials; faillock; masked console gettys; new GRUB passwords;
  administrator SSH keys. Windows: 4720/4722-4726/4738/4740/4781 and group removals per account, disabled or reset
  administrators, deny-logon user rights.
- Hypervisors: Proxmox VE (guest list, guest disks mounted on the host, loop/nbd/device-mapper attachments, folders
  named after guest IDs, disk and credential extraction commands in history, cluster SSH trust, Proxmox users,
  tokens and second factors, hook scripts, changed guest configurations, unscheduled backups) and Hyper-V (guests,
  VHD/VHDX attached on the host).
- Context-aware checks: kernel taint is explained by module (ZFS, NVIDIA and other package-owned drivers are INFO);
  CVE-2024-6387 checks the distribution package release, not only the upstream version; malformed /etc/hosts lines
  are reported as such and the host's own entries are skipped; high CPU from LVM, QEMU, ZFS and similar system tools
  is ignored; temp-folder scripts are HIGH only when changed inside the window and show the matching pattern;
  runit `.meta` folders are no longer reported as hidden.
- HCAT Hub recognises the new account and lockout findings when listing compromised accounts.
- Offline mode `hca-offline.sh` for servers nobody can log in to: run from rescue media against a read-only mounted
  disk, never executing the examined system's programs. Linux: accounts and lockout, persistence, offline package
  integrity from dpkg checksums (rpm --root where available), temp and hidden executables, IOC name, hash and string
  sweeps, auth logs and journal, wtmp, shell histories, web logs, Proxmox cluster configuration read from
  config.db. Windows volumes: built-in registry hive reader (services, Run keys, Winlogon, computer name), SAM local
  accounts (locked, disabled, password set times), scheduled tasks, startup folders, new executables, IOC sweeps,
  Prefetch list, and event logs copied for HCAT Hub (which now parses them from archives).

## 2.0 (2026-12-07)

- **HCAT Hub** (`hub/`): standalone or centralised correlation of many hosts with network and SIEM data.
  - Ingest: HCAT archives, nfdump CSV, Zeek, Suricata, FortiGate, Palo Alto, Cisco ASA/FTD, pfSense, Squid, BIND and
    Windows DNS logs, Windows events (EVTX or XML), Sysmon, ECS/Elastic and generic JSON; live NetFlow v5/v9/IPFIX and
    syslog collectors; Elasticsearch and Splunk pulls.
  - Analysis: compromised and suspicious hosts, attacker infrastructure, lateral movement links, infection order and
    patient zero, attack paths, compromised accounts, beaconing, exfiltration, tunnels, DNS anomalies, persistence
    inventory, initial access ranking, root cause analysis (five whys, CSF 2.0 gaps), NIST SP 800-61r3 response plan,
    SP 800-86 forensic record with chain of custody. Every conclusion carries reasoning and evidence references.
  - Reports: interactive HTML with summary and detailed views, PDF, CSV exports, SVG graphs (attack graph, paths,
    swimlane timeline, kill chain phases, heatmap, charts) and JSON.
  - Dashboard: token-protected web server with uploads, automatic re-analysis and optional HTTPS.
  - Optional online enrichment (off by default; public IPs and hashes only).
- Host scripts: structured hub exports, file dossiers with static analysis and execution evidence, optional
  neutralised sample collection (`-CollectSamples` / `-s`) and optional upload (`-UploadUrl` / `-u`).
- Native deployment: `hcat-hub.py deploy` (SSH push and pull, parallel, per-zone, only-missing), `Deploy-HCA.ps1`
  (Windows fleets over WinRM or SMB with a one-time task), collection bundles with `hcat-hub.conf`, bootstrap
  one-liners with checksum verification, target lists and coverage tracking in the dashboard and report.
- Host scripts no longer report their own earlier output folders or HCAT Hub files as indicators.

## 1.0 (2026-12-07)

First public release.

- Windows (`hca-windows.ps1`) and Linux/Unix (`hca-linux.sh`) read-only assessment scripts.
- Launchers: `Run-HCA.cmd` (elevation, download block, per-process execution policy, Group Policy and
  AppLocker/WDAC handling) and `run-hca.sh` (root, bash version, line endings, free space). `Sign-HCA.ps1` for
  environments that require signed scripts.
- Indicator sweep (hashes, names, strings, addresses, domains, URIs, user agents, task and service names).
- Detections for web application exploitation, web shells and self-healing droppers, root/SYSTEM persistence,
  PAM and registry backdoors, mesh-VPN tunnels, NTLM relay, SQL Server abuse, Impacket remote execution.
- AI-assisted intrusion module: AI coding agents on servers, agentic offensive frameworks (ARTEX and siblings),
  offensive MCP servers, AI API keys, local model runtimes, operator proof files, machine-speed request bursts.
- Vulnerability checks paired with exploitation-attempt evidence.
- Reports in PDF, HTML, CSV and text with reasoning, ATT&CK mapping, recommended actions, a UTC timeline,
  and a correlation engine (risk score, attack narrative, probable initial access, vulnerability chains).
- Fleet merger (`hca-merge.py`) and field guide (`docs/HCAT-v2.0-Field-Guide.docx`).
