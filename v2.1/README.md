# HCAT v2.1: Host Compromise Assessment Toolkit

> You are in the **v2.1** folder (current release). Earlier releases are in [`../v2.0`](../v2.0) and [`../v1.0`](../v1.0). Run every command below from inside this folder.

**Version 2.1** · GPL-3.0 · Windows and Linux/Unix · HCAT Hub for multi-host and network correlation

HCAT is a read-only compromise assessment toolkit for incident responders and system administrators.
Run one script on a server or workstation and get a reasoned report in **PDF, HTML and CSV** that says
whether the host shows signs of compromise, what was found, the evidence behind each finding, why it
matters, which MITRE ATT&CK technique it maps to, and what to do next. Findings are then correlated into
an attack narrative with a risk score, the probable initial access, and vulnerability-to-exploitation chains.

**Version 2.1** cuts false positives and adds context: the scripts ignore every copy of HCAT (downloaded
repositories, bundles, hub cases, earlier output), group findings about the same artefact, account or address into
**incident threads** with a confidence level, order them into episodes in host local time, and add checks for
**administrator lockout** (ATT&CK T1531) and for **hypervisors** (Proxmox VE and Hyper-V: guest disks mounted on the host,
folders named after guests, cluster SSH trust, hook scripts, Proxmox users and second factors). See CHANGELOG.md.

Version 2.0 added **HCAT Hub**, which joins the reports from many hosts with NetFlow/IPFIX, Zeek, Suricata,
firewall, proxy, DNS, Windows event and SIEM data to rebuild the whole incident: attack paths and graphs,
device-to-device infection order, lateral movement, compromised accounts, initial access, persistence,
an analysis of every suspicious binary (purpose, capabilities, execution times), a timeline, root cause
analysis, a NIST SP 800-61r3 response plan and an SP 800-86 forensic record. It runs standalone on one
analyst laptop or as a central dashboard that hosts and collectors feed.

It was built during the response to a series of intrusions that combined web application exploitation,
web shells, root and SYSTEM persistence, mesh-VPN tunnels, NTLM relay and **AI-assisted attack tooling**
(AI coding agents run on compromised servers, agentic offensive frameworks such as ARTEX, and offensive
MCP servers). Indicators from those intrusions are included; no victim names, hosts or addresses are.

> **Start here:** read [`docs/HCAT-v2.1-Field-Guide.docx`](docs/HCAT-v2.1-Field-Guide.docx) for step-by-step
> instructions and a troubleshooting table for every common error.

## Quick start

**Windows** (Server 2012 R2 to 2025, Windows 10/11; PowerShell 5.1+)
1. Download the repository ZIP, right-click it → Properties → tick **Unblock** → OK, then **Extract All**.
2. Right-click **`Run-HCA.cmd`** → **Run as administrator**.

The launcher asks for elevation, removes the download block, and runs the script with execution policy
Bypass for that one process only. You do **not** need `Set-ExecutionPolicy`. Where Group Policy enforces
signed scripts, sign once with `Sign-HCA.ps1`. Manual alternative:
```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\hca-windows.ps1 -Days 30 -OutDir E:\HCA
```

**Linux / Unix** (bash 4+; Python 2.7 or 3 for the PDF)
```bash
sudo sh run-hca.sh -d 30 -o /var/tmp
```
The launcher re-runs with sudo, checks bash and free space, and repairs Windows line endings.

**Host options added in 2.0** (all off by default)

| Windows | Linux | Effect |
|---|---|---|
| `-CollectSamples` | `-s` | Keep neutralised copies of suspicious executables and scripts (XOR 0x5A after an `HCATSMP1` header; 20 MB each, 200 MB total; credential stores and package-owned files are never copied) |
| `-UploadUrl URL -UploadToken T` | `-u URL -t T` | Send the archive to HCAT Hub when finished. Also read from `HCA_HUB_URL`/`HCA_UPLOAD_TOKEN` or `hcat-hub.conf` next to the script (preferred: keeps the token off the command line) |

Every run now also writes `raw/hub/` (host facts, logons, events, connections, processes as JSON lines) and
`raw/files/files.jsonl` (a dossier per suspicious file: hashes, type, compile time, signer, imports, capabilities,
inferred purpose with reasoning, and execution evidence from Prefetch, BAM, Sysmon/4688, auditd, running processes,
shell history and persistence references).

**Locked out of a server?** Boot it (or a copy of a VM disk) from rescue media, mount its disk read-only and run
`sudo bash hca-offline.sh -R /mnt/target -e "<time it went down>" -o /media/usb`. Offline mode reads Linux roots and
Windows volumes (registry hives, SAM accounts, tasks, services, Run keys, event logs for the hub) without running
anything from the examined system. Step-by-step: field guide section 5.6.

**Many hosts:** deploy from HCAT Hub (next section). The v1 merger `hca-merge.py` is still included.

## Deploying across the estate

HCAT deploys itself; no agents and no other tools are needed. Pick per zone:

| Situation | How | Host needs a route to the hub? |
|---|---|---|
| Linux/Unix, and Windows with the OpenSSH server | `hcat-hub.py deploy`: the hub copies the script over SSH, runs it as root or administrator, copies the archive back into the case | No (the hub reaches the host) |
| Windows fleet (WinRM or admin shares) | `Deploy-HCA.ps1` from any Windows admin PC: WinRM in parallel, or SMB with a one-time SYSTEM task when WinRM is off; fetches the zips and uploads them | No (the admin PC uploads) |
| Hand to system owners or a software distribution system | Collection bundle (`HCAT-collect.zip` from the dashboard or `hcat-hub.py bundle`): launchers read `hcat-hub.conf` and upload when done | Yes |
| One-off host, copy and paste | Bootstrap one-liner from the dashboard's Collection page: downloads the script from the hub, checks its SHA-256, runs it, uploads | Yes |
| Isolated or air-gapped zone | Bundle on USB; bring archives back and upload them or run the hub standalone in that zone | No |

```bash
python3 hub/hcat-hub.py targets ./case hosts.csv        # name,address,os,user,port,zone,note (or one host per line)
python3 hub/hcat-hub.py deploy  ./case --key ~/.ssh/ir_key --user root --parallel 10 --days 30 --only-missing
python3 hub/hcat-hub.py deploy  ./case dmz --samples     # one zone, with neutralised samples
python3 hub/hcat-hub.py coverage ./case                 # targets, deployment state, reports received
python3 hub/hcat-hub.py bundle  ./case --url https://hub.example:8765 -o HCAT-collect.zip
```
```powershell
# On a Windows admin PC, in the extracted bundle folder (elevated):
.\Deploy-HCA.ps1 -ComputerName (Get-Content .\hosts.txt) -ThrottleLimit 20
.\Deploy-HCA.ps1 -TargetFile .\targets.csv -Method SMB -Credential (Get-Credential)
```
SSH deployment uses key authentication only (non-root users need passwordless sudo for the run), accepts new host
keys but refuses changed ones (or pass `--known-hosts`), and passes the hub token on standard input so it never
appears in a process list. Each run leaves its results folder on the host as a second copy unless `--cleanup` or
`-Cleanup` is given; the script copy is always removed. The SMB method creates a one-time scheduled task named
`HCAT-<id>` that is deleted afterwards (Security events 4698/4699); tell the SOC before using it. The hub's
Collection page and the Forensics tab show coverage, including hosts seen in network data that have not been assessed.

## HCAT Hub (multi-host and network correlation)

Python 3.8+ standard library only; no installation. Optional: `pip install python-evtx` to read raw `.evtx` files.

**Standalone (isolated, offline)**: copy archives and logs to an analyst machine and run
```bash
python3 hub/hcat-hub.py all ./case ./evidence-folder          # init, ingest, analyse, report
python3 hub/hcat-hub.py analyse ./case --iocs hca-iocs.csv     # re-run after adding evidence
```
Open `case/reports/case-report.html` (also `case-report.pdf`, CSV exports, SVG graphs and `analysis.json`).

**Centralised**: one hub per incident, reachable by the hosts in scope
```bash
python3 hub/hcat-hub.py init ./case --name "DC intrusion" --internal 10.0.0.0/8,172.16.0.0/12 --detected 2026-12-05T08:00:00Z
python3 hub/hcat-hub.py serve ./case --listen 0.0.0.0:8765 --cert hub.crt --key hub.key \
        --netflow 0.0.0.0:2055 --syslog 0.0.0.0:5514
```
The command prints a dashboard link with an access token. Hosts upload with `-UploadUrl/-u`, analysts upload
files in the dashboard, switches and routers export NetFlow v5/v9 or IPFIX to UDP 2055, firewalls send syslog to
5514, and SIEM data is pulled on demand:
```bash
python3 hub/hcat-hub.py pull elastic ./case --url https://es:9200 --index 'logs-*' --since 14d --api-key ...
python3 hub/hcat-hub.py pull splunk  ./case --url https://splunk:8089 --search 'search index=netflow OR index=wineventlog' --token ...
```
The hub re-analyses automatically when new evidence arrives and every five minutes while collectors run.

| Input | Formats |
|---|---|
| Host evidence | HCAT archives v1 and v2 (`HCA_*.zip`, `HCA_*.tar.gz`), read in memory, never extracted |
| Flows | nfdump CSV (`nfdump -o csv`), live NetFlow v5/v9 and IPFIX, Zeek `conn.log` (TSV or JSON), Suricata `eve.json`, Sysmon event 3 |
| Firewall and proxy | FortiGate, Palo Alto (traffic CSV), Cisco ASA/FTD, pfSense/OPNsense, Squid |
| DNS | Zeek/Suricata DNS, BIND query log, Windows DNS debug log, Sysmon event 22 |
| Windows events | `.evtx` (with python-evtx) or `wevtutil qe ... /f:xml` exports: 4624/4625/4648/4672/4688/4697/4698/4720/4728/4732/4756/1102/7045/1149, Sysmon 1/3/8/10/11/13/22 |
| SIEM | Elasticsearch/OpenSearch (ECS, Winlogbeat, Filebeat, Packetbeat), Splunk export, any JSON lines with common field names |

What the analysis produces, each with confidence, reasoning and evidence references:

| View | Content |
|---|---|
| Executive summary | Severity, key judgements, plain-language account, attack graph, kill chain phases |
| Attack path | Time-ordered paths from attacker infrastructure, infection order (patient zero and parent of every host) |
| Hosts, Lateral movement | Status per host, host-by-tactic heatmap, every movement link (logons, admin protocols, relays, shared tools), discovery fan-out |
| Timeline | Swimlanes per host, activity per day, every event in UTC (file system times flagged as alterable) |
| Users | Accounts used from attacker infrastructure or along the lateral path, new accounts, brute force that succeeded |
| Persistence | Every mechanism by type with removal guidance |
| Files and binaries | Purpose, capabilities, indicators, first and last execution, the same file on several hosts |
| Network | Beaconing (interval regularity), exfiltration volume, tunnels and relays, DNS tunnelling and DGA signs, HTTP indicators, IDS alerts, IOC hits |
| Initial access, Root cause | Ranked entry vectors; direct cause, five whys, root causes and contributing factors mapped to NIST CSF 2.0 |
| Response plan, Forensics | NIST SP 800-61r3 actions with targets from the case; SP 800-86 chain of custody, methods, gaps and limitations |

**Online enrichment** is off. With `--online` the hub sends only public IP addresses and file hashes to CISA KEV,
Shodan InternetDB and, if keys are set (`ABUSEIPDB_KEY`, `ABUSECH_KEY`, `VT_KEY`), AbuseIPDB, ThreatFox,
MalwareBazaar and VirusTotal. Internal addresses, host names, user names and file contents never leave the hub.

Other commands: `hcat-hub.py file sample.bin` analyses a file or neutralised sample offline;
`python3 -m unittest discover -s hub/tests` runs the self-tests on a synthetic case.

**Hub security:** the dashboard binds to 127.0.0.1 unless told otherwise, needs the token for every request, and
should use `--cert/--key` when hosts upload across the network. The case folder holds sensitive evidence; keep it
on encrypted storage.

## What it checks

| Area | Highlights |
|---|---|
| Indicators of compromise | Hashes, file and path names, strings (keys, C2 domains, operator identities), IPs and ranges, domains, URIs, user agents, scheduled task and service names; across running programs, files, connections, DNS cache, logs and web logs |
| Accounts and logons | Extra UID 0 and hidden accounts, service accounts with sudo or SSH keys, new admins and AD changes, brute force followed by success, public and mesh-VPN logons, pass-the-hash patterns |
| Processes and network | Fileless, deleted, hidden and masquerading processes; reverse shells and tunnels; suspicious listeners; port proxies; raw packet socket (BPFDoor-style) listeners |
| Persistence and backdoors | Cron, systemd units, sockets and generators, PAM modules not owned by a package, ld.so.preload, apt hooks, shell function overrides, Run keys, services, scheduled tasks (incl. hidden), WMI, BITS, IFEO, LSA packages, alternate data streams, fileless registry payloads, IIS modules and handlers |
| Web servers | Web shells (PHP, JSP, ASPX), self-healing droppers, encoded payloads in templates, back-dated files, SEO cloaking rules, exploitation patterns, attack-tool user agents, machine-speed bursts, C2 relaying |
| Vulnerabilities and exploitation | Log4Shell, Spring4Shell, Tomcat (partial PUT, Ghostcat, weak Manager), GeoServer CVE-2024-36401, PwnKit, Baron Samedit, Looney Tunables, regreSSHion, xz backdoor, Apache traversal, exposed Redis/Docker/PostgreSQL; Windows patch age and EOL, PrintNightmare, Zerologon hardening, WinRAR, 7-Zip, ScreenConnect, Veeam, PaperCut, MOVEit, PHP-CGI, Exchange, Telerik; each paired with checks for exploitation attempts |
| AI-assisted intrusion | AI coding agents on servers (with session transcripts as evidence), agents set to run without approval, offensive MCP servers, ARTEX and about 25 sibling frameworks, AI API keys (masked), local model runtimes, operator proof and loot files |
| Database servers | SQL Server brute force, `xp_cmdshell`/OLE/CLR enabled, new sysadmins and Agent jobs; PostgreSQL/MySQL command execution through SQL |
| Posture | Defender and EDR state, exclusions, WDigest, LSA protection, LLMNR/NBT-NS/SMB signing (relay exposure), SELinux, auditd |

## Output

```
HCA_<host>_<UTC>.zip / .tar.gz
  report.pdf       verdict, risk score, correlated assessment, key findings, IOC matches, detailed findings, timeline, next steps
  report.html      the same, interactive (filter and search)
  findings.csv     id, severity, basis, tactic, technique, category, check, detail, evidence, reasoning, recommendation
  correlation.csv  weakness, component, vulnerable, attempts, assessment, confidence
  timeline.csv     notable events in UTC
  raw/             evidence behind each finding
  SHA256SUMS       integrity of every file
```

## Safety

- Read-only: no deletion, quarantine, registry or service changes; nothing is downloaded and no network connections are made
  unless you ask for an upload to HCAT Hub
  (on SQL Server hosts the Windows script runs read-only queries against the local instance).
- Suspicious files are hashed and read as text, never executed. Credential files are never copied; API keys are masked.
- Runs at low CPU and disk priority. Write output to a USB drive or share on suspected hosts.
- Output is sensitive (accounts, IPs, command lines, transcripts). Share it only through approved channels.
- A finding is an indicator for review, not proof. A clean result cannot rule out kernel or firmware implants.
- Use only on systems you own or are authorised to assess.

## Updating indicators

Add rows to `hca-iocs.csv` (`type,value,severity,description`) and pass it with `-IocFile` (Windows) or `-i` (Linux).
Types: `ip`, `cidr`, `domain`, `sha256`, `name` (regex on full path), `string` (exact text), `uri`, `ua`, `task`, `service`.

## Repository layout

| Path | Purpose |
|---|---|
| `Run-HCA.cmd`, `hca-windows.ps1`, `Sign-HCA.ps1` | Windows launcher, assessment script, signing helper |
| `Deploy-HCA.ps1` | Windows fleet deployment over WinRM or SMB, with upload to HCAT Hub |
| `hca-offline.sh` | Offline (dead-box) assessment of a mounted Linux or Windows disk from rescue media |
| `run-hca.sh`, `hca-linux.sh` | Linux launcher and assessment script |
| `hca-iocs.csv` | Built-in indicator set (editable copy) |
| `hca-merge.py` | Fleet merger (v1) |
| `hub/` | HCAT Hub: `hcat-hub.py` launcher, `hcat_hub/` package, `tests/` with a synthetic case generator |
| `docs/HCAT-v2.1-Field-Guide.docx` | Step-by-step run guide and troubleshooting |
| `build/` | Sources: script templates, detection chunks, knowledge base (`kb.py`), report generator (`report.py`), `build.py` |
| `SHA256SUMS.txt` | Checksums of the release files |

To change detections or report text, edit files in `build/` and run `python3 build/build.py`; it regenerates
`hca-linux.sh`, `hca-windows.ps1` and `hca-iocs.csv` in the repository root.

## Testing status (v2.1)

The Linux script was run end to end against planted stand-ins for the attacker artefacts, including a copy of the
HCAT repository in /tmp, hub case folders, a simulated Proxmox node with folders named after guests, malformed hosts
entries and a changed administrator password; no HCAT file was reported and the artefacts were grouped into threads. HCAT Hub was tested
with those archives and with a synthetic four-host case (documentation address ranges) covering NetFlow CSV,
live NetFlow v5 and IPFIX, syslog, Suricata JSON and Windows XML events; the self-tests reproduce it. The Windows
script, including the new hub export and PE analysis, passes a full syntax parse but has not been executed on
Windows yet: test it on a domain controller, an IIS server and a SQL Server host before wide use. Please report
issues through GitHub.

## Author

Mohammad Makchudul Alam ([IntelEyes](https://github.com/IntelEyes)). Licensed under the GNU General Public License v3.0.
