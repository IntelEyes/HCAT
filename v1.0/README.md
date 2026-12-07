# HCAT v1.0: Host Compromise Assessment Toolkit

> You are in the **v1.0** folder (first release, kept unchanged for reference). The current release is [`../v2.0`](../v2.0), which includes everything here plus HCAT Hub and deployment. New users should start with v2.0.

**Version 1.0** · GPL-3.0 · Windows and Linux/Unix

HCAT is a read-only compromise assessment toolkit for incident responders and system administrators.
Run one script on a server or workstation and get a reasoned report in **PDF, HTML and CSV** that says
whether the host shows signs of compromise, what was found, the evidence behind each finding, why it
matters, which MITRE ATT&CK technique it maps to, and what to do next. Findings are then correlated into
an attack narrative with a risk score, the probable initial access, and vulnerability-to-exploitation chains.

It was built during the response to a series of intrusions that combined web application exploitation,
web shells, root and SYSTEM persistence, mesh-VPN tunnels, NTLM relay and **AI-assisted attack tooling**
(AI coding agents run on compromised servers, agentic offensive frameworks such as ARTEX, and offensive
MCP servers). Indicators from those intrusions are included; no victim names, hosts or addresses are.

> **Start here:** read [`docs/HCAT-v1.0-Field-Guide.docx`](docs/HCAT-v1.0-Field-Guide.docx) for step-by-step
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

**Many hosts:** collect the archives and run `python3 hca-merge.py ./collected -o fleet_report`.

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
| `run-hca.sh`, `hca-linux.sh` | Linux launcher and assessment script |
| `hca-iocs.csv` | Built-in indicator set (editable copy) |
| `hca-merge.py` | Fleet merger |
| `docs/HCAT-v1.0-Field-Guide.docx` | Step-by-step run guide and troubleshooting |
| `build/` | Sources: script templates, detection chunks, knowledge base (`kb.py`), report generator (`report.py`), `build.py` |
| `SHA256SUMS.txt` | Checksums of the release files |

To change detections or report text, edit files in `build/` and run `python3 build/build.py`; it regenerates
`hca-linux.sh`, `hca-windows.ps1` and `hca-iocs.csv` in the repository root.

## Testing status (v1.0)

The Linux script was run end to end against planted stand-ins for the attacker artefacts. The Windows script
passes a full syntax parse but should be tested on a domain controller, an IIS server and a SQL Server host in
your environment before wide use. Please report issues through GitHub.

## Author

Mohammad Makchudul Alam ([IntelEyes](https://github.com/IntelEyes)). Licensed under the GNU General Public License v3.0.
