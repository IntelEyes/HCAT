# Changelog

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
