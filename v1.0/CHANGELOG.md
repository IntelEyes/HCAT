# Changelog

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
- Fleet merger (`hca-merge.py`) and field guide (`docs/HCAT-v1.0-Field-Guide.docx`).
