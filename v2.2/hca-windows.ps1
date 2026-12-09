<#
=============================================================================
 Host Compromise Assessment (HCA) for Windows                     version 2.2

 Read-only triage for Windows Server 2012 R2 and later, Windows 10/11, and
 IIS web servers (works on PowerShell 5.1; older systems give partial results).
 Covers accounts, logons, event logs, processes, network, persistence, file
 system, IIS and other web roots, Defender and security posture.
 Changes nothing on the host. Makes no network connections unless you ask it
 to upload to HCAT Hub with -UploadUrl.

 Usage (elevated PowerShell):
   Set-ExecutionPolicy -Scope Process Bypass -Force
   .\hca-windows.ps1 [-Days 14] [-OutDir D:\HCA] [-WebRoot D:\sites] [-IocFile .\iocs.csv] [-Quick]
                     [-CollectSamples] [-UploadUrl https://hub:8765/api/upload -UploadToken <token>]

   -IocFile  extra indicators (CSV: type,value,severity,description), added to
             the built-in set. Types: ip cidr domain sha256 name string uri task service
   -Quick    limit the name sweep to staging folders and skip the System32 sweep
   -CollectSamples  also keep neutralised copies of suspicious files (XOR-encoded,
             max 20 MB each, 200 MB in total; credential stores are never copied)
   -UploadUrl / -UploadToken  send the zip to HCAT Hub when done (off by default);
             add -UploadInsecure only for a hub with a self-signed certificate.
             The same settings are read from HCA_HUB_URL / HCA_UPLOAD_TOKEN or from
             hcat-hub.conf next to the script (included in the hub's collection bundle)

 Output: HCA_<host>_<UTC time>.zip containing report.pdf, report.html,
 findings.csv (with reasoning and ATT&CK mapping), timeline.csv, report.txt
 and raw\ evidence. Return the zip to your incident handler.
=============================================================================
#>
[CmdletBinding()]
param(
  [int]$Days = 14,
  [string]$OutDir = (Get-Location).Path,
  [string[]]$WebRoot = @(),
  [string]$IocFile = '',
  [switch]$Quick,
  [int]$MaxEvents = 20000,
  [switch]$CollectSamples,
  [string]$UploadUrl = '',
  [string]$UploadToken = '',
  [switch]$UploadInsecure
)
if ($PSVersionTable.PSVersion.Major -lt 3) { Write-Host 'HCA needs PowerShell 3.0 or later (5.1 recommended). Install Windows Management Framework 5.1 and run again.' -ForegroundColor Red; exit 2 }
if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') { Write-Host "PowerShell is in $($ExecutionContext.SessionState.LanguageMode) mode (AppLocker/WDAC). HCA cannot run like this. Ask the platform team to sign hca-windows.ps1 with a trusted code-signing certificate (see Sign-HCA.ps1) or allow it by hash, then run again." -ForegroundColor Red; exit 3 }
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
# HCAT Hub settings: parameters first, then environment, then hcat-hub.conf next to the script (read as text, never executed)
$HubConf = @{}
foreach ($d in @($PSScriptRoot, $(if ($env:HCA) { Split-Path -Parent $env:HCA }))) {
  if ($d -and (Test-Path -LiteralPath (Join-Path $d 'hcat-hub.conf'))) {
    foreach ($l in (Get-Content -LiteralPath (Join-Path $d 'hcat-hub.conf'))) { if ($l -match '^\s*([A-Z_]+)\s*=\s*"?([^"]*)"?\s*$') { $HubConf[$Matches[1]] = $Matches[2] } }
    $HubConf['_dir'] = $d; break
  }
}
if (-not $UploadUrl) { $UploadUrl = $(if ($env:HCA_HUB_URL) { $env:HCA_HUB_URL } else { [string]$HubConf['HUB_URL'] }) }
if (-not $UploadToken) { $UploadToken = $(if ($env:HCA_UPLOAD_TOKEN) { $env:HCA_UPLOAD_TOKEN } else { [string]$HubConf['HUB_TOKEN'] }) }
if (-not $UploadInsecure -and ($env:HCA_HUB_INSECURE -eq '1' -or $HubConf['HUB_INSECURE'] -eq '1')) { $UploadInsecure = [switch]$true }
if (-not $CollectSamples -and $HubConf['COLLECT_SAMPLES'] -eq '1') { $CollectSamples = [switch]$true }
if (-not $IocFile -and $HubConf['IOC_FILE'] -and (Test-Path -LiteralPath (Join-Path $HubConf['_dir'] $HubConf['IOC_FILE']))) { $IocFile = Join-Path $HubConf['_dir'] $HubConf['IOC_FILE'] }
$Version = '2.2'
$HostName = $env:COMPUTERNAME
$Stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
$Out = Join-Path $OutDir "HCA_${HostName}_$Stamp"
$Raw = Join-Path $Out 'raw'
New-Item -ItemType Directory -Force -Path $Raw | Out-Null
$Since = (Get-Date).AddDays(-$Days)
$Findings = New-Object System.Collections.Generic.List[object]
$IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
try { [System.Diagnostics.Process]::GetCurrentProcess().PriorityClass = 'BelowNormal' } catch {}

function Say($m) { Write-Host ("[{0}] {1}" -f (Get-Date -Format HH:mm:ss), $m) }
function Add-Finding($Sev, $Cat, $Check, $Detail, $Evidence = '') {
  $d = [string]$Detail; if ($d.Length -gt 1500) { $d = $d.Substring(0, 1500) }
  $Findings.Add([pscustomobject]@{ severity = $Sev; category = $Cat; check = $Check; detail = ($d -replace "`r?`n", ' | '); evidence = $Evidence })
}
function Save-Raw($Name, $Obj) {
  $p = Join-Path $Raw $Name
  if ($Name -like '*.csv') { $Obj | Export-Csv -Path $p -NoTypeInformation -Encoding UTF8 }
  else { $Obj | Out-String -Width 4096 | Set-Content -Path $p -Encoding UTF8 }
}
function Test-Private([string]$ip) {
  if (-not $ip) { return $true }
  return ($ip -match '^(10\.|127\.|0\.|169\.254\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.|::1$|::$|fe80:|f[cd][0-9a-f]{2}:)')
}
function Get-Events($Log, $Ids, $Max = $MaxEvents) {
  try { Get-WinEvent -FilterHashtable @{ LogName = $Log; Id = $Ids; StartTime = $Since } -MaxEvents $Max -ErrorAction Stop } catch { @() }
}
function EvData($e) { $h = @{}; try { ([xml]$e.ToXml()).Event.EventData.Data | ForEach-Object { $h[$_.Name] = $_.'#text' } } catch {}; return $h }
function Get-Sig($path) {
  if (-not $path -or -not (Test-Path -LiteralPath $path)) { return 'Missing' }
  $s = Get-AuthenticodeSignature -LiteralPath $path
  if ($s.Status -eq 'Valid') { return "Valid:" + ($s.SignerCertificate.Subject -replace '^CN=([^,]+).*', '$1') }
  return [string]$s.Status
}
function Expand-PathFromCmd([string]$cmd) {
  if (-not $cmd) { return $null }
  $c = [Environment]::ExpandEnvironmentVariables($cmd.Trim())
  if ($c -match '^"([^"]+)"') { return $Matches[1] }
  if ($c -match '^(.+?\.(exe|dll|sys|bat|cmd|ps1|vbs|js|scr|com))\b') { return $Matches[1] }
  return ($c -split ' ')[0]
}

$UserWritable = '(?i)\\(Users\\[^\\]+\\(AppData|Downloads|Desktop|Documents|Music|Pictures|Videos)|Users\\Public|ProgramData\\(?!Microsoft\\Windows Defender)|Windows\\Temp|Temp\\|PerfLogs|\$Recycle\.Bin|Windows\\Tasks|Windows\\Debug|Windows\\Tracing|Intel\\|Windows\\System32\\spool\\drivers\\color|Windows\\Fonts)'
$Lolbin = '(?i)(powershell|pwsh|cmd\.exe|mshta|rundll32|regsvr32|wscript|cscript|certutil|bitsadmin|msbuild|installutil|regasm|regsvcs|wmic|forfiles|hh\.exe|msiexec.*(http|\\\\)|cmstp|odbcconf|esentutl|curl\.exe|wget)'
$BadCmd = '(?i)(\\\\127\.0\.0\.1\\ADMIN\$\\__|%COMSPEC%\s*/Q\s*/c\s*echo|WriteAllBytes\s*\([^)]*FromBase64|GetHostEntry|BeginConnect|ConnectAsync|tailscale(\.exe)?\s+up|--auth-?key|tskey-|xp_cmdshell|sp_configure|sqlcmd\s.*-Q|-ExecutionPolicy\s+Bypass\s+-File\s+\S*\\Windows\\Temp\\|-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{20,}|-w(indowstyle)?\s+hid|iex\s*\(|invoke-expression|downloadstring|downloadfile|downloaddata|net\.webclient|invoke-webrequest|iwr\s|start-bitstransfer|frombase64string|reflection\.assembly|vir[t]ualalloc|bypass\s|-nop\b|mshta\s+(http|javascript|vbscript)|rundll32.*(javascript|http|,#|\\\\)|regsvr32.*/i:(http|\\\\)|certutil.*(-urlcache|-decode|-encode)|bitsadmin.*/transfer|vssadmin.*delete|wmic.*shadowcopy.*delete|bcdedit.*recoveryenabled|wbadmin.*delete|ntdsutil|comsvcs(\.dll)?.*minidump|procdump.*lsass|sek[u]rlsa|lsa[d]ump|inv[o]ke-mim[i]katz|nltest.*/domain_trusts|adfind|net\s+group\s+"?domain admins|net\s+user\s+\S+\s+\S+\s+/add|netsh\s+(advfirewall\s+set.*off|interface\s+portproxy\s+add)|reg\s+(save|export)\s+hklm\\(sam|system|security)|ssh(\.exe)?\s.*-[RDw]\s|plink.*-R\s|\\\\[0-9.]+\\[a-z$]+\\.*\.exe)'
$Tools = '(?i)\b(tailsockssh|fscan|responder|ntl[m]relayx|smbexec|wmiexec|sec[r]etsdump|crackmapexec|netexec|mim[i]katz|mim[i]lib|rub[e]us|sha[r]phound|bloodhound|sea[t]belt|laz[a]gne|procdump|nan[o]dump|pyp[y]katz|ker[b]rute|impacket|psexe(c|svc)|paexec|remcom|csexec|chisel|ligolo|frpc|frps|ngrok|cloudflared|gost|revsocks|plink|rclone|megasync|megacmd|restic|anydesk|rustdesk|teamviewer|screenconnect|connectwise|atera|splashtop|meshagent|netsupport|ammyy|supremo|radmin|tightvnc|ultravnc|winvnc|xmrig|nbminer|lolminer|phoenixminer|cob[a]ltstrike|beacon|sliver|havoc|brute ?ratel|metasploit|met[e]rpreter|empire|covenant|nps\.exe|npc\.exe|netscan|advanced_ip_scanner|angryip|masscan|nmap|adfind|advanced ?port ?scanner|wevtutil.*cl|7za\.exe|winrar|everything\.exe)\b'

Say "HCA $Version starting on $HostName, window $Days days, output $Out"
if (-not $IsAdmin) {
  Add-Finding 'INFO' 'Coverage' 'Not run as administrator' 'Many checks need elevation; results are partial. Re-run as administrator.'
  Write-Host 'WARNING: not running as administrator. Security log, other users and many system checks will be skipped. Use Run-HCA.cmd or an elevated PowerShell for a full assessment.' -ForegroundColor Yellow
}
$freeGB = [math]::Round((Get-PSDrive -Name ($OutDir.Substring(0,1))).Free / 1073741824, 1)
if ($freeGB -lt 1) { Write-Host "Only $freeGB GB free on the output drive. Use -OutDir on a drive with at least 1 GB free." -ForegroundColor Red; exit 4 }

# ---------------------------------------------------------------------------
Say '1/16 System context'
$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$role = @('Standalone workstation','Member workstation','Standalone server','Member server','Backup domain controller','Primary domain controller')[$cs.DomainRole]
$IsDC = $cs.DomainRole -ge 4
@"
HCA version: $Version
Run (UTC): $Stamp
Window days: $Days
Admin: $IsAdmin
Host: $HostName  Domain: $($cs.Domain)  Role: $role
OS: $($os.Caption) $($os.Version) build $($os.BuildNumber)
Installed: $($os.InstallDate)  Last boot: $($os.LastBootUpTime)
Time zone: $((Get-TimeZone).Id)   PowerShell: $($PSVersionTable.PSVersion)
"@ | Set-Content (Join-Path $Raw 'system.txt')
Save-Raw 'hotfixes.csv' (Get-HotFix | Select-Object HotFixID, InstalledOn, Description)
Save-Raw 'ipconfig.txt' (ipconfig /all)
Save-Raw 'installed-software.csv' (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' | Where-Object DisplayName | Select-Object DisplayName, DisplayVersion, Publisher, InstallDate, InstallLocation)
$sw = Import-Csv (Join-Path $Raw 'installed-software.csv')
$sw | Where-Object { $_.DisplayName -match $Tools } | ForEach-Object { Add-Finding 'MEDIUM' 'Software' 'Remote access or dual-use tool installed' "$($_.DisplayName) $($_.DisplayVersion) installed $($_.InstallDate)" 'raw\installed-software.csv' }
$sw | Where-Object { $_.InstallDate -and $_.InstallDate -match '^\d{8}$' -and [datetime]::ParseExact($_.InstallDate, 'yyyyMMdd', $null) -ge $Since } | ForEach-Object { Add-Finding 'INFO' 'Software' 'Software installed within window' "$($_.DisplayName) on $($_.InstallDate)" 'raw\installed-software.csv' }

# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Indicator set: embedded defaults plus optional file (-IocFile)
$IocCsv = @'
type,value,severity,description
cidr,11.125.64.0/24,HIGH,Attacker exploitation block (GeoServer CVE-2024-36401 RCE and web shell operation)
ip,11.125.64.66,HIGH,Primary exploit and C2 operator IP
ip,11.125.64.67,HIGH,Attacker exploitation IP
ip,11.125.64.70,HIGH,Attacker exploitation IP
ip,11.125.64.89,HIGH,Attacker exploitation IP
ip,11.125.64.100,HIGH,Attacker exploitation IP
ip,11.125.64.101,HIGH,Attacker exploitation IP
ip,11.125.64.105,HIGH,Attacker exploitation IP
ip,11.125.64.109,HIGH,Attacker exploitation IP
ip,35.252.138.239,HIGH,Tomcat Manager abuse and JSP web shell operator
ip,85.199.255.94,HIGH,Secondary web shell operator
ip,114.130.118.79,HIGH,External root SSH login attempts
ip,100.77.87.47,HIGH,Attacker Tailscale overlay address used for root SSH
ip,100.85.12.93,HIGH,Attacker Tailscale overlay address used for root SSH
ip,100.96.245.85,HIGH,Attacker Tailscale overlay address used for root SSH
ip,100.114.60.100,HIGH,Attacker Tailscale overlay address used for root SSH
ip,100.112.33.61,HIGH,Attacker Tailscale overlay address used for root SSH
domain,rajshahiboards.com,HIGH,HTTPS C2 server for Go implants (likely compromised third-party site)
sha256,0a6dcb03f506b9f607b647e70d087bedfbfa555fdd135a0e15b250ba5c6f3c00,HIGH,tailsockssh-linux-amd64 (Rust Tailscale + SOCKS5 + SSH implant)
sha256,d6a011cbd970e188ac3955fb43bafa3851a6356ad3d98b66edb36aea285f442c,HIGH,tailsockssh-linux-amd64-glibc212
sha256,411c2c1e9ae5d49c7e624c904d0047afbc4c468050dfcf0d9b420ed4c5fd0446,HIGH,tailsockssh-linux-amd64-musl
sha256,e788362d5b7fbde5bd8918a57de612956bc2095e0b6ecfd3573e3a45798214d4,HIGH,tailsockssh-linux-arm64
sha256,27b2887d979ff03685984d8d8a559fe84002180aad2de48307055d4712d55383,HIGH,tailsockssh-linux-armv7
sha256,6bb048414d921fc995b567f363afd465048c9bf65130d7f88d82de9d63f17fcb,HIGH,tailsockssh-windows-amd64.exe
sha256,06f0d6582d75048ace24663dd172c2f51c66cbc7a770f8a86fa4659a16812d29,HIGH,Go C2 and SOCKS5 implant (seen as /etc/udev/udevd)
sha256,dd43136b3f9623e1b5bf4b3485246c8a49cfc7bdbad63eab921521bca6997795,HIGH,Go C2 and SOCKS5 implant (seen as /etc/maven/mavened)
sha256,6071d30d51c87337e32faa8deaf9552e256907b704d8cd41629d425be0610a16,HIGH,Go C2 and SOCKS5 implant (seen as /dev/shm/mdadm-event)
sha256,de039be54c7a2c280d4de493dadb239a44fce59f9b15f7ebc4345e4828f8e002,HIGH,Rogue nginx reverse proxy run from /tmp
sha256,7581175bac26f2b6367a9783417a276f2199e7cc03c10b88359efe4200b899e1,HIGH,rogue_master.py Python listener
sha256,ae798d0d3e1d0564d2c3fc40b1859a3a7d52395e95b6192ecf681645bc18ab2e,HIGH,Perl SOCKS5 proxy script
name,(^|[/\\])[^/\\]*xstar[^/\\]*$,HIGH,Campaign marker 'xstar' in file name (web shells, sudoers, cron, tasks, loot)
name,tailsockssh,HIGH,tailsockssh tunnel implant or watchdog
name,(^|[/\\])tail_?kit([/\\]|$),HIGH,tailsockssh staging directory
name,pam_tunecheck\.so$,HIGH,Backdoored PAM module
name,(^|[/\\])(pkexp[0-9]*|pwnkit[^/\\]*|pwnfix\.so|\.mkpwn\.sh)$,HIGH,PwnKit (CVE-2021-4034) exploit artefacts
name,(^|[/\\])\.?[a-z0-9]*socks5\.pl$,HIGH,Perl SOCKS5 proxy script
name,(^|[/\\])rogue_master\.py$,HIGH,Python listener used as relay
name,(^|[/\\])mdadm-event$,HIGH,Go implant disguised as mdadm helper
name,^/etc/(udev/udevd|maven/mavened)$,HIGH,Go implant disguised as system daemon inside /etc
name,(^|[/\\])fscan[^/\\]*$,HIGH,fscan internal network scanner
name,(^|[/\\])(ntlmrelayx\.py|Responder\.py|smbexec\.py|wmiexec\.py|secretsdump\.py|atexec\.py|psexec\.py|dcomexec\.py)$,HIGH,Impacket or Responder offensive tooling
name,(^|[/\\])\.winhosts\.txt$,HIGH,Target list for NTLM relay
name,(^|[/\\])(OraProbe\.class|ora_dump|\.ora19)$,HIGH,Database dumping tooling
name,(^|[/\\])\.cs_ss\.png$,HIGH,Implant screenshot capture file
name,(^|[/\\])vantage_info\.sh$,HIGH,Attacker host profiling script
name,(^|[/\\])[a-z0-9]+_poc\.jsp$,HIGH,JSP web shell naming pattern used by operator
name,(^|[/\\])(tailsockssh\.(out|err)|alive\.txt|db1\.txt|dblist[^/\\]*\.bat|sqlh\.bat|sweep2?\.ps1|ports2\.ps1)$,MEDIUM,Windows staging and recon artefacts (check context)
string,tailsockssh,HIGH,Tunnel implant name in file content
string,tailscale-rs,HIGH,Embedded Rust Tailscale client used by implant
string,xstar_seo_ua,HIGH,SEO cloaking map variable
string,xstar-privesc,HIGH,Privilege escalation marker string
string,xstar-2546-planted,HIGH,Attacker SSH key comment
string,AAAAC3NzaC1lZDI1NTE5AAAAIJXfJMVIUMR7nYCFsoKeIrvvzKyACAPI49frKr2/FMtt,HIGH,Attacker SSH public key
string,@xstar.local,HIGH,Rogue application accounts created by operator
string,rajshahiboards.com,HIGH,C2 domain in file content
string,tskey-auth-kbJtFo3rZw11CNTRL,HIGH,Attacker Tailscale auth key
string,tskey-auth-ky5kWX6KLN11CNTRL,HIGH,Attacker Tailscale auth key
string,tskey-auth-kk3ArfnsY211CNTRL,HIGH,Attacker Tailscale auth key
string,destreza.nyk@gmail.com,HIGH,Operator account seen running an AI coding agent on a compromised server
string,ramim121-gmail.com,HIGH,Operator Tailscale identity
string,ctdnewpass-github,HIGH,Operator Tailscale identity
string,$2y$10$enzA1ecdZXZMwqqn.0n94e0.pnbon0dzFucIPInsC9mWGMfAf9Adq,HIGH,Password hash protecting the JSP file-manager web shell
string,Konsol Penyelamatan,HIGH,PHP rescue console backdoor title
string,SOCKS5 proxy started on 127.0.0.1,HIGH,Go implant log string
string,import -window root /tmp/.cs_ss.png,HIGH,Go implant screenshot command
string,/api/v1/mail/check_in,MEDIUM,Go implant C2 URI (also seen relayed through compromised web servers)
string,/api/v1/mail/result,MEDIUM,Go implant C2 URI
string,/xstar_marker.txt,HIGH,Operator verification marker
uri,/api/v1/mail/check_in,HIGH,C2 check-in URI
uri,/api/v1/mail/result,HIGH,C2 result URI
uri,/api/v1/telemetry,MEDIUM,C2 telemetry URI (confirm the application does not use it)
uri,/xstar_marker.txt,HIGH,Operator verification marker
uri,_poc.jsp,HIGH,JSP web shell naming pattern
task,(^|\\)(task_)?xstar[_a-z0-9]*$,HIGH,Campaign scheduled task names
service,^(ibvhjBHGMO|BDWsulcfh2|uLvOXUtycE|TPaWxQOUyZ|NjsnepTF1v|FsnWQZiwRX|bfnXSFQJyV|CXZWjoEWPU|YcMDUSEVHR|YVogebiBlZ|BTOBTO)$,HIGH,Impacket smbexec service names seen in campaign (and smbexec default)
name,(^|[/\\])hexstrike[^/\\]*$,HIGH,HexStrike AI offensive MCP framework (AI agents driving 150+ attack tools)
name,(^|[/\\])pentestgpt[^/\\]*$,HIGH,PentestGPT AI penetration testing agent
name,(^|[/\\])pentagi[^/\\]*$,HIGH,PentAGI autonomous AI penetration testing system
name,(^|[/\\])cai[-_]framework[^/\\]*$,HIGH,CAI cybersecurity AI agent framework
name,(^|[/\\])villager[-_]?(ai|agent|framework)?$,MEDIUM,Villager AI-driven attack framework (confirm context)
name,(^|[/\\])(kali|metasploit|msf|nmap|sqlmap|burp|impacket|ghidra|nuclei|pentest)[-_]?mcp[^/\\]*$,HIGH,MCP server exposing offensive tools to an AI agent
name,(^|[/\\])mcp[-_](server[-_])?(kali|metasploit|nmap|sqlmap|burp|pentest|nuclei)[^/\\]*$,HIGH,MCP server exposing offensive tools to an AI agent
name,(^|[/\\])artex[^/\\]*$,HIGH,ARTEX agentic offensive framework (Go binary, planner and worker agents)
name,(^|[/\\])antifox[^/\\]*$,HIGH,AntiFox attack tool built on ARTEX code
name,(^|[/\\])scopesentry[^/\\]*$,HIGH,ScopeSentry asset scanner linked to ARTEX
name,(^|[/\\])cyberstrike(ai)?[^/\\]*$,HIGH,CyberStrikeAI agentic attack framework
name,(^|[/\\])strix([-_]agent)?$,MEDIUM,Strix AI penetration testing agent (confirm context)
name,(^|[/\\])(hackingbuddygpt|pentestagent|pentest[-_]swarm[-_]ai|pentest[-_]ai[-_]agents|autopentestx?|zen[-_]ai[-_]pentest|deadend[-_]cli|bugtrace[-_]ai|vulnbot|hacksynth|xalgorix|breachweave|redamon|t3mp3st|ai[-_]vapt|boxpwnr|cyber[-_]autoagent|guardian[-_]cli|dark[-_]moon)[^/\\]*$,HIGH,Agentic offensive framework
name,(^|[/\\])(mcp[-_]kali[-_]server|kali[-_]mcp|metasploitmcp|bloodhound[-_]mcp[^/\\]*|mcp[-_]security[-_]hub|pentest[-_]mcp|mcp[-_]shodan)$,HIGH,MCP server exposing offensive tooling to an AI agent
string,artex-enrich/1.0,HIGH,ARTEX enrichment user agent
string,ARTEX_TASK_BUDGET_TOKENS,HIGH,ARTEX configuration variable
string,ARTEX_INTENT_BUDGET,HIGH,ARTEX configuration variable
string,ARTEX_NOISE_PROFILE,HIGH,ARTEX configuration variable
string,ARTEX_LLM_PROVIDER,HIGH,ARTEX configuration variable
string,search_all_worker_traces,HIGH,ARTEX worker tool name
string,tomicdd/artex,HIGH,Backdoored ARTEX Docker image
string,congdonglinux/artex,HIGH,Backdoored ARTEX Docker image
ua,artex,HIGH,ARTEX agent requests (artex-enrich or artex-auth-pentest)
ua,ARTEX,HIGH,ARTEX agent requests
ua,Nuclei - Open-source project,MEDIUM,nuclei scanner (used by ARTEX and other agent frameworks)
ua,Fuzz Faster U Fool,MEDIUM,ffuf fuzzer (used by agent frameworks)
ua,sqlmap/,HIGH,sqlmap SQL injection tool
ua,Hello from Palo Alto Networks,LOW,Internet scanner
ua,zgrab,LOW,Internet scanner
ua,Nmap Scripting Engine,MEDIUM,nmap scripts
ua,python-requests/,LOW,Scripted HTTP client (common in agent tooling)
ua,Go-http-client/,LOW,Go HTTP client (ARTEX and many tools are written in Go)
ua,dalfox,HIGH,dalfox XSS scanner (used by agent frameworks)
ua,katana,MEDIUM,katana crawler (used by agent frameworks)
uri,/api/traffic/ingest,HIGH,ARTEX traffic recording endpoint
ip,216.23.83.149,HIGH,Attacker infrastructure (C2 and mesh overlay operations)
ip,43.205.80.165,HIGH,Attacker infrastructure (C2 and mesh overlay operations)
ip,38.244.50.120,MEDIUM,ARTEX operator host named in FBI FLASH-20261113-001 (cloud address; corroborate before blocking)
domain,xcai.pro,MEDIUM,LLM API reseller named in FBI ARTEX reporting
name,(^|[/\\])tsrs_keys\.json$,HIGH,tailsockssh (tailscale-rs) node key store
name,(^|[/\\])ccd-cli$,MEDIUM,AI coding agent CLI used by the operator as a shell (confirm it is not an approved install)
name,(^|[/\\])(chisel|chisel_[^/\\]*|vshell[^/\\]*|adaptix[^/\\]*)(\.exe)?$,MEDIUM,Tunnelling tool or RAT named in FBI ARTEX reporting (Chisel, vshell, AdaptixC2; confirm context)
string,artex-auth-pentest,HIGH,ARTEX user agent string (FBI FLASH)
string,tailsockssh-watch,HIGH,tailsockssh watchdog script reference
string,pam_tunecheck,HIGH,Backdoored PAM module referenced in configuration
account,^netops$,HIGH,Rogue account created by this campaign (seen with UID 0)
'@
$iocRows = @($IocCsv -split "`r?`n" | Where-Object { $_ -and $_ -notmatch '^type,' })
if ($IocFile) { if (Test-Path $IocFile) { $iocRows += @(Get-Content $IocFile | Select-Object -Skip 1 | Where-Object { $_ }) } else { Say "IOC file $IocFile not found" } }
$IOC = @{ ip = @{}; cidr = @(); domain = @{}; sha256 = @{}; name = @(); string = @(); uri = @(); task = @(); service = @(); account = @() }
$IocDesc = @{}; $IocSev = @{}
foreach ($r in $iocRows) {
  $p = $r -split ',', 4; if ($p.Count -lt 3) { continue }
  $t = $p[0].Trim(); $v = $p[1].Trim(); $sv = $p[2].Trim(); $ds = if ($p.Count -ge 4) { $p[3].Trim() } else { '' }
  $IocDesc[$v.ToLower()] = $ds; $IocSev[$v.ToLower()] = $sv
  switch ($t) {
    'ip' { $IOC.ip[$v] = $ds }
    'cidr' { $IOC.cidr += $v }
    'domain' { $IOC.domain[$v.ToLower()] = $ds }
    'sha256' { $IOC.sha256[$v.ToLower()] = $ds }
    'name' { $IOC.name += $v }
    'string' { if ($v.Length -ge 6) { $IOC.string += $v } }
    'uri' { $IOC.uri += $v }
    'task' { $IOC.task += $v }
    'service' { $IOC.service += $v }
    'account' { $IOC.account += $v }
  }
}
function Get-IocDesc($v) { $d = $IocDesc[([string]$v).ToLower()]; if ($d) { $d } else { 'listed indicator' } }
function Get-IocSev($v) { $s = $IocSev[([string]$v).ToLower()]; if ($s) { $s } else { 'HIGH' } }
function Test-IocIp([string]$ip) {
  if (-not $ip) { return $null }
  if ($IOC.ip.ContainsKey($ip)) { return $ip }
  $a = $null; if (-not [Net.IPAddress]::TryParse($ip, [ref]$a) -or $a.AddressFamily -ne 'InterNetwork') { return $null }
  $b = $a.GetAddressBytes(); $n = ([uint32]$b[0] -shl 24) -bor ([uint32]$b[1] -shl 16) -bor ([uint32]$b[2] -shl 8) -bor [uint32]$b[3]
  foreach ($c in $IOC.cidr) {
    $net, $bits = $c -split '/'; $nb = ([Net.IPAddress]::Parse($net)).GetAddressBytes()
    $nn = ([uint32]$nb[0] -shl 24) -bor ([uint32]$nb[1] -shl 16) -bor ([uint32]$nb[2] -shl 8) -bor [uint32]$nb[3]
    $mask = if ([int]$bits -eq 0) { [uint32]0 } else { [uint32]([uint64]4294967295 -shl (32 - [int]$bits) -band 4294967295) }
    if (($n -band $mask) -eq ($nn -band $mask)) { return $c }
  }
  return $null
}
function Test-Cgnat([string]$ip) { return ($ip -match '^100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.') }
$IocNameRe = if ($IOC.name.Count) { '(?i)(' + ($IOC.name -join ')|(') + ')' } else { '^\b$' }
Say "   loaded $($iocRows.Count) indicators"

$Timeline = New-Object System.Collections.Generic.List[object]
function Add-TL($Time, $Source, $Event, $Detail = '') {
  $t = ''
  if ($Time -is [datetime]) { $t = $Time.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }
  elseif ($Time) {
    $t = ([string]$Time).Trim(); $d = [datetime]::MinValue; $ci = [Globalization.CultureInfo]::InvariantCulture
    if ([datetime]::TryParseExact($t, 'dd/MMM/yyyy:HH:mm:ss zzz', $ci, [Globalization.DateTimeStyles]::AdjustToUniversal, [ref]$d)) { $t = $d.ToString('yyyy-MM-ddTHH:mm:ssZ') }
    elseif ([datetime]::TryParseExact(($t -replace ' (\+|-)(\d\d)(\d\d)$', ' $1$2:$3'), 'dd/MMM/yyyy:HH:mm:ss zzz', $ci, [Globalization.DateTimeStyles]::AdjustToUniversal, [ref]$d)) { $t = $d.ToString('yyyy-MM-ddTHH:mm:ssZ') }
    elseif ($t -match '^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$') { $t = $t.Replace(' ', 'T') + 'Z' }
  }
  $Timeline.Add([pscustomobject]@{ time = $t; source = $Source; event = $Event; detail = [string]$Detail })
}
$ServerOS = $os.ProductType -ne 1

# Copies of this toolkit (downloaded repositories, extracted ZIPs, collection bundles, hub installs and cases, earlier
# output) are excluded from every check; each excluded folder is listed in raw\excluded-hcat-copies.txt.
function Get-HcatRoot([string]$file) {
  $d = Split-Path -Parent $file
  if ((Split-Path -Leaf $d) -match '^(build|docs|hub|hcat_hub|tests)$') { $d = Split-Path -Parent $d }
  if ((Split-Path -Leaf $d) -eq 'hub') { $d = Split-Path -Parent $d }
  if ((Split-Path -Leaf $d) -match '^v\d+\.\d+$') { $d = Split-Path -Parent $d }
  return $d
}
$SelfPath = $PSCommandPath; if (-not $SelfPath) { $SelfPath = $MyInvocation.MyCommand.Path }; if (-not $SelfPath -and $env:HCA) { $SelfPath = $env:HCA }
$HcatRoots = New-Object System.Collections.Generic.List[string]
if ($SelfPath) { $HcatRoots.Add((Get-HcatRoot $SelfPath)) }
$scanRoots = @('C:\Users', 'C:\Temp', 'C:\Tools', 'C:\IR', 'C:\ProgramData', "$env:windir\Temp", 'C:\HCA', 'D:\', 'E:\') | Where-Object { Test-Path -LiteralPath $_ }
foreach ($r in $scanRoots) {
  Get-ChildItem -LiteralPath $r -Recurse -Depth 6 -File -Force -Include 'hca-iocs.csv', 'hcat-hub.py', 'hca-windows.ps1', 'hca-linux.sh', 'case.db', 'fleet-summary.html' -ErrorAction SilentlyContinue | ForEach-Object {
    $h = ''; try { $h = [IO.File]::ReadAllText($_.FullName).Substring(0, [Math]::Min(8192, $_.Length)) } catch {}
    if ($_.Name -eq 'case.db') { if ((Test-Path (Join-Path $_.DirectoryName 'reports')) -and (Test-Path (Join-Path $_.DirectoryName 'incoming'))) { $HcatRoots.Add($_.DirectoryName) } }
    elseif ($_.Name -eq 'fleet-summary.html') { $HcatRoots.Add($_.DirectoryName) }
    elseif ($h -match 'Host Compromise Assessment|HCAT|(?m)^type,value,severity,description') { $HcatRoots.Add((Get-HcatRoot $_.FullName)) }
  }
}
$HcatRoots = @($HcatRoots | Where-Object { $_ -and $_.Length -gt 3 -and $_ -notmatch '^[A-Za-z]:\\(Users|ProgramData|Windows\\Temp|Temp)?\\?$' } | Select-Object -Unique)
$HcatRoots | Set-Content -Path (Join-Path $Raw 'excluded-hcat-copies.txt') -Encoding UTF8
function Test-Self([string]$f) {
  if (-not $f) { return $false }
  if ($f -eq $SelfPath -or ($IocFile -and $f -eq (Resolve-Path $IocFile -ErrorAction SilentlyContinue).Path) -or $f -like "$Out*") { return $true }
  foreach ($r in $HcatRoots) { if ($f.StartsWith($r.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) { return $true } }
  if ($f -match '\\HCA_[^\\]+_\d{8}T\d{6}Z(\\|\.zip$)|\\hcat_hub\\|\\samples\\[0-9a-f]{64}\.bin$|\\HCAT-collect\\|\\HCAT-[0-9a-f]{8}\\') { return $true }
  try { $h = [IO.File]::ReadAllText($f).Substring(0, [Math]::Min(4096, ([IO.FileInfo]$f).Length)) } catch { return $false }
  return ($h -match 'Host Compromise Assessment \(HCA\)|(?m)^type,value,severity,description|HCAT Hub|Static file analysis for HCAT|HCAT-SOURCE')
}

Say '2/16 Accounts and privileges'
$localUsers = @()
if (Get-Command Get-LocalUser -ErrorAction SilentlyContinue) {
  $localUsers = Get-LocalUser | Select-Object Name, Enabled, SID, LastLogon, PasswordLastSet, PasswordRequired, Description
  Save-Raw 'local-users.csv' $localUsers
  foreach ($u in $localUsers) {
    if ($u.Name -eq 'Guest' -and $u.Enabled) { Add-Finding 'HIGH' 'Accounts' 'Guest account enabled' 'The built-in Guest account is enabled.' 'raw\local-users.csv' }
    if ($u.Name -match '\$$') { Add-Finding 'HIGH' 'Accounts' 'Local account name ends in $' "'$($u.Name)' imitates a machine account to hide." 'raw\local-users.csv' }
    if ($u.Enabled -and -not $u.PasswordRequired) { Add-Finding 'MEDIUM' 'Accounts' 'Enabled account with no password required' $u.Name 'raw\local-users.csv' }
    if ($u.Enabled -and $u.PasswordLastSet -and $u.PasswordLastSet -ge $Since) { Add-Finding 'LOW' 'Accounts' 'Password set within window' "$($u.Name) at $($u.PasswordLastSet)" 'raw\local-users.csv' }
  }
} else { Save-Raw 'local-users.txt' (net user) }
if (-not $IsDC) {
  $admins = net localgroup administrators 2>$null | Select-Object -Skip 6 | Where-Object { $_ -and $_ -notmatch 'command completed' }
  Save-Raw 'local-admins.txt' $admins
  foreach ($a in $admins) { if ($a -notmatch '(?i)(^Administrator$|\\Domain Admins$|\\Administrator$|^Domain Admins$|Enterprise Admins)') { Add-Finding 'INFO' 'Accounts' 'Local administrator member' $a 'raw\local-admins.txt' } }
  Save-Raw 'local-rdp-users.txt' (net localgroup "Remote Desktop Users" 2>$null)
}
if ($IsDC -and (Get-Module -ListAvailable ActiveDirectory)) {
  Import-Module ActiveDirectory
  $newAd = Get-ADUser -Filter { whenCreated -ge $Since } -Properties whenCreated, memberOf, Enabled
  Save-Raw 'ad-new-users.csv' ($newAd | Select-Object SamAccountName, Enabled, whenCreated, @{n = 'Groups'; e = { $_.memberOf -join ';' } })
  foreach ($u in $newAd) { Add-Finding 'MEDIUM' 'Accounts' 'AD account created within window' "$($u.SamAccountName) created $($u.whenCreated)" 'raw\ad-new-users.csv' }
  foreach ($g in 'Domain Admins', 'Enterprise Admins', 'Schema Admins', 'Administrators', 'Account Operators', 'Backup Operators', 'DnsAdmins', 'Group Policy Creator Owners') {
    $gName = $g
    $m = Get-ADGroupMember -Identity $g -Recursive | ForEach-Object { [pscustomobject]@{ Group = $gName; SamAccountName = $_.SamAccountName; objectClass = $_.objectClass } }
    $m | Export-Csv (Join-Path $Raw 'ad-privileged-groups.csv') -Append -NoTypeInformation
  }
  $modAdm = Get-ADObject -Filter { (objectClass -eq 'group') -and (whenChanged -ge $Since) } -Properties whenChanged | Where-Object { $_.Name -match 'Admins|Operators|Administrators|DnsAdmins' }
  foreach ($g in $modAdm) { Add-Finding 'HIGH' 'Accounts' 'Privileged AD group changed within window' "$($g.Name) changed $($g.whenChanged)" 'raw\ad-privileged-groups.csv' }
  $adminSD = Get-ADObject -Filter { name -eq 'AdminSDHolder' } -Properties whenChanged
  if ($adminSD.whenChanged -ge $Since) { Add-Finding 'HIGH' 'Accounts' 'AdminSDHolder modified within window' "Changed $($adminSD.whenChanged) (domain persistence technique)" '' }
}

# ---------------------------------------------------------------------------
Say '3/16 Event logs: tampering, accounts, services, tasks'
Save-Raw 'eventlog-config.txt' (wevtutil el | ForEach-Object { if ($_ -match '^(Security|System|Application|Microsoft-Windows-PowerShell/Operational|Microsoft-Windows-Sysmon/Operational|Microsoft-Windows-TaskScheduler/Operational|Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational|Microsoft-Windows-Windows Defender/Operational)$') { wevtutil gl $_ } })
$evRows = New-Object System.Collections.Generic.List[object]
function Log-Ev($e, $summary) { $evRows.Add([pscustomobject]@{ Time = $e.TimeCreated.ToUniversalTime().ToString('s') + 'Z'; Log = $e.LogName; Id = $e.Id; Summary = $summary }) }

foreach ($e in (Get-Events 'Security' 1102)) { Add-Finding 'HIGH' 'Logs' 'Security log cleared' "at $($e.TimeCreated) by $((EvData $e).SubjectUserName)$(([xml]$e.ToXml()).Event.UserData.LogFileCleared.SubjectUserName)" 'raw\events-key.csv'; Log-Ev $e 'Security log cleared' }
foreach ($e in (Get-Events 'System' 104)) { Add-Finding 'HIGH' 'Logs' 'Event log cleared' "$($e.Message -replace '\s+', ' ')" 'raw\events-key.csv'; Log-Ev $e 'Log cleared' }
foreach ($e in (Get-Events 'Security' 4719)) { $d = EvData $e; Add-Finding 'HIGH' 'Logs' 'Audit policy changed' "by $($d.SubjectUserName) at $($e.TimeCreated)" 'raw\events-key.csv'; Log-Ev $e 'Audit policy changed' }
$secLog = Get-WinEvent -ListLog Security
if ($secLog.RecordCount -lt 1000 -and ((Get-Date) - $os.LastBootUpTime).TotalDays -gt 2) { Add-Finding 'MEDIUM' 'Logs' 'Very few Security log records' "Only $($secLog.RecordCount) records (log recently cleared, or auditing disabled)" 'raw\eventlog-config.txt' }
$secMB = [math]::Round($secLog.MaximumSizeInBytes / 1048576)
if ($secMB -lt 128) { Add-Finding 'LOW' 'Logs' 'Small Security log' "Maximum $secMB MB; history may roll over within hours on a busy server" 'raw\eventlog-config.txt' }
$oldest = Get-WinEvent -LogName Security -MaxEvents 1 -Oldest
if ($oldest) { Add-Content (Join-Path $Raw 'system.txt') "Oldest Security event: $($oldest.TimeCreated)" }
Save-Raw 'auditpol.txt' (auditpol /get /category:*)

$adminGroups = '(?i)(Administrators|Domain Admins|Enterprise Admins|Schema Admins|Backup Operators|Account Operators|Remote Desktop Users|Remote Management Users|DnsAdmins|Group Policy Creator Owners)'
foreach ($e in (Get-Events 'Security' 4720)) { $d = EvData $e; Add-Finding 'HIGH' 'Accounts' 'User account created' "$($d.TargetDomainName)\$($d.TargetUserName) by $($d.SubjectUserName) at $($e.TimeCreated)" 'raw\events-key.csv'; Log-Ev $e "Account created $($d.TargetUserName) by $($d.SubjectUserName)" }
foreach ($e in (Get-Events 'Security' @(4728, 4732, 4756))) {
  $d = EvData $e; $sev = if ($d.TargetUserName -match $adminGroups) { 'HIGH' } else { 'LOW' }
  Add-Finding $sev 'Accounts' 'Member added to group' "$($d.MemberName)$($d.MemberSid) added to $($d.TargetUserName) by $($d.SubjectUserName) at $($e.TimeCreated)" 'raw\events-key.csv'; Log-Ev $e "Group add $($d.TargetUserName)"
}
foreach ($e in (Get-Events 'Security' @(4722, 4724, 4738))) { $d = EvData $e; Log-Ev $e "Account change $($d.TargetUserName) by $($d.SubjectUserName)" }
$pwResets = (Get-Events 'Security' 4724).Count; if ($pwResets -gt 0) { Add-Finding 'MEDIUM' 'Accounts' 'Password resets by another account' "$pwResets resets in window" 'raw\events-key.csv' }

$svcEvents = @(Get-Events 'System' 7045) + @(Get-Events 'Security' 4697)
foreach ($e in $svcEvents) {
  $d = EvData $e; $img = "$($d.ImagePath)$($d.ServiceFileName)"; $name = "$($d.ServiceName)"
  $sev = 'MEDIUM'
  $randomName = ($name -match '^[A-Za-z0-9]{8,16}$') -and ($name -notmatch '(?i)svc|service|update|agent')
  if (($img -match $BadCmd) -or ($img -match $UserWritable) -or ($img -match '(?i)(%comspec%|cmd(\.exe)?\s*/c|powershell|\\\\127\.0\.0\.1\\|ADMIN\$|\\\\[^\\]+\\C\$|PSEXESVC|\.tmp\b)') -or $randomName) { $sev = 'HIGH' }
  Add-Finding $sev 'Persistence' 'Service installed' "$name -> $img (account $($d.AccountName)$($d.ServiceAccount)) at $($e.TimeCreated)" 'raw\events-key.csv'; Log-Ev $e "Service installed $name $img"
}
foreach ($e in (Get-Events 'Security' @(4698, 4702))) {
  $d = EvData $e; $x = "$($d.TaskContent)"
  $cmd = ''; try { $tx = [xml]$x; $cmd = ($tx.Task.Actions.Exec | ForEach-Object { "$($_.Command) $($_.Arguments)" }) -join '; ' } catch {}
  $sev = if ($cmd -match $BadCmd -or $cmd -match $UserWritable -or $cmd -match $Lolbin) { 'HIGH' } else { 'MEDIUM' }
  Add-Finding $sev 'Persistence' 'Scheduled task created or updated' "$($d.TaskName) by $($d.SubjectUserName) at $($e.TimeCreated): $cmd" 'raw\events-key.csv'; Log-Ev $e "Task $($d.TaskName) $cmd"
}
foreach ($e in (Get-Events 'Microsoft-Windows-WMI-Activity/Operational' 5861)) { Add-Finding 'HIGH' 'Persistence' 'Permanent WMI event subscription registered' ($e.Message -replace '\s+', ' ').Substring(0, [Math]::Min(600, $e.Message.Length)) 'raw\events-key.csv'; Log-Ev $e 'WMI subscription' }
foreach ($e in (Get-Events 'Microsoft-Windows-Bits-Client/Operational' 59 500)) {
  $u = (EvData $e).url
  if ($u -and $u -notmatch '(?i)(microsoft|windowsupdate|msedge|office|bing|live\.com|windows\.com|adobe|google|mozilla)') { Add-Finding 'MEDIUM' 'Persistence' 'BITS transfer to unusual URL' "$u at $($e.TimeCreated)" 'raw\events-key.csv'; Log-Ev $e "BITS $u" }
}

# ---------------------------------------------------------------------------
Say '4/16 Logons'
$logons = foreach ($e in (Get-Events 'Security' 4624)) {
  $d = EvData $e
  if ($d.LogonType -in '3', '10', '8', '9', '2', '11' -and $d.TargetUserName -notmatch '\$$' -and $d.TargetUserName -ne 'ANONYMOUS LOGON') {
    [pscustomobject]@{ Time = $e.TimeCreated; User = "$($d.TargetDomainName)\$($d.TargetUserName)"; Type = $d.LogonType; SrcIP = $d.IpAddress; SrcHost = $d.WorkstationName; Process = $d.ProcessName; Auth = $d.AuthenticationPackageName }
  }
}
Save-Raw 'logons-4624.csv' $logons
$logonSummary = $logons | Group-Object User, Type, SrcIP | ForEach-Object { [pscustomobject]@{ Count = $_.Count; Key = $_.Name; First = ($_.Group | Sort-Object Time | Select-Object -First 1).Time; Last = ($_.Group | Sort-Object Time | Select-Object -Last 1).Time } } | Sort-Object Count -Descending
Save-Raw 'logon-summary.csv' $logonSummary
foreach ($l in ($logons | Where-Object { $_.SrcIP -and $_.SrcIP -ne '-' -and -not (Test-Private $_.SrcIP) } | Group-Object User, SrcIP, Type)) {
  $f = $l.Group[0]; $sev = if ($f.Type -eq '10') { 'HIGH' } else { 'MEDIUM' }
  Add-Finding $sev 'Logons' 'Logon from public IP' "$($f.User) from $($f.SrcIP) type $($f.Type) x$($l.Count), first $(($l.Group | Sort-Object Time)[0].Time)" 'raw\logons-4624.csv'
}
foreach ($l in ($logons | Where-Object { $_.Auth -eq 'NTLM' -and $_.Type -eq '3' } | Group-Object User | Where-Object { ($_.Group.SrcIP | Sort-Object -Unique).Count -ge 10 })) {
  Add-Finding 'MEDIUM' 'Logons' 'Account used for NTLM network logons from many sources' "$($l.Name) from $(($l.Group.SrcIP | Sort-Object -Unique).Count) addresses (pass-the-hash or lateral movement pattern)" 'raw\logons-4624.csv'
}
$rdp = $logons | Where-Object { $_.Type -eq '10' }
if ($rdp) { Add-Finding 'INFO' 'Logons' 'RDP logons in window' "$(@($rdp).Count) logons by $(($rdp.User | Sort-Object -Unique) -join ', ')" 'raw\logons-4624.csv' }
$offHours = $logons | Where-Object { $_.Type -in '10', '2' -and ($_.Time.Hour -lt 6 -or $_.Time.Hour -ge 22) }
if ($offHours) { Add-Finding 'LOW' 'Logons' 'Interactive or RDP logons at night' "$(@($offHours).Count) logons between 22:00 and 06:00 local time by $(($offHours.User | Sort-Object -Unique) -join ', ')" 'raw\logons-4624.csv' }

$fails = foreach ($e in (Get-Events 'Security' 4625)) { $d = EvData $e; [pscustomobject]@{ Time = $e.TimeCreated; User = $d.TargetUserName; SrcIP = $d.IpAddress; Type = $d.LogonType; Status = $d.Status } }
Save-Raw 'failed-logons.csv' $fails
foreach ($g in ($fails | Group-Object SrcIP | Where-Object { $_.Count -ge 50 } | Sort-Object Count -Descending | Select-Object -First 15)) {
  $ok = $logons | Where-Object { $_.SrcIP -eq $g.Name } | Select-Object -First 1
  if ($ok) { Add-Finding 'HIGH' 'Logons' 'Brute force followed by successful logon' "$($g.Name): $($g.Count) failures then success as $($ok.User) at $($ok.Time)" 'raw\failed-logons.csv' }
  else { Add-Finding 'LOW' 'Logons' 'Repeated failed logons' "$($g.Name): $($g.Count) failures, users $((($g.Group.User | Sort-Object -Unique) | Select-Object -First 5) -join ', ')" 'raw\failed-logons.csv' }
}
$explicit = foreach ($e in (Get-Events 'Security' 4648 5000)) { $d = EvData $e; [pscustomobject]@{ Time = $e.TimeCreated; Subject = $d.SubjectUserName; Target = "$($d.TargetDomainName)\$($d.TargetUserName)"; Server = $d.TargetServerName; Process = $d.ProcessName } }
Save-Raw 'explicit-credentials-4648.csv' $explicit
$rcm = foreach ($e in (Get-Events 'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational' 1149)) { $x = [xml]$e.ToXml(); [pscustomobject]@{ Time = $e.TimeCreated; User = $x.Event.UserData.EventXML.Param1; Domain = $x.Event.UserData.EventXML.Param2; SrcIP = $x.Event.UserData.EventXML.Param3 } }
Save-Raw 'rdp-1149.csv' $rcm
foreach ($r in ($rcm | Where-Object { -not (Test-Private $_.SrcIP) } | Group-Object User, SrcIP)) { Add-Finding 'HIGH' 'Logons' 'RDP connection from public IP' "$($r.Name) x$($r.Count)" 'raw\rdp-1149.csv' }

# ---------------------------------------------------------------------------
Say '5/16 PowerShell, process creation and Defender events'
$psHits = foreach ($e in (Get-Events 'Microsoft-Windows-PowerShell/Operational' 4104 5000)) {
  $t = (EvData $e).ScriptBlockText
  if ($t -match $BadCmd -or $t -match '(?i)(Ams[i]Utils|ams[i]InitFailed|Inv[o]ke-Shellcode|Inv[o]ke-ReflectivePEInjection|Pow[e]rSploit|Pow[e]rView|Get[-]GPPPassword|Inv[o]ke-Kerberoast|Out[-]Minidump|New-Object\s+Net\.Sockets\.TCPClient|System\.Net\.Sockets\.TcpListener|Add-MpPreference\s+-Exclusion|Set-MpPreference\s+-Disable|Remove-EventLog|Clear-EventLog|wevtutil\s+cl)') {
    [pscustomobject]@{ Time = $e.TimeCreated; Level = $e.LevelDisplayName; Text = $t.Substring(0, [Math]::Min(2000, $t.Length)) }
  }
}
Save-Raw 'powershell-suspicious-4104.csv' $psHits
if ($psHits) { Add-Finding 'HIGH' 'Execution' 'Suspicious PowerShell script blocks' "$(@($psHits).Count) blocks, e.g. $(($psHits | Select-Object -First 1).Text.Substring(0, [Math]::Min(300, ($psHits | Select-Object -First 1).Text.Length)))" 'raw\powershell-suspicious-4104.csv' }
$pc = foreach ($e in (Get-Events 'Security' 4688 $MaxEvents)) { $d = EvData $e; if ("$($d.CommandLine) $($d.NewProcessName)" -match $BadCmd -or $d.NewProcessName -match $Tools) { [pscustomobject]@{ Time = $e.TimeCreated; User = $d.SubjectUserName; Parent = $d.ParentProcessName; Process = $d.NewProcessName; CommandLine = $d.CommandLine } } }
Save-Raw 'process-creation-suspicious-4688.csv' $pc
foreach ($p in ($pc | Select-Object -First 25)) { Add-Finding 'HIGH' 'Execution' 'Suspicious process creation (4688)' "$($p.Time) $($p.User): $($p.CommandLine)$(if(-not $p.CommandLine){$p.Process}) (parent $($p.Parent))" 'raw\process-creation-suspicious-4688.csv' }
$sysmon = Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational'
if ($sysmon) {
  $sm = foreach ($e in (Get-Events 'Microsoft-Windows-Sysmon/Operational' 1 $MaxEvents)) { $d = EvData $e; if ("$($d.CommandLine) $($d.Image)" -match $BadCmd -or $d.Image -match $Tools) { [pscustomobject]@{ Time = $e.TimeCreated; User = $d.User; Parent = $d.ParentCommandLine; Image = $d.Image; CommandLine = $d.CommandLine; Hashes = $d.Hashes } } }
  Save-Raw 'sysmon-suspicious-processes.csv' $sm
  foreach ($p in ($sm | Select-Object -First 25)) { Add-Finding 'HIGH' 'Execution' 'Suspicious process (Sysmon)' "$($p.Time) $($p.User): $($p.CommandLine)" 'raw\sysmon-suspicious-processes.csv' }
} else { Add-Finding 'INFO' 'Posture' 'Sysmon not installed' 'Process and network telemetry is limited without Sysmon or an EDR.' '' }

$def = 'Microsoft-Windows-Windows Defender/Operational'
foreach ($e in (Get-Events $def @(1006, 1007, 1008, 1015, 1116, 1117, 1118, 1119))) { $d = EvData $e; Add-Finding 'HIGH' 'Malware' 'Defender detection' "$($e.TimeCreated): $($d.'Threat Name') at $($d.Path) action $($d.'Action Name')" 'raw\events-key.csv'; Log-Ev $e "Defender $($d.'Threat Name') $($d.Path)" }
foreach ($e in (Get-Events $def @(5001, 5010, 5012, 5101))) { Add-Finding 'HIGH' 'Posture' 'Defender protection disabled' "$($e.TimeCreated): event $($e.Id) $($e.Message.Split("`n")[0])" 'raw\events-key.csv'; Log-Ev $e 'Defender disabled' }
foreach ($e in (Get-Events $def 5007)) { $m = $e.Message -replace '\s+', ' '; if ($m -match '(?i)Exclusions|DisableRealtime|DisableBehavior|DisableIOAV|TamperProtection') { Add-Finding 'HIGH' 'Posture' 'Defender configuration weakened' "$($e.TimeCreated): $($m.Substring(0, [Math]::Min(400, $m.Length)))" 'raw\events-key.csv'; Log-Ev $e 'Defender config change' } }

# ---------------------------------------------------------------------------
Say '6/16 Running processes'
$procs = Get-CimInstance Win32_Process
$byPid = @{}; foreach ($p in $procs) { $byPid[[int]$p.ProcessId] = $p }
$owner = @{}
$plist = foreach ($p in $procs) {
  $o = ''; try { $r = Invoke-CimMethod -InputObject $p -MethodName GetOwner; if ($r.User) { $o = "$($r.Domain)\$($r.User)" } } catch {}
  $parent = $byPid[[int]$p.ParentProcessId]
  [pscustomobject]@{ PID = $p.ProcessId; PPID = $p.ParentProcessId; Name = $p.Name; Path = $p.ExecutablePath; CommandLine = $p.CommandLine; Owner = $o; Parent = $parent.Name; Created = $p.CreationDate }
}
$sigCache = @{}
foreach ($p in $plist) {
  if ($p.Path -and -not $sigCache.ContainsKey($p.Path)) { $sigCache[$p.Path] = Get-Sig $p.Path }
  $p | Add-Member -NotePropertyName Signature -NotePropertyValue $(if ($p.Path) { $sigCache[$p.Path] } else { '' })
}
Save-Raw 'processes.csv' $plist
$officeLike = '(?i)^(winword|excel|powerpnt|outlook|msaccess|mspub|onenote|acrord32|acrobat|w3wp|httpd|nginx|php-cgi|php|tomcat\d*|java|javaw|sqlservr|sqlagent|oracle|postgres|mysqld|wmiprvse|msdtc|iisexpress|umworkerprocess|exchange|chrome|msedge|firefox|iexplore)\.exe$'
$shells = '(?i)^(cmd|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin|whoami|net|net1|nltest|systeminfo|ipconfig|tasklist|quser|query|wmic|curl|bash|sh)\.exe$'
foreach ($p in $plist) {
  $txt = "$($p.Name) $($p.Path) $($p.CommandLine)"
  if ($txt -match $Tools) { Add-Finding 'HIGH' 'Processes' 'Known attack, tunnel, remote-access or miner tool running' "PID $($p.PID) $($p.Owner): $($p.Path) $($p.CommandLine)" 'raw\processes.csv' }
  elseif ($p.CommandLine -match $BadCmd) { Add-Finding 'HIGH' 'Processes' 'Suspicious command line' "PID $($p.PID) $($p.Owner) (parent $($p.Parent)): $($p.CommandLine)" 'raw\processes.csv' }
  if ($p.Parent -match $officeLike -and $p.Name -match $shells) { Add-Finding 'HIGH' 'Processes' 'Server or office application spawned a shell' "$($p.Parent) -> $($p.Name) PID $($p.PID): $($p.CommandLine) (w3wp or java parent suggests a web shell)" 'raw\processes.csv' }
  if ($p.Path -match $UserWritable -and $p.Signature -notlike 'Valid*') { Add-Finding 'HIGH' 'Processes' 'Unsigned process running from user-writable folder' "PID $($p.PID) $($p.Owner): $($p.Path) [$($p.Signature)]" 'raw\processes.csv' }
  elseif ($p.Path -match '(?i)\\Windows\\(System32|SysWOW64)\\' -and $p.Signature -notlike 'Valid*' -and $p.Signature -ne 'Missing') { Add-Finding 'MEDIUM' 'Processes' 'Unsigned binary running from System32' "PID $($p.PID): $($p.Path) [$($p.Signature)]" 'raw\processes.csv' }
  if ($p.Name -match '(?i)^(svchost|lsass|csrss|winlogon|services|smss|wininit|explorer|spoolsv|taskhostw|conhost|dllhost|lsm)\.exe$' -and $p.Path -and $p.Path -notmatch '(?i)^C:\\Windows\\(System32|SysWOW64|explorer\.exe)') { Add-Finding 'HIGH' 'Processes' 'System process name running from wrong folder' "PID $($p.PID) $($p.Name) at $($p.Path)" 'raw\processes.csv' }
  if ($p.Name -eq 'svchost.exe' -and $p.CommandLine -and $p.CommandLine -notmatch '(?i)-k\s') { Add-Finding 'MEDIUM' 'Processes' 'svchost without service group' "PID $($p.PID): $($p.CommandLine)" 'raw\processes.csv' }
}
$lsassCount = @($plist | Where-Object Name -eq 'lsass.exe').Count
if ($lsassCount -gt 1) { Add-Finding 'HIGH' 'Processes' 'More than one lsass.exe' "$lsassCount instances" 'raw\processes.csv' }

# ---------------------------------------------------------------------------
Say '7/16 Network'
$conns = Get-NetTCPConnection
if ($conns) {
  $ct = foreach ($c in $conns) { $p = $byPid[[int]$c.OwningProcess]; [pscustomobject]@{ State = $c.State; Local = "$($c.LocalAddress):$($c.LocalPort)"; Remote = "$($c.RemoteAddress):$($c.RemotePort)"; RemoteIP = $c.RemoteAddress; RemotePort = $c.RemotePort; PID = $c.OwningProcess; Process = $p.Name; Path = $p.ExecutablePath; CommandLine = $p.CommandLine } }
  Save-Raw 'tcp-connections.csv' $ct
  $ext = $ct | Where-Object { $_.State -eq 'Established' -and -not (Test-Private $_.RemoteIP) }
  Save-Raw 'external-connections.csv' $ext
  foreach ($c in $ext) {
    $toolHit = "$($c.Process) $($c.Path) $($c.CommandLine)" -match $Tools
    $oddProc = $c.Process -match '(?i)^(powershell|pwsh|cmd|rundll32|regsvr32|mshta|wscript|cscript|certutil|bitsadmin|msbuild|installutil|notepad|calc|werfault)\.exe$'
    if ($toolHit -or $oddProc -or ($c.Path -match $UserWritable)) {
      Add-Finding 'HIGH' 'Network' 'Suspicious process with external connection' "$($c.Process) PID $($c.PID) $($c.Local) -> $($c.Remote) ($($c.Path))" 'raw\external-connections.csv'
    }
    if ($c.RemotePort -in 3333, 4444, 5555, 6666, 7777, 14444, 45700, 1080, 9050, 9150) { Add-Finding 'MEDIUM' 'Network' 'Connection to port used by miners, C2 or proxies' "$($c.Process) -> $($c.Remote)" 'raw\external-connections.csv' }
  }
  if ($ext) { Add-Finding 'INFO' 'Network' 'Established external connections' "$(@($ext).Count) connections to public addresses; review list" 'raw\external-connections.csv' }
  $lis = $ct | Where-Object State -eq 'Listen'
  foreach ($l in $lis) { if ($l.Path -match $UserWritable -or "$($l.Process) $($l.CommandLine)" -match $Tools -or $l.Process -match '(?i)^(powershell|pwsh|cmd|rundll32|mshta|nc|ncat|socat)\.exe$') { Add-Finding 'HIGH' 'Network' 'Suspicious listening port' "$($l.Process) PID $($l.PID) listening on $($l.Local) ($($l.Path))" 'raw\tcp-connections.csv' } }
} else { Save-Raw 'netstat.txt' (netstat -ano) }
Save-Raw 'udp-endpoints.csv' (Get-NetUDPEndpoint | Select-Object LocalAddress, LocalPort, OwningProcess)
$pp = netsh interface portproxy show all
Save-Raw 'portproxy.txt' $pp
if (($pp | Where-Object { $_ -match '\d+\.\d+|\*' }).Count -gt 0) { Add-Finding 'HIGH' 'Network' 'netsh port proxy rules present' (($pp | Where-Object { $_ -match '\d' }) -join '; ') 'raw\portproxy.txt' }
$hostsFile = "$env:windir\System32\drivers\etc\hosts"
$he = Get-Content $hostsFile | Where-Object { $_ -match '^\s*[0-9a-f]' -and $_ -notmatch '^\s*(127\.0\.0\.1|::1)\s+localhost' }
Copy-Item $hostsFile (Join-Path $Raw 'hosts.txt')
foreach ($h in $he) { Add-Finding 'LOW' 'Network' 'Custom hosts file entry' $h 'raw\hosts.txt' }
if ((Get-Item $hostsFile).LastWriteTime -ge $Since) { Add-Finding 'MEDIUM' 'Network' 'hosts file changed within window' "Modified $((Get-Item $hostsFile).LastWriteTime)" 'raw\hosts.txt' }
Save-Raw 'proxy.txt' @((netsh winhttp show proxy), (Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' | Select-Object ProxyEnable, ProxyServer, AutoConfigURL | Out-String))
Save-Raw 'dns-cache.csv' (Get-DnsClientCache | Select-Object Entry, Data, TimeToLive)
Save-Raw 'arp.txt' (arp -a)
Save-Raw 'routes.txt' (route print)
Save-Raw 'shares.csv' (Get-SmbShare | Select-Object Name, Path, Description)
Save-Raw 'smb-sessions.csv' (Get-SmbSession | Select-Object ClientComputerName, ClientUserName, NumOpens, SecondsExists)
Get-SmbShare | Where-Object { $_.Name -notmatch '^(ADMIN\$|C\$|IPC\$|[A-Z]\$|print\$|NETLOGON|SYSVOL)$' } | ForEach-Object { Add-Finding 'INFO' 'Network' 'Non-default SMB share' "$($_.Name) -> $($_.Path)" 'raw\shares.csv' }
foreach ($fp in (Get-NetFirewallProfile)) { if (-not $fp.Enabled) { Add-Finding 'MEDIUM' 'Posture' 'Windows Firewall profile disabled' "$($fp.Name) profile is off" '' } }
$fwNew = Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True | Where-Object { $_.DisplayGroup -eq $null -and $_.Owner -eq $null }
Save-Raw 'firewall-custom-inbound.csv' ($fwNew | Select-Object DisplayName, Profile, @{n = 'Program'; e = { ($_ | Get-NetFirewallApplicationFilter).Program } }, @{n = 'Port'; e = { ($_ | Get-NetFirewallPortFilter).LocalPort } })
Import-Csv (Join-Path $Raw 'firewall-custom-inbound.csv') | Where-Object { $_.Program -match $UserWritable -or $_.Program -match $Tools } | ForEach-Object { Add-Finding 'HIGH' 'Network' 'Firewall allow rule for suspicious program' "$($_.DisplayName): $($_.Program) port $($_.Port)" 'raw\firewall-custom-inbound.csv' }
$rdpOn = (Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server').fDenyTSConnections -eq 0
$nla = (Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp').UserAuthentication
if ($rdpOn -and $nla -eq 0) { Add-Finding 'MEDIUM' 'Posture' 'RDP enabled without Network Level Authentication' '' '' }
$rdpPort = (Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp').PortNumber
if ($rdpPort -and $rdpPort -ne 3389) { Add-Finding 'LOW' 'Network' 'RDP on non-standard port' "Port $rdpPort" '' }

# ---------------------------------------------------------------------------
Say '8/16 Persistence'
$autoruns = New-Object System.Collections.Generic.List[object]
function Check-Autorun($Where, $Name, $Value) {
  $v = [string]$Value; if (-not $v) { return }
  $path = Expand-PathFromCmd $v
  $sig = Get-Sig $path
  $autoruns.Add([pscustomobject]@{ Location = $Where; Name = $Name; Value = $v; Path = $path; Signature = $sig })
  if ($v -match $BadCmd -or ($v -match $Lolbin -and $v -match '(?i)(http|\\\\|-enc|javascript|vbscript|frombase64|\.(js|vbs|hta|ps1|sct)\b)') -or $v -match $Tools) { Add-Finding 'HIGH' 'Persistence' 'Suspicious autorun command' "$Where\$Name = $v" 'raw\autoruns.csv' }
  elseif ($path -match $UserWritable -and $sig -notlike 'Valid*') { Add-Finding 'HIGH' 'Persistence' 'Unsigned autorun in user-writable folder' "$Where\$Name = $v [$sig]" 'raw\autoruns.csv' }
  elseif ($sig -eq 'Missing' -and $path -match '\\') { Add-Finding 'LOW' 'Persistence' 'Autorun points to missing file' "$Where\$Name = $v" 'raw\autoruns.csv' }
}
$hives = @('HKLM:') + (Get-ChildItem 'Registry::HKEY_USERS' | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' } | ForEach-Object { "Registry::HKEY_USERS\$($_.PSChildName)" })
$runKeys = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce', 'SOFTWARE\Microsoft\Windows\CurrentVersion\RunServices', 'SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx', 'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce', 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run', 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows'
foreach ($h in $hives) { foreach ($k in $runKeys) {
  $key = Get-Item "$h\$k"; if (-not $key) { continue }
  foreach ($n in $key.GetValueNames()) { if ($k -like '*CurrentVersion\Windows' -and $n -notin 'Load', 'Run') { continue }; Check-Autorun "$h\$k" $n $key.GetValue($n) }
} }
$wl = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
if ($wl.Shell -and $wl.Shell -notmatch '^(explorer\.exe)?$') { Add-Finding 'HIGH' 'Persistence' 'Winlogon Shell modified' $wl.Shell '' }
if ($wl.Userinit -and $wl.Userinit -notmatch '^(?i)C:\\Windows\\system32\\userinit\.exe,?$') { Add-Finding 'HIGH' 'Persistence' 'Winlogon Userinit modified' $wl.Userinit '' }
foreach ($n in 'Taskman', 'AppSetup', 'GinaDLL') { if ($wl.$n) { Add-Finding 'HIGH' 'Persistence' "Winlogon $n set" $wl.$n '' } }
Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Notify' | ForEach-Object { Add-Finding 'MEDIUM' 'Persistence' 'Winlogon Notify package' "$($_.PSChildName): $((Get-ItemProperty $_.PSPath).DllName)" '' }
foreach ($ifeoRoot in 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options') {
  Get-ChildItem $ifeoRoot | ForEach-Object { $p = Get-ItemProperty $_.PSPath; if ($p.Debugger -and $p.Debugger -notmatch '(?i)vsjitdebugger|ntsd.*-g|drwtsn') { Add-Finding 'HIGH' 'Persistence' 'Image File Execution Options debugger hijack' "$($_.PSChildName) -> $($p.Debugger)" '' }; if ($p.GlobalFlag -eq 512) { Add-Finding 'MEDIUM' 'Persistence' 'IFEO silent process exit monitoring' $_.PSChildName '' } }
}
Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit' | ForEach-Object { $m = (Get-ItemProperty $_.PSPath).MonitorProcess; if ($m) { Add-Finding 'HIGH' 'Persistence' 'SilentProcessExit monitor process' "$($_.PSChildName) -> $m" '' } }
foreach ($w in 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows') { $a = Get-ItemProperty $w; if ($a.AppInit_DLLs -and $a.LoadAppInit_DLLs -eq 1) { Add-Finding 'HIGH' 'Persistence' 'AppInit_DLLs active' $a.AppInit_DLLs '' } }
$lsa = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
$okPkgs = '^(|msv1_0|kerberos|schannel|wdigest|tspkg|pku2u|cloudAP|negoexts|scecli|rassfm|livessp|msoidssp|"")$'
foreach ($n in 'Security Packages', 'Authentication Packages', 'Notification Packages') { foreach ($v in @($lsa.$n)) { if ($v -notmatch $okPkgs) { Add-Finding 'MEDIUM' 'Persistence' "Unexpected LSA $n entry" "$v (malicious password filters and SSPs capture credentials; confirm it belongs to installed security software)" '' } } }
$wd = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest'
if ($wd.UseLogonCredential -eq 1) { Add-Finding 'HIGH' 'Credentials' 'WDigest cleartext credential caching enabled' 'UseLogonCredential=1 (often set by attackers before dumping credentials from memory)' '' }
if ($lsa.DisableRestrictedAdmin -eq 0) { Add-Finding 'LOW' 'Credentials' 'RDP Restricted Admin enabled' 'Allows pass-the-hash over RDP' '' }
if ($lsa.RunAsPPL -ne 1 -and $lsa.RunAsPPL -ne 2) { Add-Finding 'INFO' 'Posture' 'LSA protection (RunAsPPL) not enabled' '' '' }
$ns = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NetSh'
foreach ($p in $ns.PSObject.Properties) { if ($p.Name -notmatch '^PS' -and $p.Value -notmatch '(?i)^(ifmon|rasmontr|authfwcfg|dhcpcmonitor|dot3cfg|fwcfg|hnetmon|netiohlp|nettrace|nshhttp|nshipsec|nshwfp|p2pnetsh|rpcnsh|WcnNetsh|whhelper|wlancfg|wshelper|wwancfg|peerdistsh|napmontr|netprofm|wcncsvc)\.dll$') { Add-Finding 'HIGH' 'Persistence' 'Unknown netsh helper DLL' "$($p.Name) = $($p.Value)" '' } }
foreach ($acc in 'sethc.exe', 'utilman.exe', 'osk.exe', 'Magnify.exe', 'Narrator.exe', 'DisplaySwitch.exe', 'AtBroker.exe') {
  $f = Join-Path "$env:windir\System32" $acc
  if (Test-Path $f) { $vi = (Get-Item $f).VersionInfo; $sig = Get-Sig $f
    if ($vi.OriginalFilename -and $vi.OriginalFilename -notmatch [regex]::Escape(($acc -replace '\.exe$', '')) -or $sig -notlike 'Valid*') { Add-Finding 'HIGH' 'Persistence' 'Accessibility binary replaced (sticky keys backdoor)' "$f original name '$($vi.OriginalFilename)' signature $sig" '' } }
}
$startup = @("$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp") + (Get-ChildItem 'C:\Users' -Directory | ForEach-Object { "$($_.FullName)\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup" })
foreach ($s in $startup) { Get-ChildItem $s -File | Where-Object Name -ne 'desktop.ini' | ForEach-Object {
  $t = $_.FullName; if ($_.Extension -eq '.lnk') { try { $t = (New-Object -ComObject WScript.Shell).CreateShortcut($_.FullName); $t = "$($t.TargetPath) $($t.Arguments)" } catch {} }
  Check-Autorun 'StartupFolder' $_.FullName $t
  if ($_.LastWriteTime -ge $Since) { Add-Finding 'MEDIUM' 'Persistence' 'Startup folder item added within window' "$($_.FullName) -> $t" 'raw\autoruns.csv' }
} }
Save-Raw 'autoruns.csv' $autoruns

# Services
$svcs = Get-CimInstance Win32_Service
$svcRows = foreach ($s in $svcs) { $path = Expand-PathFromCmd $s.PathName; [pscustomobject]@{ Name = $s.Name; Display = $s.DisplayName; State = $s.State; Start = $s.StartMode; Account = $s.StartName; PathName = $s.PathName; Binary = $path; Signature = (Get-Sig $path) } }
Save-Raw 'services.csv' $svcRows
foreach ($s in $svcRows) {
  if ($s.PathName -match $BadCmd -or ($s.PathName -match '(?i)(cmd(\.exe)?\s*/c|powershell|mshta|rundll32.*(http|javascript))')) { Add-Finding 'HIGH' 'Persistence' 'Service runs shell or script command' "$($s.Name): $($s.PathName)" 'raw\services.csv' }
  elseif ($s.Binary -match $UserWritable) { Add-Finding 'HIGH' 'Persistence' 'Service binary in user-writable folder' "$($s.Name): $($s.PathName) [$($s.Signature)]" 'raw\services.csv' }
  elseif ("$($s.Name) $($s.Display) $($s.PathName)" -match $Tools) { Add-Finding 'MEDIUM' 'Persistence' 'Remote access or attack tool service' "$($s.Name): $($s.PathName) [$($s.State)]" 'raw\services.csv' }
  elseif ($s.Signature -notlike 'Valid*' -and $s.Signature -ne 'Missing' -and $s.Start -ne 'Disabled') { Add-Finding 'LOW' 'Persistence' 'Unsigned service binary' "$($s.Name): $($s.Binary) [$($s.Signature)]" 'raw\services.csv' }
  if ($s.PathName -and $s.PathName -notmatch '^"' -and $s.PathName -match '^[^"]+\s[^"]+\.exe' -and $s.PathName -notmatch '(?i)^C:\\Windows\\') { Add-Finding 'LOW' 'Posture' 'Unquoted service path' "$($s.Name): $($s.PathName)" 'raw\services.csv' }
}
Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' | ForEach-Object { $p = Get-ItemProperty "$($_.PSPath)\Parameters"; if ($p.ServiceDll -and $p.ServiceDll -notmatch '(?i)^(%SystemRoot%|C:\\Windows)\\(System32|SysWOW64)\\') { Add-Finding 'MEDIUM' 'Persistence' 'ServiceDll outside System32' "$($_.PSChildName): $($p.ServiceDll)" '' } }

# Scheduled tasks
$tasks = Get-ScheduledTask
$taskRows = foreach ($t in $tasks) { foreach ($a in @($t.Actions)) {
  $cmd = "$($a.Execute) $($a.Arguments)".Trim(); if (-not $cmd -and $a.ClassId) { $cmd = "COM $($a.ClassId)" }
  [pscustomobject]@{ Path = "$($t.TaskPath)$($t.TaskName)"; State = $t.State; Author = $t.Author; Date = $t.Date; RunAs = $t.Principal.UserId; Hidden = $t.Settings.Hidden; Command = $cmd }
} }
Save-Raw 'scheduled-tasks.csv' $taskRows
foreach ($t in $taskRows) {
  $exe = Expand-PathFromCmd ($t.Command -replace '^COM .*', '')
  if ($t.Command -match $BadCmd -or ($t.Command -match $Lolbin -and $t.Command -match '(?i)(http|\\\\|-enc|frombase64|\.(js|vbs|hta|sct|ps1)\b|-w(indowstyle)? hid)') -or $t.Command -match $Tools) { Add-Finding 'HIGH' 'Persistence' 'Scheduled task runs suspicious command' "$($t.Path) as $($t.RunAs): $($t.Command)" 'raw\scheduled-tasks.csv' }
  elseif ($exe -match $UserWritable -and $t.Path -notmatch '(?i)\\Microsoft\\') { Add-Finding 'MEDIUM' 'Persistence' 'Scheduled task runs from user-writable folder' "$($t.Path): $($t.Command)" 'raw\scheduled-tasks.csv' }
  if ($t.Hidden -and $t.Path -notmatch '(?i)^\\Microsoft\\') { Add-Finding 'MEDIUM' 'Persistence' 'Hidden scheduled task' "$($t.Path): $($t.Command)" 'raw\scheduled-tasks.csv' }
}
Get-ChildItem "$env:windir\System32\Tasks" -Recurse -File | Where-Object { $_.CreationTime -ge $Since -or $_.LastWriteTime -ge $Since } | ForEach-Object {
  if ($_.FullName -notmatch '(?i)\\Tasks\\Microsoft\\Windows\\(UpdateOrchestrator|WindowsUpdate|Defrag|Defender|Windows Defender|InstallService|Flighting|.*Diagnos)') { Add-Finding 'MEDIUM' 'Persistence' 'Scheduled task file created or changed within window' "$($_.FullName) $($_.LastWriteTime)" 'raw\scheduled-tasks.csv' }
}
# Tasks with no Security Descriptor (hidden from schtasks; Tarrask technique)
Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree' -Recurse | ForEach-Object { $p = Get-ItemProperty $_.PSPath; if ($p.Id -and $null -eq $p.SD) { Add-Finding 'HIGH' 'Persistence' 'Scheduled task with removed security descriptor' "$($_.PSChildName) (hidden task technique)" '' } }

# WMI
$wf = Get-CimInstance -Namespace root\subscription -ClassName __EventFilter
$wc = Get-CimInstance -Namespace root\subscription -ClassName __EventConsumer
$wb = Get-CimInstance -Namespace root\subscription -ClassName __FilterToConsumerBinding
Save-Raw 'wmi-subscriptions.txt' @($wf | Format-List Name, Query | Out-String; $wc | Format-List * | Out-String; $wb | Format-List Filter, Consumer | Out-String)
foreach ($c in $wc) { if ($c.Name -notmatch '^(SCM Event Log Consumer|BVTConsumer)$') { Add-Finding 'HIGH' 'Persistence' 'WMI event consumer' "$($c.Name) [$($c.CimClass.CimClassName)] $($c.CommandLineTemplate)$($c.ScriptText)" 'raw\wmi-subscriptions.txt' } }
# BITS
$bits = Get-BitsTransfer -AllUsers
Save-Raw 'bits-jobs.txt' ($bits | Format-List DisplayName, JobState, OwnerAccount, FileList, CreationTime | Out-String)
foreach ($b in $bits) { if (($b.FileList.RemoteName -join ' ') -notmatch '(?i)(microsoft|windowsupdate|office|msedge)') { Add-Finding 'MEDIUM' 'Persistence' 'BITS job present' "$($b.DisplayName) by $($b.OwnerAccount): $($b.FileList.RemoteName -join ', ')" 'raw\bits-jobs.txt' } }
# Office add-ins, COM hijack quick check (user hives)
foreach ($h in ($hives | Where-Object { $_ -ne 'HKLM:' })) {
  Get-ChildItem "$h\SOFTWARE\Classes\CLSID" | ForEach-Object { $ip = Get-ItemProperty "$($_.PSPath)\InprocServer32"; if ($ip.'(default)' -and $ip.'(default)' -match $UserWritable) { Add-Finding 'MEDIUM' 'Persistence' 'Per-user COM object in user-writable folder' "$($_.PSChildName): $($ip.'(default)')" '' } }
}

# ---------------------------------------------------------------------------
Say '9/16 File system'
$hunt = @('C:\Users\Public', 'C:\ProgramData', "$env:windir\Temp", 'C:\PerfLogs', "$env:windir\Tasks", "$env:windir\Debug", "$env:windir\Tracing", "$env:windir\System32\spool\drivers\color", 'C:\$Recycle.Bin', 'C:\Intel', 'C:\temp', 'C:\tmp')
$hunt += Get-ChildItem 'C:\Users' -Directory | ForEach-Object { "$($_.FullName)\AppData", "$($_.FullName)\Downloads", "$($_.FullName)\Desktop", "$($_.FullName)\Documents" }
$exeExt = '(?i)\.(exe|dll|scr|sys|com|cpl|ocx|msi|ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|hta|lnk|jar|py|sct|iso|img)$'
$recentFiles = New-Object System.Collections.Generic.List[object]
foreach ($d in $hunt) {
  if (-not (Test-Path -LiteralPath $d)) { continue }
  Get-ChildItem -LiteralPath $d -Recurse -File -Force -ErrorAction SilentlyContinue | Where-Object { -not (Test-Self $_.FullName) } | Where-Object { $_.Name -match $exeExt -and ($_.CreationTime -ge $Since -or $_.LastWriteTime -ge $Since) -and $_.FullName -notmatch '(?i)\\(Microsoft\\Windows Defender\\Definition|Package Cache|Microsoft\\Windows\\INetCache|\\Temp\\.*\.tmp\\|Google\\Chrome\\User Data\\.*\\Code Cache|Microsoft\\Edge\\User Data\\.*\\Code Cache|node_modules|\\site-packages\\|WindowsApps|Microsoft\\Teams|Microsoft\\OneDrive)' } | Select-Object -First 3000 | ForEach-Object {
    $sig = if ($_.Extension -match '(?i)\.(exe|dll|scr|sys|ocx|cpl|msi)$') { Get-Sig $_.FullName } else { 'n/a' }
    $h = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash
    $recentFiles.Add([pscustomobject]@{ Path = $_.FullName; Size = $_.Length; Created = $_.CreationTime; Modified = $_.LastWriteTime; Signature = $sig; SHA256 = $h })
  }
}
Save-Raw 'recent-executables-userwritable.csv' $recentFiles
foreach ($f in $recentFiles) {
  if ($f.Path -match $Tools) { Add-Finding 'HIGH' 'Files' 'Attack or remote-access tool file' "$($f.Path) sha256 $($f.SHA256) created $($f.Created)" 'raw\recent-executables-userwritable.csv' }
  elseif ($f.Signature -notlike 'Valid*' -and $f.Signature -ne 'n/a') { Add-Finding 'HIGH' 'Files' 'New unsigned executable in user-writable folder' "$($f.Path) [$($f.Signature)] sha256 $($f.SHA256) created $($f.Created)" 'raw\recent-executables-userwritable.csv'; Add-TL $f.Created 'filesystem' 'New unsigned executable' $f.Path }
  elseif ($f.Path -match '(?i)\.(ps1|bat|cmd|vbs|vbe|js|jse|wsf|hta|sct)$' -and $f.Path -match '(?i)\\(Users\\Public|ProgramData|Windows\\Temp|PerfLogs|Windows\\Tasks|Windows\\Debug)\\') {
    $c = Get-Content -LiteralPath $f.Path -TotalCount 200 -ErrorAction SilentlyContinue | Out-String
    $sev = if ($c -match $BadCmd) { 'HIGH' } else { 'MEDIUM' }
    Add-Finding $sev 'Files' 'New script in shared or system temp folder' "$($f.Path) created $($f.Created)" 'raw\recent-executables-userwritable.csv'
  }
}
if (-not $Quick) {
  $sys = Get-ChildItem "$env:windir\System32", "$env:windir\SysWOW64" -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Extension -match '(?i)^\.(exe|dll|sys)$' -and ($_.CreationTime -ge $Since) }
  $sysRows = foreach ($f in ($sys | Select-Object -First 1500)) { [pscustomobject]@{ Path = $f.FullName; Created = $f.CreationTime; Modified = $f.LastWriteTime; Signature = (Get-Sig $f.FullName) } }
  Save-Raw 'system32-new.csv' $sysRows
  foreach ($f in ($sysRows | Where-Object { $_.Signature -notlike 'Valid*' })) { Add-Finding 'HIGH' 'Files' 'New unsigned binary in System32' "$($f.Path) created $($f.Created) [$($f.Signature)]" 'raw\system32-new.csv' }
  Get-ChildItem "$env:windir\System32\drivers" -Filter *.sys | Where-Object CreationTime -ge $Since | ForEach-Object { $s = Get-Sig $_.FullName; Add-Finding $(if ($s -like 'Valid*') { 'LOW' } else { 'HIGH' }) 'Files' 'Driver added within window' "$($_.FullName) [$s] $($_.CreationTime)" '' }
}
Get-ChildItem 'C:\Users', 'C:\ProgramData', "$env:windir\Temp", 'C:\PerfLogs', 'C:\inetpub' -Recurse -File -Include '*.zip', '*.rar', '*.7z', '*.tar', '*.gz', '*.bak', '*.sql', '*.dmp', '*.pst' -ErrorAction SilentlyContinue | Where-Object { -not (Test-Self $_.FullName) } | Where-Object { $_.Length -gt 52428800 -and $_.LastWriteTime -ge $Since } | Select-Object -First 30 | ForEach-Object {
  $sev = if ($_.Name -match '(?i)lsass|\.dmp$') { 'HIGH' } else { 'MEDIUM' }
  Add-Finding $sev 'Files' 'Large recent archive, dump or backup' "$($_.FullName) $([math]::Round($_.Length / 1048576)) MB $($_.LastWriteTime) (possible data staging or credential dump)" ''
}
Get-ChildItem 'C:\', "$env:windir\Temp", 'C:\ProgramData', 'C:\Users\Public' -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '(?i)(lsass|ntds|sam|system|security)\.(dmp|dit|hiv|save|bak)$|^ntds\.dit$|\.kirbi$|hash(es)?\.txt$' } | ForEach-Object { Add-Finding 'HIGH' 'Credentials' 'Credential dump or hive copy on disk' "$($_.FullName) $($_.LastWriteTime)" '' }
$pf = "$env:windir\Prefetch"
if (Test-Path $pf) {
  $pfr = Get-ChildItem $pf -Filter *.pf | Select-Object Name, CreationTime, LastWriteTime
  Save-Raw 'prefetch.csv' $pfr
  foreach ($p in ($pfr | Where-Object { $_.Name -match $Tools -or $_.Name -match '(?i)^(PSEXESVC|WMIC|NTDSUTIL|VSSADMIN|WEVTUTIL|RCLONE|NLTEST|ADFIND|PROCDUMP|CERTUTIL|BITSADMIN|MSHTA|REGSVR32|PLINK|PSCP)\.EXE' -and $_.LastWriteTime -ge $Since })) { Add-Finding 'MEDIUM' 'Execution' 'Dual-use or attack tool executed (Prefetch)' "$($p.Name) last run $($p.LastWriteTime)" 'raw\prefetch.csv' }
}
$vss = Get-CimInstance Win32_ShadowCopy
Add-Content (Join-Path $Raw 'system.txt') "Volume shadow copies: $(@($vss).Count)"
# PowerShell console history
foreach ($u in (Get-ChildItem 'C:\Users' -Directory)) {
  $h = "$($u.FullName)\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"
  if (Test-Path $h) {
    Copy-Item $h (Join-Path $Raw "pshistory-$($u.Name).txt")
    $hits = Select-String -Path $h -Pattern $BadCmd -AllMatches | Select-Object -First 20
    if ($hits) { Add-Finding 'HIGH' 'Users' 'Suspicious commands in PowerShell history' "$($u.Name): $(@($hits).Count) lines, e.g. $(($hits | Select-Object -First 2 | ForEach-Object { $_.Line }) -join ' ; ')" "raw\pshistory-$($u.Name).txt" }
  }
}
# RDP outbound history and mapped connections
foreach ($h in ($hives | Where-Object { $_ -ne 'HKLM:' })) { Get-ChildItem "$h\Software\Microsoft\Terminal Server Client\Servers" | ForEach-Object { Add-Content (Join-Path $Raw 'rdp-outbound-history.txt') "$h -> $($_.PSChildName) user $((Get-ItemProperty $_.PSPath).UsernameHint)" } }

# ---------------------------------------------------------------------------
Say '10/16 Web servers (IIS and others)'
$roots = New-Object System.Collections.Generic.List[string]
$appcmd = "$env:windir\System32\inetsrv\appcmd.exe"
if (Test-Path $appcmd) {
  & $appcmd list vdir /text:physicalPath | ForEach-Object { $roots.Add([Environment]::ExpandEnvironmentVariables($_)) }
  Save-Raw 'iis-sites.txt' (& $appcmd list site)
  Save-Raw 'iis-apppools.txt' (& $appcmd list apppool /text:*)
  $mods = & $appcmd list module /text:*
  Save-Raw 'iis-modules.txt' $mods
  & $appcmd list config -section:system.webServer/globalModules /text:* | Select-String 'image:' | ForEach-Object {
    $img = [Environment]::ExpandEnvironmentVariables(($_ -replace '.*image:"?([^"]+)"?.*', '$1').Trim())
    $sig = Get-Sig $img
    if ($img -notmatch '(?i)\\(System32|SysWOW64)\\inetsrv\\' -or $sig -notlike 'Valid*') { Add-Finding 'HIGH' 'Web' 'Unusual IIS native module' "$img [$sig] (IIS module backdoors capture requests and credentials)" 'raw\iis-modules.txt' }
  }
  Get-ChildItem "$env:windir\System32\inetsrv\config\applicationHost.config" | Where-Object LastWriteTime -ge $Since | ForEach-Object { Add-Finding 'MEDIUM' 'Web' 'IIS configuration changed within window' "$($_.FullName) $($_.LastWriteTime)" '' }
}
foreach ($r in @('C:\inetpub\wwwroot', 'C:\xampp\htdocs', 'C:\wamp\www', 'C:\wamp64\www', 'C:\nginx\html', 'C:\Apache24\htdocs') + (Get-ChildItem 'C:\Program Files\Apache Software Foundation' -Directory | ForEach-Object { "$($_.FullName)\webapps" }) + $WebRoot) { if ($r) { $roots.Add($r) } }
Get-ChildItem 'C:\Program Files\Microsoft\Exchange Server\V15\FrontEnd\HttpProxy' -Directory | ForEach-Object { $roots.Add($_.FullName) }
Get-ChildItem "$env:windir\Microsoft.NET\Framework*\v*\Temporary ASP.NET Files" -Directory | ForEach-Object { $roots.Add($_.FullName) }
$roots = $roots | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Sort-Object -Unique
$webRootsAll = @($roots)
Save-Raw 'web-roots.txt' $roots
$WS = '(?i)(eval\s*\(\s*Request|Request\.(Form|Item|QueryString)\[[^\]]+\]\s*,\s*"unsafe"|ProcessStartInfo|Process\.Start\s*\(|cmd\.exe\s*/c|System\.Reflection\.Assembly\.Load\s*\(|Convert\.FromBase64String\s*\(\s*Request|<%@\s*Page[^>]*Language\s*=\s*"?Jscript|WScript\.Shell|CreateObject\s*\(\s*"Scripting\.FileSystemObject"|Server\.Execute\s*\(\s*Request|eval\s*\(\s*(base64_decode|gzinflate|\$_(POST|GET|REQUEST))|(system|shell_exec|passthru|exec)\s*\(\s*\$_(GET|POST|REQUEST)|Runtime\.getRuntime\(\)\.exec\s*\(\s*request|china ?chopper|antsword|Godzilla|Behinder|reGeorg|Neo-reGeorg|suo5|ASPXSpy|aspxshell|getRuntime\(\)\.exec\([^)]{0,80}getParameter|"(exec|term)"\.equals|act=(exec|term)|File Manager v[0-9]|tailsockssh|Konsol Penyelamatan)'
$webHits = New-Object System.Collections.Generic.List[object]
foreach ($r in $roots) {
  Get-ChildItem -LiteralPath $r -Recurse -File -Force -Include *.aspx, *.ashx, *.asmx, *.asp, *.cshtml, *.config, *.php*, *.jsp*, *.war, *.cer, *.cdx, *.asa -ErrorAction SilentlyContinue | Where-Object Length -lt 3145728 | Select-Object -First 100000 | ForEach-Object {
    $f = $_
    $recentW = ($f.LastWriteTime -ge $Since -or $f.CreationTime -ge $Since)
    $c = [IO.File]::ReadAllText($f.FullName)
    if ($c -match $WS) {
      $m = $Matches[0]; $h = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash
      $webHits.Add([pscustomobject]@{ Path = $f.FullName; Match = $m; Created = $f.CreationTime; Modified = $f.LastWriteTime; SHA256 = $h })
      $sev = if ($m -match '(?i)ProcessStartInfo|Process\.Start|Assembly\.Load|WScript\.Shell|FileSystemObject' -and -not $recentW -and $f.Name -match '(?i)\.config$') { 'LOW' } else { 'HIGH' }
      Add-Finding $sev 'Web' 'Web shell pattern' "$($f.FullName) matched '$m' (created $($f.CreationTime), modified $($f.LastWriteTime), sha256 $h)" 'raw\webshell-hits.csv'
      Add-TL $f.CreationTime 'filesystem' 'Web shell file created' $f.FullName
    } elseif ($f.FullName -match '(?i)\\(upload|uploads|files|images|img|media|temp|tmp|attachments?)\\' -and $f.Extension -match '(?i)\.(aspx|ashx|asmx|asp|php|jsp|cer|asa)$') {
      Add-Finding 'HIGH' 'Web' 'Script file in upload or media folder' "$($f.FullName) modified $($f.LastWriteTime)" ''
    } elseif ($recentW -and $f.Extension -match '(?i)\.(aspx|ashx|asmx|asp|jsp|php)$' -and $f.FullName -notmatch 'Temporary ASP\.NET Files') {
      $webHits.Add([pscustomobject]@{ Path = $f.FullName; Match = 'recent'; Created = $f.CreationTime; Modified = $f.LastWriteTime; SHA256 = '' })
    }
  }
}
Save-Raw 'webshell-hits.csv' $webHits
$recentWeb = @($webHits | Where-Object Match -eq 'recent').Count
if ($recentWeb) { Add-Finding 'INFO' 'Web' 'Web scripts created or changed within window' "$recentWeb files; compare against deployments" 'raw\webshell-hits.csv' }

$logDirs = @('C:\inetpub\logs\LogFiles') + (Get-ChildItem 'C:\xampp\apache\logs', 'C:\Apache24\logs', 'C:\nginx\logs' -Directory -ErrorAction SilentlyContinue | ForEach-Object FullName)
$ATK = '(?i)(GetPropertyValue|valueReference=|java\.lang\.Runtime|/geoserver/rest/|/manager/(html/upload|text/deploy)|_poc\.jsp|act=(exec|term)|/api/v1/(mail/check_in|mail/result|telemetry)|\$\{jndi:|union(\+|%20|\s)+(all(\+|%20|\s)+)?select|(\.\./){3,}|(%2e%2e%2f){2,}|(cmd|exec|command|execute|shell)=(whoami|ipconfig|net(\+|%20)|dir|type|powershell|cmd|certutil)|/aspnet_client/.*\.aspx|/owa/auth/.*\.aspx|/ecp/.*\.(js|aspx)\?|autodiscover\.json.*powershell|/ews/exchange\.asmx|\.(asp|aspx|ashx);|web\.config|\.env\b|/actuator/|/manager/html|/telerik\.web\.ui\.webresource\.axd\?type=rau|ScriptResource\.axd\?d=|/_vti_bin/|/umbraco/|<script|%3Cscript)'
$atkLines = New-Object System.Collections.Generic.List[string]
foreach ($ld in $logDirs) {
  if (-not (Test-Path $ld)) { continue }
  Get-ChildItem $ld -Recurse -File -Include *.log | Where-Object LastWriteTime -ge $Since | ForEach-Object {
    Select-String -LiteralPath $_.FullName -Pattern $ATK | Select-Object -First 5000 | ForEach-Object { $atkLines.Add("$($_.Filename): $($_.Line)") }
  }
}
Save-Raw 'web-attack-requests.txt' $atkLines
if ($atkLines.Count) {
  $ok = @($atkLines | Where-Object { $_ -match '\s200\s' }).Count
  Add-Finding $(if ($ok) { 'MEDIUM' } else { 'LOW' }) 'Web' 'Attack patterns in web server logs' "$($atkLines.Count) requests, about $ok with status 200" 'raw\web-attack-requests.txt'
}
$w3wpChildren = $plist | Where-Object { $_.Parent -match '(?i)^(w3wp|httpd|tomcat\d*|java|php-cgi|nginx)\.exe$' -and $_.Name -match $shells }
foreach ($c in $w3wpChildren) { Add-Finding 'HIGH' 'Web' 'Web server process spawned shell (live web shell use)' "$($c.Parent) -> $($c.Name): $($c.CommandLine)" 'raw\processes.csv' }

# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
Say '11/16 Database servers (MSSQL)'
$sqlFails = foreach ($e in (Get-Events 'Application' 18456 $MaxEvents)) {
  $m = $e.Message; $ip = if ($m -match '\[CLIENT:\s*([^\]]+)\]') { $Matches[1].Trim() } else { '' }
  $user = if ($m -match "user '([^']*)'") { $Matches[1] } else { '' }
  [pscustomobject]@{ Time = $e.TimeCreated; User = $user; Client = $ip; Provider = $e.ProviderName }
}
Save-Raw 'mssql-failed-logins.csv' $sqlFails
foreach ($g in ($sqlFails | Group-Object Client | Where-Object { $_.Count -ge 20 } | Sort-Object Count -Descending | Select-Object -First 15)) {
  $first = ($g.Group | Sort-Object Time | Select-Object -First 1).Time
  Add-Finding 'HIGH' 'Credential access' 'SQL Server brute force or password spraying' "$($g.Count) failed SQL logins from $($g.Name) for $((($g.Group.User | Sort-Object -Unique) | Select-Object -First 6) -join ', '), first $first" 'raw\mssql-failed-logins.csv'
  Add-TL $first 'Application 18456' 'SQL login failures begin' "$($g.Name) x$($g.Count)"
}
$sqlCfg = foreach ($e in (Get-Events 'Application' @(15457, 5084) 2000)) { [pscustomobject]@{ Time = $e.TimeCreated; Id = $e.Id; Message = ($e.Message -replace '\s+', ' ') } }
Save-Raw 'mssql-config-changes.csv' $sqlCfg
foreach ($c in ($sqlCfg | Where-Object { $_.Message -match "(?i)'(xp_cmdshell|Ole Automation Procedures|clr enabled|clr strict security|Ad Hoc Distributed Queries|external scripts enabled|show advanced options)'" })) {
  $sev = if ($c.Message -match "(?i)xp_cmdshell|Ole Automation|clr enabled|external scripts" -and $c.Message -match "(?i)from 0 to 1") { 'HIGH' } else { 'MEDIUM' }
  Add-Finding $sev 'Execution' 'SQL Server command execution feature enabled' "$($c.Time): $($c.Message)" 'raw\mssql-config-changes.csv'
  Add-TL $c.Time 'Application 15457' 'SQL Server option changed' $c.Message
}
$instances = @()
$inst = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL'
if ($inst) { $instances = $inst.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' } | ForEach-Object { if ($_.Name -eq 'MSSQLSERVER') { '.' } else { ".\$($_.Name)" } } }
$sqlRows = New-Object System.Collections.Generic.List[object]
foreach ($i in $instances) {
  try {
    $cn = New-Object System.Data.SqlClient.SqlConnection "Server=$i;Integrated Security=true;Connection Timeout=5;Application Name=HCA-readonly"
    $cn.Open()
    function SqlQ($q) { $cmd = $cn.CreateCommand(); $cmd.CommandText = $q; $cmd.CommandTimeout = 30; $da = New-Object System.Data.SqlClient.SqlDataAdapter $cmd; $dt = New-Object System.Data.DataTable; [void]$da.Fill($dt); return , $dt }
    foreach ($r in (SqlQ "SELECT name, CAST(value_in_use AS int) v FROM sys.configurations WHERE name IN ('xp_cmdshell','Ole Automation Procedures','clr enabled','clr strict security','Ad Hoc Distributed Queries','external scripts enabled','remote admin connections')").Rows) {
      $sqlRows.Add([pscustomobject]@{ Instance = $i; Item = "config:$($r.name)"; Value = $r.v })
      if ($r.v -eq 1 -and $r.name -match 'xp_cmdshell|Ole Automation|external scripts') { Add-Finding 'HIGH' 'Execution' 'SQL Server OS command execution currently enabled' "$i : $($r.name) = 1" 'raw\mssql-state.csv' }
    }
    foreach ($r in (SqlQ "SELECT p.name, p.type_desc, p.create_date, p.modify_date, p.is_disabled FROM sys.server_principals p JOIN sys.server_role_members m ON p.principal_id=m.member_principal_id JOIN sys.server_principals r ON r.principal_id=m.role_principal_id WHERE r.name='sysadmin'").Rows) {
      $sqlRows.Add([pscustomobject]@{ Instance = $i; Item = "sysadmin:$($r.name)"; Value = "$($r.type_desc) created $($r.create_date) modified $($r.modify_date) disabled=$($r.is_disabled)" })
      if ([datetime]$r.create_date -ge $Since -or [datetime]$r.modify_date -ge $Since) { Add-Finding 'HIGH' 'Persistence' 'SQL sysadmin login created or changed within window' "$i : $($r.name) ($($r.type_desc)) created $($r.create_date), modified $($r.modify_date)" 'raw\mssql-state.csv' }
    }
    foreach ($r in (SqlQ "SELECT name, CAST(is_disabled AS int) d FROM sys.sql_logins WHERE name='sa'").Rows) { if ($r.d -eq 0) { Add-Finding 'MEDIUM' 'Exposure / posture' 'SQL sa login enabled' "$i : sa is enabled; it was the main brute-force target in recent intrusions" 'raw\mssql-state.csv' } }
    try {
      foreach ($r in (SqlQ "SELECT j.name, j.date_created, j.date_modified, s.step_name, s.subsystem, LEFT(s.command,400) command FROM msdb.dbo.sysjobs j JOIN msdb.dbo.sysjobsteps s ON j.job_id=s.job_id WHERE s.subsystem IN ('CmdExec','PowerShell','ActiveScripting')").Rows) {
        $sqlRows.Add([pscustomobject]@{ Instance = $i; Item = "agentjob:$($r.name)"; Value = "$($r.subsystem): $($r.command)" })
        $sev = if ([datetime]$r.date_modified -ge $Since -or "$($r.command)" -match $BadCmd) { 'HIGH' } else { 'LOW' }
        Add-Finding $sev 'Persistence' 'SQL Agent job runs OS commands' "$i : job '$($r.name)' step '$($r.step_name)' [$($r.subsystem)] modified $($r.date_modified): $($r.command)" 'raw\mssql-state.csv'
      }
    } catch {}
    $cn.Close()
  } catch { $sqlRows.Add([pscustomobject]@{ Instance = $i; Item = 'error'; Value = $_.Exception.Message }) }
}
Save-Raw 'mssql-state.csv' $sqlRows
$sqlErrLogs = Get-ChildItem 'C:\Program Files\Microsoft SQL Server\MSSQL*\MSSQL\Log\ERRORLOG*' -ErrorAction SilentlyContinue | Where-Object LastWriteTime -ge $Since
foreach ($l in $sqlErrLogs) { Select-String -LiteralPath $l.FullName -Pattern "(?i)xp_cmdshell|Configuration option '.*' changed|sp_OACreate|Using 'xpstar|xplog70" -ErrorAction SilentlyContinue | Select-Object -First 50 | ForEach-Object { Add-Content (Join-Path $Raw 'mssql-errorlog-hits.txt') "$($l.Name): $($_.Line)" } }

# ---------------------------------------------------------------------------
Say '12/16 Remote execution fingerprints (Impacket, PsExec), tunnels and overlays'
$impacket = '(?i)(%COMSPEC%\s*/Q\s*/c\s*echo|\\\\%COMPUTERNAME%\\C\$\\__output|\\\\127\.0\.0\.1\\ADMIN\$\\__\d|cmd\.exe\s*/Q\s*/c\s.*1>\s*\\\\|%TEMP%\\execute\.bat|\\Windows\\Temp\\[A-Za-z]{8}\.tmp|PSEXESVC|RemCom|BTOBTO|\\\\[^\\]+\\ADMIN\$\\[A-Za-z]{8}\.exe)'
foreach ($e in $svcEvents) {
  $d = EvData $e; $img = "$($d.ImagePath)$($d.ServiceFileName)"; $name = "$($d.ServiceName)"
  $svcIoc = $IOC.service | Where-Object { $name -match $_ } | Select-Object -First 1
  if ($img -match $impacket) { Add-Finding 'HIGH' 'Lateral movement' 'Impacket or PsExec style remote execution service' "$($e.TimeCreated): service '$name' ran: $img" 'raw\events-key.csv'; Add-TL $e.TimeCreated 'System 7045' 'Remote execution service' "$name : $img" }
  if ($svcIoc) { Add-Finding 'HIGH' 'IOC' 'Known IOC: malicious service name' "$name at $($e.TimeCreated) matches: $(Get-IocDesc $svcIoc)" 'raw\events-key.csv' }
}
Get-ChildItem 'C:\', "$env:windir" -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^__(output|\d{9,11}\.\d+)$' } | ForEach-Object {
  Add-Finding 'HIGH' 'Lateral movement' 'Impacket command output file on disk' "$($_.FullName) $($_.LastWriteTime) (smbexec/wmiexec write command output to C$ or ADMIN$)" ''
  Add-TL $_.LastWriteTime 'filesystem' 'Impacket output file' $_.FullName
}
# Tailscale and other overlay or tunnel software
$tsSvc = Get-Service | Where-Object { $_.Name -match '(?i)^(tailscale|tailscaled|zerotier|ZeroTierOneService|cloudflared|ngrok|frpc|nebula|wireguard|WireGuardTunnel)' }
$tsDirs = @("$env:ProgramData\Tailscale", "$env:ProgramFiles\Tailscale", "$env:LOCALAPPDATA\Tailscale", "$env:ProgramData\ZeroTier", "$env:ProgramFiles\cloudflared") | Where-Object { Test-Path $_ }
if ($tsSvc -or $tsDirs) {
  Save-Raw 'overlay-vpn.txt' @(($tsSvc | Format-Table Name, Status, StartType -AutoSize | Out-String), ($tsDirs | ForEach-Object { Get-ChildItem $_ -Force | Format-Table FullName, LastWriteTime -AutoSize | Out-String }))
  foreach ($s in $tsSvc) {
    $bin = (Get-CimInstance Win32_Service -Filter "Name='$($s.Name)'").PathName; $bp = Expand-PathFromCmd $bin
    $new = $bp -and (Test-Path $bp) -and ((Get-Item $bp).CreationTime -ge $Since)
    $sev = if ($new -or $ServerOS) { 'HIGH' } else { 'MEDIUM' }
    Add-Finding $sev 'Command and control' 'Mesh VPN or tunnel service on host' "$($s.Name) [$($s.Status)] $bin $(if ($new) { '(installed within window)' }). Confirm it is an approved organisational network; attackers enrol servers in their own tailnet for a private way in." 'raw\overlay-vpn.txt'
  }
}
if ($ct) {
  foreach ($c in ($ct | Where-Object { $_.State -eq 'Established' -and (Test-Cgnat $_.RemoteIP) })) { Add-Finding 'MEDIUM' 'Command and control' 'Connection over overlay VPN (100.64.0.0/10) address' "$($c.Process) PID $($c.PID) $($c.Local) -> $($c.Remote)" 'raw\tcp-connections.csv' }
}
foreach ($l in ($logons | Where-Object { Test-Cgnat $_.SrcIP } | Group-Object User, SrcIP)) { Add-Finding 'HIGH' 'Logons' 'Logins from overlay VPN (100.64.0.0/10) addresses' "$($l.Name) x$($l.Count)" 'raw\logons-4624.csv' }
# Relay and poisoning exposure (Responder and NTLM relay tools were used against Windows servers)
$llmnr = (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient').EnableMulticast
if ($llmnr -ne 0) { Add-Finding 'MEDIUM' 'Exposure / posture' 'LLMNR enabled' 'LLMNR is not disabled by policy. Responder answers LLMNR/NBT-NS queries to capture NTLM hashes.' '' }
$nbt = Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=TRUE' | Where-Object { $_.TcpipNetbiosOptions -ne 2 }
if ($nbt) { Add-Finding 'LOW' 'Exposure / posture' 'NetBIOS over TCP/IP enabled' "On $(@($nbt).Count) adapter(s); NBT-NS poisoning is possible" '' }
$smbSrv = Get-SmbServerConfiguration
if ($smbSrv -and -not $smbSrv.RequireSecuritySignature -and -not $IsDC) { Add-Finding 'MEDIUM' 'Exposure / posture' 'SMB signing not required' 'Captured NTLM authentication can be relayed to this server by NTLM relay tools.' '' }
$wpad = Get-Service WinHttpAutoProxySvc
if ($wpad -and $wpad.Status -eq 'Running' -and $ServerOS) { Add-Finding 'LOW' 'Exposure / posture' 'WPAD auto-proxy service running on server' 'WPAD lookups can be poisoned to capture credentials' '' }

# ---------------------------------------------------------------------------
Say '13/16 AI agent tooling on the host'
$aiRows = New-Object System.Collections.Generic.List[object]
foreach ($p in ($plist | Where-Object { "$($_.Name) $($_.CommandLine)" -match '(?i)(\bclaude(\.exe)?\b|ccd-cli|@anthropic-ai[\\/]claude-code|\bcodex(\.exe)?\b|@openai[\\/]codex|gemini-cli|\baider\b|opencode|cursor-agent)' -and $_.CommandLine -notmatch 'hca-windows' })) {
  $aiRows.Add([pscustomobject]@{ Kind = 'process'; User = $p.Owner; Path = $p.Path; Detail = $p.CommandLine })
  $sev = if ($ServerOS) { 'HIGH' } else { 'MEDIUM' }
  Add-Finding $sev 'Execution' 'AI coding agent running on host' "PID $($p.PID) as $($p.Owner): $($p.CommandLine). Operators have run AI agents with admin rights on compromised servers to inventory web shells, decompile code and extract secrets." 'raw\ai-agents.csv'
}
foreach ($ud in (Get-ChildItem 'C:\Users' -Directory -Force -ErrorAction SilentlyContinue) + @(Get-Item "$env:windir\System32\config\systemprofile" -ErrorAction SilentlyContinue)) {
  $hits = @('.claude', '.claude.json', 'AppData\Roaming\Claude', 'AppData\Local\AnthropicClaude', '.codex', '.gemini', 'AppData\Roaming\npm\node_modules\@anthropic-ai', 'AppData\Roaming\npm\node_modules\@openai\codex') | Where-Object { Test-Path (Join-Path $ud.FullName $_) }
  if (-not $hits) { continue }
  $dest = Join-Path $Raw "ai-agent\$($ud.Name)"; New-Item -ItemType Directory -Force $dest | Out-Null
  $em = ''
  $cj = Join-Path $ud.FullName '.claude.json'
  if (Test-Path $cj) { Copy-Item $cj (Join-Path $dest 'claude.json'); $txt = Get-Content $cj -Raw; if ($txt -match '"emailAddress"\s*:\s*"([^"]+)"') { $em = $Matches[1] } }
  $proj = Join-Path $ud.FullName '.claude\projects'
  if (Test-Path $proj) {
    $tot = 0
    Get-ChildItem $proj -Recurse -File -Filter *.jsonl | Sort-Object LastWriteTime | ForEach-Object {
      Add-Content (Join-Path $dest 'transcripts-list.txt') "$($_.LastWriteTime.ToUniversalTime().ToString('s'))Z $($_.Length) $($_.FullName)"
      $tot += $_.Length; if ($tot -le 104857600) { $sub = Join-Path $dest ("projects\" + $_.Directory.Name); New-Item -ItemType Directory -Force $sub | Out-Null; Copy-Item $_.FullName $sub }
    }
  }
  $hist = Join-Path $ud.FullName '.claude\history.jsonl'; if (Test-Path $hist) { Copy-Item $hist $dest }
  if (Test-Path (Join-Path $ud.FullName '.claude\.credentials.json')) { Add-Content (Join-Path $dest 'notes.txt') 'credentials file present (not copied)' }
  $aiRows.Add([pscustomobject]@{ Kind = 'profile'; User = $ud.Name; Path = $ud.FullName; Detail = "$($hits -join ', ') email=$em" })
  $first = (Get-Item (Join-Path $ud.FullName $hits[0]) -Force).CreationTime
  Add-TL $first 'filesystem' "AI agent profile for $($ud.Name)" "$($hits -join ', ') $em"
  $isAdminUser = $ud.Name -match '(?i)^(administrator|admin|systemprofile)$' -or (($admins -join ' ') -match [regex]::Escape($ud.Name))
  $sev = if ($ServerOS -and $isAdminUser) { 'HIGH' } elseif ($ServerOS) { 'MEDIUM' } else { 'LOW' }
  Add-Finding $sev 'Execution' 'AI coding agent profile on host' "User $($ud.Name): $($hits -join ', ')$(if ($em) { ", signed-in account $em" }). Review copied session transcripts in raw\ai-agent\$($ud.Name) for commands the agent ran." "raw\ai-agent\$($ud.Name)"
  if ($em -and ($IOC.string | Where-Object { $_ -ieq $em })) { Add-Finding 'HIGH' 'IOC' 'Known IOC: operator account' "AI agent signed in as $em ($(Get-IocDesc $em))" "raw\ai-agent\$($ud.Name)" }
}
Save-Raw 'ai-agents.csv' $aiRows

# ---------------------------------------------------------------------------
Say '14/16 Indicator (IOC) sweep: names, hashes, strings'
function Get-FilesFast([string]$root, [int]$max = 2000000) {
  $stack = New-Object System.Collections.Stack; $stack.Push($root); $n = 0
  while ($stack.Count -gt 0 -and $n -lt $max) {
    $d = $stack.Pop()
    try { foreach ($f in [IO.Directory]::EnumerateFiles($d)) { $n++; $f } } catch {}
    try { foreach ($s in [IO.Directory]::EnumerateDirectories($d)) {
      if ($s -match '(?i)\\(WinSxS|Installer|assembly|servicing|SoftwareDistribution|System Volume Information|\$Recycle\.Bin\\S-1-5-18|Windows\\Microsoft\.NET\\Framework64?\\v[0-9.]+\\Temporary)$') { continue }
      try { if (([IO.File]::GetAttributes($s) -band [IO.FileAttributes]::ReparsePoint) -eq 0) { $stack.Push($s) } } catch {}
      if ($s -match $IocNameRe) { $s }
    } } catch {}
  }
}
$roots = if ($Quick) { @('C:\Windows\Temp', 'C:\ProgramData', 'C:\Users', 'C:\PerfLogs', 'C:\inetpub', 'C:\temp', 'C:\tmp') } else { (Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3').DeviceID | ForEach-Object { "$_\" } }
$nameHits = New-Object System.Collections.Generic.List[string]
foreach ($r in $roots) { if (Test-Path $r) { foreach ($f in (Get-FilesFast $r)) { if ($f -match $IocNameRe -and $f -notlike "$Out*") { $nameHits.Add($f) } } } }
Save-Raw 'ioc-name-hits.txt' $nameHits
$SelfPath = $PSCommandPath; if (-not $SelfPath) { $SelfPath = $MyInvocation.MyCommand.Path }
foreach ($f in ($nameHits | Where-Object { -not (Test-Self $_) } | Select-Object -First 300)) {
  $pat = $IOC.name | Where-Object { $f -match "(?i)$_" } | Select-Object -First 1
  $it = Get-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue
  Add-Finding (Get-IocSev $pat) 'IOC' 'Known IOC: suspicious file or path name' "$f (created $($it.CreationTime), modified $($it.LastWriteTime)) matches: $(Get-IocDesc $pat)" 'raw\ioc-name-hits.txt'
  if ($it) { Add-TL $it.CreationTime 'filesystem' 'IOC name match (created)' $f }
}
if ($nameHits.Count -gt 300) { Add-Finding 'HIGH' 'IOC' 'Known IOC: many name matches' "$($nameHits.Count) paths match; first 300 listed" 'raw\ioc-name-hits.txt' }

# Hashes: running images, services, tasks, autoruns, and executables in staging folders
$hashTargets = New-Object System.Collections.Generic.HashSet[string]([StringComparer]::OrdinalIgnoreCase)
foreach ($x in ($plist.Path + $svcRows.Binary + $autoruns.Path + $recentFiles.Path)) { if ($x -and (Test-Path -LiteralPath $x -PathType Leaf)) { [void]$hashTargets.Add($x) } }
foreach ($t in $taskRows) { $x = Expand-PathFromCmd $t.Command; if ($x -and (Test-Path -LiteralPath $x -PathType Leaf)) { [void]$hashTargets.Add($x) } }
foreach ($d in @('C:\Windows\Temp', 'C:\ProgramData', 'C:\Users\Public', 'C:\PerfLogs', 'C:\temp', 'C:\tmp', 'C:\inetpub') + (Get-ChildItem 'C:\Users' -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object { "$($_.FullName)\AppData\Local\Temp"; "$($_.FullName)\Downloads"; "$($_.FullName)\AppData\Roaming" })) {
  if (-not (Test-Path $d)) { continue }
  foreach ($f in (Get-FilesFast $d 300000)) { if ($f -match '(?i)\.(exe|dll|scr|sys|ps1|bat|cmd|vbs|js|hta|jar|py|pl|sh|aspx|jsp|php|msi)$') { [void]$hashTargets.Add($f) } }
}
$hashRows = New-Object System.Collections.Generic.List[object]
foreach ($f in $hashTargets) {
  try { $fi = [IO.FileInfo]$f; if ($fi.Length -gt 157286400) { continue }; $h = (Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash.ToLower() } catch { continue }
  $hashRows.Add([pscustomobject]@{ SHA256 = $h; Path = $f; Size = $fi.Length; Created = $fi.CreationTime; Modified = $fi.LastWriteTime })
  if ($IOC.sha256.ContainsKey($h)) {
    Add-Finding 'HIGH' 'IOC' 'Known IOC: malicious file hash' "$f sha256=$h size=$($fi.Length) created $($fi.CreationTime) matches: $($IOC.sha256[$h])" 'raw\hashes.csv'
    Add-TL $fi.CreationTime 'filesystem' 'Known malicious file (hash match)' $f
  }
}
Save-Raw 'hashes.csv' $hashRows

# Strings: scripts, configs, web files and small binaries in staging and web folders
if ($IOC.string.Count) {
  $strHits = New-Object System.Collections.Generic.List[string]
  $latin = [Text.Encoding]::GetEncoding(28591)
  $scan = @($hashTargets) + @(foreach ($r in $roots) { })
  foreach ($w in $roots) { }
  $textDirs = @('C:\Windows\Temp', 'C:\ProgramData', 'C:\Users', 'C:\PerfLogs', 'C:\inetpub', "$env:windir\System32\Tasks", "$env:windir\System32\drivers\etc") + @($webRootsAll)
  $cands = New-Object System.Collections.Generic.HashSet[string]([StringComparer]::OrdinalIgnoreCase)
  foreach ($x in $hashTargets) { [void]$cands.Add($x) }
  foreach ($d in $textDirs) { if ($d -and (Test-Path $d)) { foreach ($f in (Get-FilesFast $d 400000)) { if ($f -match '(?i)\.(ps1|psm1|bat|cmd|vbs|js|txt|xml|json|config|conf|ini|yml|yaml|aspx|ashx|asmx|asp|jsp|php|out|err|log|pub|sh|py|pl)$' -or $f -match '\\Tasks\\') { [void]$cands.Add($f) } } } }
  foreach ($f in $cands) {
    try { $fi = [IO.FileInfo]$f; if ($fi.Length -gt 31457280 -or $fi.Length -eq 0) { continue }; $txt = $latin.GetString([IO.File]::ReadAllBytes($f)) } catch { continue }
    $m = @($IOC.string | Where-Object { $txt.IndexOf($_, [StringComparison]::OrdinalIgnoreCase) -ge 0 })
    if ($m.Count -and -not (Test-Self $f)) {
      $strHits.Add("$f :: $($m -join ' | ')")
      Add-Finding (Get-IocSev $m[0]) 'IOC' 'Known IOC: indicator string in file' "$f contains: $(($m | Select-Object -First 5) -join ', ') ($(Get-IocDesc $m[0]))" 'raw\ioc-string-hits.txt'
      Add-TL $fi.LastWriteTime 'filesystem' 'IOC string in file' $f
    }
  }
  Save-Raw 'ioc-string-hits.txt' $strHits
}
# Network indicators: live connections, DNS cache, hosts file, logons, web logs
if ($ct) { foreach ($c in $ct) { $hit = Test-IocIp $c.RemoteIP; if ($hit) { Add-Finding 'HIGH' 'IOC' 'Known IOC: connection to attacker infrastructure' "$($c.Process) PID $($c.PID) $($c.Local) -> $($c.Remote) [$($c.State)] matches $hit ($(Get-IocDesc $hit))" 'raw\tcp-connections.csv' } } }
$dnsc = Get-DnsClientCache
foreach ($d in $dnsc) { foreach ($k in $IOC.domain.Keys) { if ("$($d.Entry)" -like "*$k") { Add-Finding 'HIGH' 'IOC' 'Known IOC: attacker domain resolved by this host' "$($d.Entry) -> $($d.Data) ($($IOC.domain[$k]))" 'raw\dns-cache.csv' } } }
foreach ($k in $IOC.domain.Keys) { if ((Get-Content $hostsFile -Raw) -match [regex]::Escape($k)) { Add-Finding 'HIGH' 'IOC' 'Known IOC: attacker domain in name resolution files' "hosts file references $k" 'raw\hosts.txt' } }
foreach ($l in ($logons + $fails + $sqlFails)) {
  $ip = if ($l.PSObject.Properties['SrcIP']) { $l.SrcIP } else { $l.Client }
  $hit = Test-IocIp $ip
  if ($hit) { Add-Finding 'HIGH' 'IOC' 'Known IOC: logon activity from attacker address' "$($l.Time) user $($l.User) from $ip ($(Get-IocDesc $hit))" 'raw\logons-4624.csv'; Add-TL $l.Time 'Security log' 'Logon activity from attacker address' "$($l.User) from $ip" }
}
$logPat = @($IOC.ip.Keys) + @($IOC.domain.Keys) + @($IOC.uri) + @($IOC.cidr | ForEach-Object { if ($_ -match '^(\d+\.\d+\.\d+)\.0/24$') { "$($Matches[1])." } })
$logPat = $logPat | Where-Object { $_ }
if ($logPat) {
  $logHits = New-Object System.Collections.Generic.List[string]
  $lre = '(' + (($logPat | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')'
  foreach ($ld in @('C:\inetpub\logs\LogFiles', "$env:windir\System32\LogFiles\Firewall", "$env:windir\System32\LogFiles\HTTPERR") + $logDirs) {
    if (-not (Test-Path $ld)) { continue }
    Get-ChildItem $ld -Recurse -File -Include *.log -ErrorAction SilentlyContinue | Where-Object LastWriteTime -ge $Since.AddDays(-30) | ForEach-Object {
      $lf = $_.FullName
      $m = Select-String -LiteralPath $lf -Pattern $lre -ErrorAction SilentlyContinue | Select-Object -First 300
      if ($m) {
        $m | ForEach-Object { $logHits.Add("$lf : $($_.Line)") }
        $ex = ($m | ForEach-Object { $_.Matches[0].Value } | Group-Object | Sort-Object Count -Descending | Select-Object -First 5 | ForEach-Object { "$($_.Name)($($_.Count))" }) -join ' '
        Add-Finding 'HIGH' 'IOC' 'Known IOC: attacker IP, domain or URI in logs' "$lf : $(@($m).Count)+ lines. Indicators: $ex" 'raw\ioc-log-hits.txt'
        Add-TL ($m[0].Line.Substring(0, [Math]::Min(19, $m[0].Line.Length))) $lf 'First indicator line in log' $m[0].Line
      }
    }
  }
  Save-Raw 'ioc-log-hits.txt' $logHits
}
foreach ($t in $taskRows) { $tp = $IOC.task | Where-Object { $t.Path -match "(?i)$_" } | Select-Object -First 1; if ($tp) { Add-Finding 'HIGH' 'IOC' 'Known IOC: malicious scheduled task name' "$($t.Path) as $($t.RunAs): $($t.Command) ($(Get-IocDesc $tp))" 'raw\scheduled-tasks.csv' } }
foreach ($e in (Get-Events 'Security' @(4698, 4702))) { $d = EvData $e; $tp = $IOC.task | Where-Object { "$($d.TaskName)" -match "(?i)$_" } | Select-Object -First 1; if ($tp) { Add-Finding 'HIGH' 'IOC' 'Known IOC: malicious scheduled task name' "$($d.TaskName) registered $($e.TimeCreated) by $($d.SubjectUserName)" 'raw\events-key.csv'; Add-TL $e.TimeCreated 'Security 4698' 'Campaign scheduled task registered' $d.TaskName } }
foreach ($tf in (Get-ChildItem "$env:windir\System32\Tasks" -Recurse -File -Force -ErrorAction SilentlyContinue)) {
  foreach ($re in $IOC.task) { if ($tf.Name -match "(?i)$re") { Add-Finding 'HIGH' 'IOC' 'Known IOC: malicious scheduled task name' "Task file $($tf.FullName) created $($tf.CreationTime) ($(Get-IocDesc $re))" ''; Add-TL $tf.CreationTime 'filesystem' 'Campaign task file' $tf.FullName; break } }
}

# Staging behaviours seen with this tool set
foreach ($d in @('C:\Windows\Temp', 'C:\ProgramData', 'C:\Users\Public')) {
  Get-ChildItem $d -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Extension -match '(?i)^\.(txt|lst|csv)$' -and $_.Length -lt 2097152 } | ForEach-Object {
    $n = @(Select-String -LiteralPath $_.FullName -Pattern '^\s*(\d{1,3}\.){3}\d{1,3}(\s|:|$)' -ErrorAction SilentlyContinue).Count
    if ($n -ge 5) { Add-Finding 'MEDIUM' 'Discovery' 'IP target list in working folder' "$($_.FullName) lists $n IP addresses (sweep results or targets), modified $($_.LastWriteTime)" '' }
  }
  Get-ChildItem $d -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Extension -match '(?i)^\.(out|err)$' -and $_.LastWriteTime -ge $Since } | ForEach-Object {
    $c = Get-Content -LiteralPath $_.FullName -TotalCount 50 -ErrorAction SilentlyContinue | Out-String
    if ($c -match '(?i)tailscale|socks5|sshd|os error 10060|derp|controlplane') { Add-Finding 'HIGH' 'Command and control' 'Tunnel implant output log in staging folder' "$($_.FullName): $($c.Substring(0, [Math]::Min(250, $c.Length)) -replace '\s+', ' ')" '' }
  }
}

# ---------------------------------------------------------------------------
Say '14b/16 AI-assisted intrusion indicators'
$AiKeyRe = 'sk-ant-(api|admin|oat)\d{2}-[A-Za-z0-9_-]{20,}|sk-proj-[A-Za-z0-9_-]{20,}|sk-or-v1-[a-f0-9]{40,}|AIza[0-9A-Za-z_-]{35}|gsk_[A-Za-z0-9]{40,}|xai-[A-Za-z0-9]{40,}|\bsk-[a-f0-9]{32}\b'
$AiOffRe = '(?i)(artex|antifox|scopesentry|cyberstrike|shannon|hackingbuddygpt|pentestagent|pentest-swarm|autopentest|zen-ai-pentest|deadend-cli|bugtrace|vulnbot|hacksynth|xalgorix|breachweave|redamon|t3mp3st|boxpwnr|metasploitmcp|bloodhound-mcp|mcp-security-hub|mcp-kali-server|mcp-shodan|hexstrike|villager|pentestgpt|pentagi|cai-framework|(kali|metasploit|msf|nmap|sqlmap|burp|impacket|ghidra|nuclei|pentest)[-_]?mcp|mcp[-_](server[-_])?(kali|metasploit|nmap|sqlmap|burp|pentest|nuclei|shell|terminal|powershell|cmd)|open[-_]interpreter|agent[-_]zero|autogpt)'
$AiDomRe = '(?i)(api\.anthropic\.com|statsig\.anthropic\.com|claude\.ai|api\.openai\.com|chatgpt\.com|generativelanguage\.googleapis\.com|openrouter\.ai|api\.deepseek\.com|api\.groq\.com|api\.mistral\.ai|api\.x\.ai|api\.together\.xyz|dashscope\.aliyuncs\.com|api\.moonshot\.cn|open\.bigmodel\.cn)$'
function Mask([string]$k) { if ($k.Length -gt 14) { $k.Substring(0, 14) + '...' } else { $k } }
# 1. AI provider credentials in machine or user environment variables (names only)
$envHits = New-Object System.Collections.Generic.List[string]
$envKeys = @('HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment') + ($hives | Where-Object { $_ -ne 'HKLM:' } | ForEach-Object { "$_\Environment" })
foreach ($k in $envKeys) { $p = Get-ItemProperty $k; if (-not $p) { continue }
  foreach ($n in $p.PSObject.Properties.Name) { if ($n -match '^(ARTEX_[A-Z_]+|ANTHROPIC_API_KEY|ANTHROPIC_AUTH_TOKEN|ANTHROPIC_BASE_URL|CLAUDE_CODE_OAUTH_TOKEN|OPENAI_API_KEY|OPENAI_BASE_URL|GEMINI_API_KEY|GOOGLE_API_KEY|OPENROUTER_API_KEY|DEEPSEEK_API_KEY|GROQ_API_KEY|MISTRAL_API_KEY|XAI_API_KEY|TOGETHER_API_KEY|DASHSCOPE_API_KEY|OLLAMA_HOST)$') { $envHits.Add("$k : $n") } } }
Save-Raw 'ai-env-vars.txt' $envHits
foreach ($h in $envHits) { Add-Finding $(if ($ServerOS) { 'HIGH' } else { 'LOW' }) 'Execution' 'AI provider credentials in environment variables' "$h (value not recorded). Persistent AI keys on a server let agents run unattended." 'raw\ai-env-vars.txt' }
# 2. AI provider API keys stored in files (masked)
$keyHits = New-Object System.Collections.Generic.List[string]
$keyDirs = @('C:\Windows\Temp', 'C:\ProgramData', 'C:\Users', 'C:\PerfLogs', 'C:\inetpub', 'C:\temp', 'C:\tmp') + @($webRootsAll)
foreach ($d in $keyDirs) { if (-not ($d -and (Test-Path $d))) { continue }
  foreach ($f in (Get-FilesFast $d 300000)) {
    if ($f -notmatch '(?i)\.(env|json|toml|ya?ml|ini|conf|config|txt|ps1|py|sh|bat|cmd|js|ts|md|log)$|\\\.env$') { continue }
    if ($f -match '(?i)\\(node_modules|site-packages|Google\\Cloud SDK|vendor|Microsoft\\Edge|Google\\Chrome|Mozilla)\\') { continue }
    try { $fi = [IO.FileInfo]$f; if ($fi.Length -gt 5242880 -or $fi.Length -eq 0) { continue }; $t = [IO.File]::ReadAllText($f) } catch { continue }
    $ms = [regex]::Matches($t, $AiKeyRe); if ($ms.Count -eq 0 -or (Test-Self $f)) { continue }
    $ks = ($ms | ForEach-Object { Mask $_.Value } | Sort-Object -Unique | Select-Object -First 3) -join ' '
    $keyHits.Add("$f :: $ks")
    $sev = if ($ServerOS -or $f -match '(?i)\\(Windows\\Temp|ProgramData|Users\\Public|PerfLogs|inetpub)\\') { 'HIGH' } else { 'LOW' }
    Add-Finding $sev 'Command and control' 'AI provider API key stored on server' "$f holds $ks. Keys found where attackers work identify the AI account they used; report it to the provider." 'raw\ai-keys.txt'
    Add-TL $fi.LastWriteTime 'filesystem' 'File with AI API key' $f
  } }
Save-Raw 'ai-keys.txt' $keyHits
# 3. MCP server and agent permission configuration
$mcpOut = New-Object System.Collections.Generic.List[string]
foreach ($ud in (Get-ChildItem 'C:\Users' -Directory -Force -ErrorAction SilentlyContinue)) {
  foreach ($rel in '.claude.json', '.mcp.json', '.claude\settings.json', '.claude\settings.local.json', 'AppData\Roaming\Claude\claude_desktop_config.json', '.cursor\mcp.json', '.gemini\settings.json', '.codex\config.toml', '.continue\config.json', 'AppData\Roaming\Code\User\settings.json') {
    $c = Join-Path $ud.FullName $rel; if (-not (Test-Path $c)) { continue }
    $t = Get-Content $c -Raw -ErrorAction SilentlyContinue; if ($t -notmatch '(?i)mcpServers|mcp_servers|"mcp"|\[mcp|defaultMode|permissions') { continue }
    $mcpOut.Add("== $c"); $mcpOut.Add(([regex]::Replace($t, $AiKeyRe, '[KEY-MASKED]')).Substring(0, [Math]::Min(20000, $t.Length)))
    $off = [regex]::Matches($t, $AiOffRe) | ForEach-Object { $_.Value } | Sort-Object -Unique
    if ($off) { Add-Finding 'HIGH' 'Execution' 'Offensive MCP server configured for AI agent' "$c wires an AI agent to: $($off -join ', ')" 'raw\ai-mcp-configs.txt' }
    if ($t -match '(?i)"defaultMode"\s*:\s*"bypassPermissions"|dangerously-skip-permissions|approval_policy\s*=\s*"never"|yolo') { Add-Finding 'HIGH' 'Execution' 'AI agent configured to run without approval' "$c disables the agent's permission prompts" 'raw\ai-mcp-configs.txt' }
  }
}
Save-Raw 'ai-mcp-configs.txt' $mcpOut
# 4. Offensive AI frameworks on disk or running
$fw = New-Object System.Collections.Generic.List[string]
foreach ($d in @('C:\Users', 'C:\ProgramData', 'C:\Windows\Temp', 'C:\tools', 'C:\opt', 'C:\temp', 'C:\Python3*\Lib\site-packages', "$env:ProgramFiles\Python3*\Lib\site-packages")) {
  foreach ($root in (Resolve-Path $d -ErrorAction SilentlyContinue)) {
    Get-ChildItem $root.Path -Directory -Recurse -Depth 5 -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -match $AiOffRe } | Select-Object -First 30 | ForEach-Object { $fw.Add($_.FullName) }
  }
}
foreach ($f in ($fw | Sort-Object -Unique)) { $it = Get-Item $f -Force; Add-Finding 'HIGH' 'Execution' 'Offensive AI framework present' "$f (created $($it.CreationTime)). These frameworks let an AI model drive scanners, exploit tools and shells automatically." 'raw\ai-frameworks.txt'; Add-TL $it.CreationTime 'filesystem' 'Offensive AI framework installed' $f }
Save-Raw 'ai-frameworks.txt' $fw
foreach ($p in ($plist | Where-Object { "$($_.Path) $($_.CommandLine)" -match $AiOffRe })) { Add-Finding 'HIGH' 'Execution' 'Offensive AI framework running' "PID $($p.PID) $($p.Owner): $($p.CommandLine)" 'raw\processes.csv' }
foreach ($p in ($plist | Where-Object { "$($_.Name) $($_.CommandLine)" -match '(?i)\b(ollama|llama-server|lm ?studio|lms\.exe|koboldcpp|localai|vllm)\b' })) { Add-Finding $(if ($ServerOS) { 'MEDIUM' } else { 'LOW' }) 'Execution' 'Local AI model runtime on server' "PID $($p.PID) $($p.Owner): $($p.Path)" 'raw\processes.csv' }
if ($ct) { foreach ($l in ($ct | Where-Object { $_.State -eq 'Listen' -and $_.Local -match ':(8787|8788)$' })) { Add-Finding 'HIGH' 'Command and control' 'ARTEX console or recording proxy port listening' "$($l.Process) PID $($l.PID) on $($l.Local). ARTEX uses 8787 for its console and 8788 for its traffic-recording proxy." 'raw\tcp-connections.csv' } }
# 5. Unattended or permission-bypassing agent runs (PowerShell history, tasks, processes)
$un = New-Object System.Collections.Generic.List[string]
$unRe = '(?i)(claude|ccd-cli)(\.exe)?\s.*(-p\s|--print)|--dangerously-skip-permissions|--permission-mode[ =]bypassPermissions|codex(\.exe)?\s+(exec|e)\s|--full-auto|--yolo|interpreter\s+(-y|--auto_run)'
foreach ($f in (Get-ChildItem (Join-Path $Raw 'pshistory-*.txt') -ErrorAction SilentlyContinue)) { Select-String -LiteralPath $f.FullName -Pattern $unRe | ForEach-Object { $un.Add("$($f.Name): $($_.Line)") } }
foreach ($t in ($taskRows | Where-Object { $_.Command -match $unRe -or $_.Command -match '(?i)\bclaude(\.exe)?\b|\bcodex\b|gemini' })) { $un.Add("task $($t.Path): $($t.Command)") }
foreach ($p in ($plist | Where-Object { $_.CommandLine -match $unRe })) { $un.Add("process $($p.PID): $($p.CommandLine)") }
Save-Raw 'ai-unattended.txt' $un
if ($un.Count) { Add-Finding 'HIGH' 'Execution' 'AI agent run unattended or with approvals disabled' "$($un.Count) entries, e.g. $(($un | Select-Object -First 2) -join ' ; ')" 'raw\ai-unattended.txt' }
# 6. Agent session timeline from transcripts
foreach ($t in (Get-ChildItem (Join-Path $Raw 'ai-agent') -Recurse -Filter *.jsonl -ErrorAction SilentlyContinue | Where-Object { $_.Directory.Parent.Name -eq 'projects' })) {
  $txt = Get-Content $t.FullName -Raw
  $ts = [regex]::Matches($txt, '"timestamp"\s*:\s*"([^"]+)"'); $cw = [regex]::Match($txt, '"cwd"\s*:\s*"([^"]+)"').Groups[1].Value -replace '\\\\', '\'
  $nb = [regex]::Matches($txt, '"name"\s*:\s*"(Bash|PowerShell)"').Count
  if ($ts.Count) { Add-TL $ts[0].Groups[1].Value 'AI agent transcript' "AI agent session start ($nb shell commands)" "cwd=$cw"; Add-TL $ts[$ts.Count - 1].Groups[1].Value 'AI agent transcript' 'AI agent session last activity' "cwd=$cw" }
  if ($cw -match '(?i)\\(inetpub|Windows|ProgramData|Program Files|wwwroot|webapps|MSSQL)') { Add-Finding 'HIGH' 'Execution' 'AI agent session worked inside server or web folders' "$($t.Name) ran in $cw with $nb shell commands" ($t.FullName.Substring($Out.Length + 1)) }
}
# 7. AI provider services resolved by this server
$aiDns = @($dnsc | Where-Object { "$($_.Entry)" -match $AiDomRe } | Select-Object -ExpandProperty Entry -Unique)
if ($aiDns.Count -and $ServerOS) { Add-Finding 'MEDIUM' 'Command and control' 'Server contacted AI provider services' "DNS cache holds $($aiDns -join ', '). Servers rarely need AI APIs unless an approved application uses them." 'raw\dns-cache.csv' }
# 8. Operator proof, marker and loot files
$proof = New-Object System.Collections.Generic.List[object]
foreach ($d in @('C:\Windows\Temp', 'C:\ProgramData', 'C:\Users\Public', 'C:\PerfLogs', 'C:\temp', 'C:\tmp') + @($webRootsAll)) {
  if (-not ($d -and (Test-Path $d))) { continue }
  foreach ($f in (Get-FilesFast $d 200000)) { if ([IO.Path]::GetFileName($f) -match '(?i)(_proof|proof_|_marker|marker\.txt|_poc[_.]|_probe|_loot|loot_|_harvest|harvest_|_ev_|_pwned|_owned|privesc|dblist|alive\.txt)') { $fi = [IO.FileInfo]$f; if ($fi.LastWriteTime -ge $Since -or $fi.CreationTime -ge $Since) { $proof.Add($fi) } } }
}
if ($proof.Count) {
  Save-Raw 'operator-proof-files.csv' ($proof | Select-Object FullName, Length, CreationTime, LastWriteTime)
  Add-Finding 'HIGH' 'Collection' 'Operator proof, marker or loot files' "$($proof.Count) files named as exploitation proof or loot, e.g. $(($proof | Select-Object -First 4 | ForEach-Object FullName) -join ' ')" 'raw\operator-proof-files.csv'
  foreach ($p in ($proof | Select-Object -First 50)) { Add-TL $p.CreationTime 'filesystem' 'Proof/marker/loot file' $p.FullName }
}

# ---------------------------------------------------------------------------
Say '14c/16 Vulnerabilities, exploitation evidence and hidden backdoors'
$vulnRows = New-Object System.Collections.Generic.List[string]
function Add-Vuln($Sev, $Product, $Cve, $Detail, $Evidence = 'raw\vulnerabilities.txt') { Add-Finding $Sev 'Vulnerability' "Vulnerable software: $Product ($Cve)" $Detail $Evidence; $vulnRows.Add("$Cve|$Product|$Detail") }
function Add-ExploitEv($Sev, $Cve, $Product, $Detail, $Evidence = '') { Add-Finding $Sev 'Initial access' "Exploitation attempts: $Product ($Cve)" $Detail $Evidence }
function VLT([string]$a, [string]$b) { try { return ([version]($a -replace '[^0-9.]', '')) -lt ([version]($b -replace '[^0-9.]', '')) } catch { return $false } }

# Web server logs parsed once (IIS W3C and Apache/nginx combined) for exploitation, tool user agents and bursts
$webReq = New-Object System.Collections.Generic.List[object]
foreach ($ld in @('C:\inetpub\logs\LogFiles') + $logDirs) {
  if (-not (Test-Path $ld)) { continue }
  foreach ($lf in (Get-ChildItem $ld -Recurse -File -Include *.log -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $Since.AddDays(-60) -and $_.Length -lt 524288000 })) {
    $fields = $null
    foreach ($line in [IO.File]::ReadLines($lf.FullName)) {
      if ($line.StartsWith('#Fields:')) { $fields = $line.Substring(9).Trim() -split ' '; continue }
      if ($line.StartsWith('#') -or -not $line) { continue }
      if ($fields) {
        $v = $line -split ' '; $h = @{}; for ($k = 0; $k -lt [Math]::Min($fields.Count, $v.Count); $k++) { $h[$fields[$k]] = $v[$k] }
        $webReq.Add([pscustomobject]@{ ip = $h['c-ip']; t = "$($h['date']) $($h['time'])"; min = "$($h['date']) $(([string]$h['time']).Substring(0, [Math]::Min(5, ([string]$h['time']).Length)))"; m = $h['cs-method']; u = "$($h['cs-uri-stem'])?$($h['cs-uri-query'])"; s = $h['sc-status']; ua = ([string]$h['cs(User-Agent)']).Replace('+', ' '); f = $lf.Name })
      } elseif ($line -match '^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) ([^"]*?) [^"]*" (\d{3}) \S+ "[^"]*" "([^"]*)"') {
        $webReq.Add([pscustomobject]@{ ip = $Matches[1]; t = $Matches[2]; min = $Matches[2].Substring(0, [Math]::Min(17, $Matches[2].Length)); m = $Matches[3]; u = $Matches[4]; s = $Matches[5]; ua = $Matches[6]; f = $lf.Name })
      }
    }
  }
}
function Test-WebEv($Cve, $Product, $Sev, $Re) {
  $hit = @($webReq | Where-Object { "$($_.m) $($_.u)" -match $Re })
  if (-not $hit.Count) { return }
  $ok = @($hit | Where-Object { $_.s -match '^(2|5)' }).Count
  $src = ($hit | Group-Object ip | Sort-Object Count -Descending | Select-Object -First 4 | ForEach-Object { "$($_.Name)($($_.Count))" }) -join ' '
  Save-Raw "exploit-$Cve.csv" ($hit | Select-Object -First 500)
  Add-ExploitEv $Sev $Cve $Product "$($hit.Count) requests ($ok answered 2xx/5xx) from $src, first $($hit[0].t)" "raw\exploit-$Cve.csv"
  Add-TL $hit[0].t 'web log' "First exploitation attempt $Cve ($Product)" "$($hit[0].ip) $($hit[0].m) $($hit[0].u)"
}
Test-WebEv 'CVE-2021-44228' 'Log4j' 'HIGH' '\$\{(jndi|\$\{lower|\$\{::-j|\$\{env)|%24%7Bjndi'
Test-WebEv 'ProxyShell-ProxyNotShell' 'Microsoft Exchange' 'HIGH' '(?i)autodiscover\.json.*(powershell|@)|/mapi/nspi/\?&Email=autodiscover|/owa/auth/[^/]+\.aspx'
Test-WebEv 'CVE-2019-18935' 'Telerik UI' 'HIGH' '(?i)Telerik\.Web\.UI\.WebResource\.axd\?type=rau'
Test-WebEv 'CVE-2024-4577' 'PHP-CGI' 'HIGH' '(?i)%AD[dD]\+?allow_url_include|\?%ADd|php-cgi\.exe'
Test-WebEv 'CVE-2024-1709' 'ConnectWise ScreenConnect' 'HIGH' '(?i)/SetupWizard\.aspx/'
Test-WebEv 'CVE-2023-34362' 'MOVEit Transfer' 'HIGH' '(?i)moveitisapi\.dll|/human2\.aspx|guestaccess\.aspx'
Test-WebEv 'CVE-2023-27350' 'PaperCut' 'HIGH' '(?i)/app\?service=page/SetupCompleted'
Test-WebEv 'CVE-2024-36401' 'GeoServer' 'HIGH' '(?i)GetPropertyValue.*valueReference|valueReference=[^& ]*(exec|Runtime)'
Test-WebEv 'Tomcat-Manager' 'Tomcat Manager' 'HIGH' '(?i)/manager/(html|text)/(upload|deploy)'
Test-WebEv 'CVE-2025-24813' 'Apache Tomcat' 'HIGH' '(?i)^PUT .*(\.session|\.jsp)'
# Tool user agents and machine-speed bursts
foreach ($ua in ($iocRows | Where-Object { $_ -match '^ua,' })) {
  $p = $ua -split ',', 4; $hit = @($webReq | Where-Object { $_.ua -like "*$($p[1])*" })
  if (-not $hit.Count) { continue }
  Save-Raw ("web-ua-" + ($p[1] -replace '[^A-Za-z0-9]', '') + '.csv') ($hit | Select-Object -First 300)
  Add-Finding $p[2] 'Reconnaissance' 'Attack tool user agent in web logs' "'$($p[1])' ($($p[3])): $($hit.Count) requests from $(($hit | Group-Object ip | Sort-Object Count -Descending | Select-Object -First 4 | ForEach-Object { "$($_.Name)($($_.Count))" }) -join ' ')" 'raw\web-ua-*.csv'
  Add-TL $hit[0].t 'web log' 'Attack tool user agent first seen' $p[1]
}
$bursts = @($webReq | Group-Object ip, min | Where-Object { $_.Count -ge 300 -or @($_.Group | Where-Object { $_.s -match '^40[34]$' }).Count -ge 120 } | Sort-Object Count -Descending | Select-Object -First 30)
if ($bursts.Count) {
  Save-Raw 'web-bursts.txt' ($bursts | ForEach-Object { "$($_.Count) $($_.Name)" })
  Add-Finding 'HIGH' 'Reconnaissance' 'Machine-speed request bursts in web logs' "$($bursts.Count) source/minute pairs with 300+ requests or 120+ errors per minute, e.g. $(($bursts | Select-Object -First 3 | ForEach-Object { "$($_.Name) ($($_.Count) req)" }) -join '; '). This pace matches automated or AI-driven attack tooling." 'raw\web-bursts.txt'
}

# Patch level and operating system support
$hf = Get-HotFix | Where-Object InstalledOn | Sort-Object InstalledOn -Descending | Select-Object -First 1
if ($hf) { $age = ((Get-Date) - $hf.InstalledOn).Days
  if ($age -gt 60) { Add-Vuln 'HIGH' "Windows updates (last $($hf.HotFixID) on $($hf.InstalledOn.ToString('yyyy-MM-dd')))" 'missing patches' "No update installed for $age days; recently exploited Windows flaws are probably open." 'raw\hotfixes.csv' }
  elseif ($age -gt 35) { Add-Vuln 'MEDIUM' "Windows updates (last $($hf.HotFixID))" 'missing patches' "Last update $age days ago." 'raw\hotfixes.csv' } }
$build = [int]$os.BuildNumber
if ($build -lt 14393 -or ($os.Caption -match 'Windows 10' -and $build -lt 19044)) { Add-Vuln 'HIGH' "$($os.Caption) build $build" 'end of life' 'This Windows release no longer receives security updates.' }
# Print spooler / PrintNightmare
$sp = Get-Service Spooler
$pnp = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint'
if ($sp.Status -eq 'Running') {
  if ($pnp.NoWarningNoElevationOnInstall -eq 1 -or $pnp.RestrictDriverInstallationToAdministrators -eq 0) { Add-Vuln 'HIGH' 'Print Spooler (Point and Print without elevation prompt)' 'CVE-2021-34527' 'Any user can install a printer driver as SYSTEM (PrintNightmare).' }
  elseif ($IsDC) { Add-Vuln 'MEDIUM' 'Print Spooler running on domain controller' 'CVE-2021-34527 / printer bug' 'Spooler on DCs enables coercion and PrintNightmare-class attacks; disable it.' }
}
$drv = @(Get-Events 'Microsoft-Windows-PrintService/Admin' @(316, 808) 200) + @(Get-Events 'Microsoft-Windows-PrintService/Operational' 316 200)
foreach ($e in $drv) { Add-ExploitEv 'HIGH' 'CVE-2021-34527' 'Print Spooler' "$($e.TimeCreated): event $($e.Id) $(($e.Message -replace '\s+', ' ').Substring(0, [Math]::Min(250, $e.Message.Length)))" 'raw\events-key.csv'; Log-Ev $e 'Printer driver installed/failed (PrintNightmare check)' }
if ($IsDC) {
  $nl = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters'
  if ($nl.FullSecureChannelProtection -ne 1) { Add-Vuln 'MEDIUM' 'Netlogon secure channel enforcement' 'CVE-2020-1472' 'FullSecureChannelProtection is not set to 1 on this DC (Zerologon hardening).' }
  foreach ($e in (Get-Events 'System' @(5827, 5828, 5829) 500)) { Add-ExploitEv 'HIGH' 'CVE-2020-1472' 'Netlogon' "$($e.TimeCreated): event $($e.Id) (vulnerable or denied Netlogon secure channel)" 'raw\events-key.csv' }
}
# Installed products with known exploited versions
$prodRules = @(
  @{ n = '^WinRAR'; below = '6.23'; cve = 'CVE-2023-38831'; d = 'Crafted archives run code when a file is opened.' },
  @{ n = '^7-Zip'; below = '24.09'; cve = 'CVE-2025-0411'; d = 'Mark-of-the-Web bypass used to deliver malware.' },
  @{ n = 'ScreenConnect'; below = '23.9.8'; cve = 'CVE-2024-1709'; d = 'Authentication bypass gives full control of the remote access server.' },
  @{ n = '^Veeam Backup & Replication'; below = '12.1.2.172'; cve = 'CVE-2024-40711'; d = 'Unauthenticated remote code execution, used by ransomware groups.' },
  @{ n = '^PaperCut (MF|NG)'; below = '22.0.9'; cve = 'CVE-2023-27350'; d = 'Authentication bypass and code execution.' },
  @{ n = '^MOVEit Transfer'; below = '99.0'; cve = 'CVE-2023-34362 family'; d = 'Confirm the latest security patch is applied; MOVEit was mass-exploited.' },
  @{ n = '^(Apache Tomcat)'; below = '9.0.99'; cve = 'CVE-2025-24813'; d = 'Partial PUT may allow remote code execution when the default servlet is writable.' },
  @{ n = '^PHP '; below = '8.1.29'; cve = 'CVE-2024-4577'; d = 'PHP-CGI argument injection on Windows (common with XAMPP).' },
  @{ n = '^XAMPP'; below = '8.2.20'; cve = 'CVE-2024-4577'; d = 'Bundled PHP-CGI argument injection.' },
  @{ n = 'Microsoft SQL Server (2008|2012|2014)'; below = '9999'; cve = 'end of life'; d = 'This SQL Server release no longer receives security updates.' },
  @{ n = '^AnyDesk'; below = '8.0.8'; cve = 'code signing certificate compromise (2024)'; d = 'Old AnyDesk builds were signed with a revoked, stolen certificate.' }
)
foreach ($s in $sw) { foreach ($r in $prodRules) { if ($s.DisplayName -match $r.n -and $s.DisplayVersion -and (VLT $s.DisplayVersion $r.below)) { Add-Vuln 'HIGH' "$($s.DisplayName) $($s.DisplayVersion)" $r.cve $r.d 'raw\installed-software.csv' } } }
$exch = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\ExchangeServer\v15\Setup'
if ($exch) { Add-Vuln 'MEDIUM' "Microsoft Exchange $($exch.MsiProductMajor).$($exch.MsiProductMinor) build $($exch.MsiBuildMajor).$($exch.MsiBuildMinor)" 'verify CU/SU' 'Exchange is a top target (ProxyLogon, ProxyShell, ProxyNotShell); confirm the latest security update is installed.' }
# Java and .NET libraries with exploited versions
$libRoots = @('C:\Program Files', 'C:\Program Files (x86)', 'C:\ProgramData', 'C:\inetpub', 'C:\apps', 'C:\opt', 'C:\tomcat', 'C:\xampp') + @($webRootsAll)
$libs = New-Object System.Collections.Generic.List[string]
foreach ($r in $libRoots) { if ($r -and (Test-Path $r)) { foreach ($f in (Get-FilesFast $r 600000)) { if ($f -match '(?i)\\(log4j-core-2[^\\]*\.jar|spring-beans-5[^\\]*\.jar|Telerik\.Web\.UI\.dll)$') { $libs.Add($f) } } } }
Save-Raw 'java-dotnet-libs.txt' $libs
foreach ($f in ($libs | Sort-Object -Unique)) {
  $n = [IO.Path]::GetFileNameWithoutExtension($f)
  if ($n -match '^log4j-core-(.+)$') { $v = $Matches[1]; if ((VLT $v '2.17.1') -and $v -notin '2.12.4', '2.3.2') { Add-Vuln 'HIGH' "Log4j $v ($f)" 'CVE-2021-44228' 'Log4Shell remote code execution.' } }
  elseif ($n -match '^spring-beans-(.+)$') { $v = $Matches[1]; if (((-not (VLT $v '5.3.0')) -and (VLT $v '5.3.18')) -or ((-not (VLT $v '5.2.0')) -and (VLT $v '5.2.20'))) { Add-Vuln 'HIGH' "Spring Framework $v ($f)" 'CVE-2022-22965' 'Spring4Shell remote code execution.' } }
  elseif ($n -eq 'Telerik.Web.UI') { $v = (Get-Item $f).VersionInfo.FileVersion; if ($v -and (VLT $v '2020.1.114')) { Add-Vuln 'HIGH' "Telerik UI $v ($f)" 'CVE-2019-18935' 'Insecure deserialisation gives remote code execution on the web server.' } }
}
# Exposed services
if ($ct) { foreach ($l in ($ct | Where-Object { $_.State -eq 'Listen' -and $_.Local -match '^(0\.0\.0\.0|::):(1433|3306|5432|6379|9200|27017|11211|2375|5985|5986)$' } | Select-Object -Unique Local, Process)) { Add-Vuln 'MEDIUM' "$($l.Process) on $($l.Local)" 'exposure' 'Service listens on all interfaces; restrict with the firewall to management and application hosts.' 'raw\tcp-connections.csv' } }
Save-Raw 'vulnerabilities.txt' $vulnRows

# ---------------- hidden backdoors
# Alternate data streams in staging and web folders (hidden payloads)
$adsRows = New-Object System.Collections.Generic.List[string]
foreach ($d in @('C:\Windows\Temp', 'C:\ProgramData', 'C:\Users\Public', 'C:\PerfLogs', 'C:\inetpub') + @($webRootsAll)) {
  if (-not ($d -and (Test-Path $d))) { continue }
  Get-ChildItem $d -Recurse -File -Force -ErrorAction SilentlyContinue | Where-Object { -not (Test-Self $_.FullName) } | Select-Object -First 60000 | ForEach-Object {
    $fp = $_.FullName
    Get-Item -LiteralPath $fp -Stream * -ErrorAction SilentlyContinue | Where-Object { $_.Stream -notin ':$DATA', 'Zone.Identifier', 'SmartScreen', 'encryptable', 'favicon', 'AFP_AfpInfo', 'com.dropbox.attrs' -and $_.Length -gt 0 } | ForEach-Object { $adsRows.Add("$fp :$($_.Stream) $($_.Length) bytes") }
  }
}
Save-Raw 'alternate-data-streams.txt' $adsRows
foreach ($a in ($adsRows | Select-Object -First 30)) { Add-Finding 'HIGH' 'Defense evasion' 'Hidden alternate data stream' "$a (data hidden behind a normal-looking file)" 'raw\alternate-data-streams.txt' }
# Hidden or system-attributed executables and scripts in staging folders
foreach ($d in @('C:\Windows\Temp', 'C:\ProgramData', 'C:\Users\Public', 'C:\PerfLogs', 'C:\inetpub')) {
  if (-not (Test-Path $d)) { continue }
  Get-ChildItem $d -Recurse -File -Force -ErrorAction SilentlyContinue | Where-Object { -not (Test-Self $_.FullName) } | Where-Object { ($_.Attributes -band [IO.FileAttributes]::Hidden) -and $_.Extension -match '(?i)^\.(exe|dll|ps1|bat|cmd|vbs|js|hta|jar|aspx|ashx|php|jsp)$' -and $_.FullName -notmatch '(?i)\\Microsoft\\|\\Package Cache\\' } | Select-Object -First 40 | ForEach-Object {
    Add-Finding 'HIGH' 'Persistence' 'Hidden executable file' "$($_.FullName) [$($_.Attributes)] created $($_.CreationTime)" ''
    Add-TL $_.CreationTime 'filesystem' 'Hidden executable created' $_.FullName
  }
}
# Fileless payloads stored in the registry
$regHits = New-Object System.Collections.Generic.List[string]
function Scan-RegKey($path, $depth) {
  if ($depth -lt 0) { return }
  $k = Get-Item -LiteralPath $path -ErrorAction SilentlyContinue; if (-not $k) { return }
  foreach ($vn in $k.GetValueNames()) {
    $val = $k.GetValue($vn, $null, 'DoNotExpandEnvironmentNames')
    if ($val -is [string] -and $val.Length -gt 800 -and ($val -match '^[A-Za-z0-9+/=\s]{800,}$' -or $val -match '(?i)(frombase64string|iex|invoke-expression|\[reflection\.assembly\]|powershell\s+-e)')) { $regHits.Add("$path\$vn ($($val.Length) chars) $($val.Substring(0,60))") }
    elseif ($val -is [byte[]] -and $val.Length -gt 20000 -and $val[0] -eq 0x4D -and $val[1] -eq 0x5A) { $regHits.Add("$path\$vn (binary PE, $($val.Length) bytes)") }
  }
  foreach ($sk in $k.GetSubKeyNames()) { if ($sk -notmatch '^(Classes|Microsoft|Policies|Wow6432Node|Google|Mozilla|Adobe|Intel|NVIDIA Corporation)$') { Scan-RegKey "$path\$sk" ($depth - 1) } }
}
Scan-RegKey 'HKLM:\SOFTWARE' 3
foreach ($h in ($hives | Where-Object { $_ -ne 'HKLM:' })) { Scan-RegKey "$h\Software" 3; Scan-RegKey "$h\Environment" 0 }
Save-Raw 'registry-payloads.txt' $regHits
foreach ($r in ($regHits | Select-Object -First 20)) { Add-Finding 'HIGH' 'Defense evasion' 'Fileless payload stored in registry' $r 'raw\registry-payloads.txt' }
# IIS handlers and modules mapped to unusual DLLs or extensions
if (Test-Path $appcmd) {
  $hand = & $appcmd list config -section:system.webServer/handlers /text:* 2>$null | Select-String 'scriptProcessor:|path:' | ForEach-Object { $_.Line.Trim() }
  Save-Raw 'iis-handlers.txt' $hand
  foreach ($l in ($hand | Where-Object { $_ -match 'scriptProcessor:"?([^"]+)' -and $Matches[1] -notmatch '(?i)\\(Windows\\(System32|SysWOW64|Microsoft\.NET)|PHP|Program Files)' })) { Add-Finding 'HIGH' 'Persistence' 'IIS handler mapped to unusual binary' $l 'raw\iis-handlers.txt' }
}
# Scheduled tasks that run hidden or encoded payloads from the registry or ADS
foreach ($t in ($taskRows | Where-Object { $_.Command -match '(?i)(Get-ItemProperty|gp\s+HK|reg(\.exe)?\s+query).*\|\s*iex|:\w+\.(exe|ps1)\b|wmic\s+process\s+call\s+create' })) { Add-Finding 'HIGH' 'Persistence' 'Scheduled task loads payload from registry or hidden stream' "$($t.Path): $($t.Command)" 'raw\scheduled-tasks.csv' }
# HCAT-SOURCE: part of the Host Compromise Assessment Toolkit (not an indicator)
# ---------------------------------------------------------------------------
Say '15d/16 Autonomous (agentic) attack behaviour, cloud and campaign persistence'
# A. Known attacker account names (indicator type 'account')
foreach ($u in @(Get-LocalUser -ErrorAction SilentlyContinue)) {
  foreach ($re in $IOC.account) {
    if ($u.Name -match "(?i)$re") {
      Add-Finding (Get-IocSev $re) 'Persistence' 'Known attacker account name' "Local account '$($u.Name)' (enabled $($u.Enabled), last logon $($u.LastLogon), password set $($u.PasswordLastSet)) matches the indicator '$re': $(Get-IocDesc $re)" 'Get-LocalUser'
      break
    }
  }
}
# B. Accounts created seconds apart (EID 4720)
$created = @(foreach ($e in (Get-Events 'Security' 4720 5000)) { $d = EvData $e; [pscustomobject]@{ Time = $e.TimeCreated.ToUniversalTime(); Account = $d['TargetUserName']; By = "$($d['SubjectDomainName'])\$($d['SubjectUserName'])" } }) | Sort-Object Time
Save-Raw 'accounts-created.csv' $created
$grp = @(); $cur = @()
foreach ($c in $created) {
  if ($cur.Count -and ($c.Time - $cur[-1].Time).TotalSeconds -gt 120) { $grp += , $cur; $cur = @() }
  $cur += $c
}
if ($cur.Count) { $grp += , $cur }
foreach ($g in ($grp | Where-Object { $_.Count -ge 2 })) {
  $names = ($g.Account | Select-Object -Unique) -join ', '
  $span = [int]($g[-1].Time - $g[0].Time).TotalSeconds
  $pre = $g.Account | ForEach-Object { $_ -replace '[0-9_.-]+$', '' } | Group-Object | Where-Object Count -ge 2 | Select-Object -First 1
  $sev = if ($g.Count -ge 3) { 'HIGH' } else { 'MEDIUM' }
  Add-Finding $sev 'Persistence' 'Accounts created seconds apart' "$($g.Count) accounts created within $span seconds from $($g[0].Time.ToString('s'))Z by $(($g.By | Select-Object -Unique) -join ', '): $names.$(if ($pre) { " Several share the naming pattern '$($pre.Name)*'." }) People do not create accounts at this pace; scripted or AI-driven operators do." 'raw\accounts-created.csv'
  Add-TL ($g[0].Time.ToString('s') + 'Z') 'security log' "Burst of account creation ($($g.Count) accounts)" $names
}
# C. Password spraying (one source, many accounts) and immediate use of a found credential
$spray = @($fails | Where-Object { $_.SrcIP -and $_.SrcIP -ne '-' } | Group-Object SrcIP | Where-Object { ($_.Group.User | Sort-Object -Unique).Count -ge 8 } | Sort-Object Count -Descending | Select-Object -First 20)
foreach ($g in $spray) {
  $nu = ($g.Group.User | Sort-Object -Unique).Count
  $ok = @($logons | Where-Object { $_.SrcIP -eq $g.Name } | Sort-Object Time)
  $eg = (($g.Group.User | Sort-Object -Unique) | Select-Object -First 8) -join ', '
  if ($ok.Count) {
    $lastFail = ($g.Group | Sort-Object Time)[-1].Time
    $gap = [int]($ok[0].Time - $lastFail).TotalSeconds
    Add-Finding 'HIGH' 'Credential access' 'Password spraying followed by a successful logon' "$($g.Name) tried $nu different accounts (e.g. $eg) and then logged on as $((($ok.User | Sort-Object -Unique)) -join ', '). First success $gap seconds after the last failure. Spraying followed straight away by use of the credential is the pattern the FBI reports for AI-driven intrusions." 'raw\failed-logons.csv'
  } else {
    Add-Finding 'MEDIUM' 'Credential access' 'Password spraying' "$($g.Name) tried $nu different accounts, e.g. $eg" 'raw\failed-logons.csv'
  }
}
foreach ($g in ($logons | Where-Object { $_.SrcIP -and $_.SrcIP -notin '-', '127.0.0.1', '::1' } | Group-Object SrcIP | Where-Object { ($_.Group.User | Sort-Object -Unique).Count -ge 3 } | Select-Object -First 10)) {
  Add-Finding 'MEDIUM' 'Lateral movement' 'One source logged on to many accounts' "$($g.Name) logged on as $(($g.Group.User | Sort-Object -Unique).Count) different accounts: $((($g.Group.User | Sort-Object -Unique) | Select-Object -First 10) -join ', '). Check whether these credentials were harvested on another host." 'raw\logons-4624.csv'
}
# Machine-speed bursts: 20 or more logons from one source in one minute
$burst = @($logons | Where-Object { $_.SrcIP -and $_.SrcIP -ne '-' } | Group-Object { "$($_.SrcIP) | $($_.Time.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm'))" } | Where-Object Count -ge 20 | Sort-Object Count -Descending | Select-Object -First 20)
if ($burst.Count) {
  Save-Raw 'machine-speed-bursts.csv' ($burst | ForEach-Object { [pscustomobject]@{ Count = $_.Count; SourceMinute = $_.Name; Users = (($_.Group.User | Sort-Object -Unique) -join ' ') } })
  Add-Finding 'HIGH' 'Execution' 'Machine-speed logon bursts' "$($burst.Count) source/minute pairs with 20 or more logons, e.g. $((($burst | Select-Object -First 3) | ForEach-Object { "$($_.Name) ($($_.Count))" }) -join '; '). This pace points to a script or an AI agent." 'raw\machine-speed-bursts.csv'
}
# D. Open admin sessions to many hosts (self-propagation)
if ($ct) {
  foreach ($g in ($ct | Where-Object { $_.State -eq 'Established' -and $_.RemotePort -in 22, 445, 3389, 5985, 5986, 135, 8006 } | Group-Object RemotePort | Where-Object { ($_.Group.RemoteIP | Sort-Object -Unique).Count -ge 5 })) {
    Add-Finding 'HIGH' 'Lateral movement' 'Open admin sessions to many hosts' "$(($g.Group.RemoteIP | Sort-Object -Unique).Count) hosts on port $($g.Name): $((($g.Group.RemoteIP | Sort-Object -Unique) | Select-Object -First 12) -join ' ') by $((($g.Group.Process | Sort-Object -Unique)) -join ', ')" 'raw\tcp-connections.csv'
  }
  # E. Campaign proxy port and overlay addresses
  foreach ($c in ($ct | Where-Object { $_.Local -match ':19443$' -and $_.State -eq 'Listen' })) { Add-Finding 'HIGH' 'Command and control' 'Rogue proxy port 19443 listening' "$($c.Process) PID $($c.PID) $($c.Path) on $($c.Local)" 'raw\tcp-connections.csv' }
  foreach ($c in ($ct | Where-Object { $_.RemotePort -eq 19443 })) { Add-Finding 'HIGH' 'Command and control' 'Connection to a port 19443 proxy' "$($c.Process) PID $($c.PID) $($c.Local) -> $($c.Remote)" 'raw\tcp-connections.csv' }
  $ov = @($ct | Where-Object { $_.State -eq 'Established' -and ((Test-Cgnat ($_.Local -replace ':\d+$', '')) -or (Test-Cgnat $_.RemoteIP)) })
  if ($ov.Count) { Save-Raw 'overlay-sessions.csv' $ov; Add-Finding 'HIGH' 'Command and control' 'Live sessions with overlay VPN (100.64.0.0/10) peers' "$($ov.Count) sessions, e.g. $((($ov | Select-Object -First 3) | ForEach-Object { "$($_.Process) $($_.Local) -> $($_.Remote)" }) -join '; ')" 'raw\overlay-sessions.csv' }
}
foreach ($a in @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { Test-Cgnat $_.IPAddress })) {
  Add-Finding 'MEDIUM' 'Command and control' 'Host holds an overlay VPN address' "$($a.InterfaceAlias) has $($a.IPAddress)/$($a.PrefixLength). Confirm the host is meant to be in a Tailscale or similar mesh; this campaign enrols servers in its own tailnet." 'Get-NetIPAddress'
}
# G. Cloud metadata, secret stores, Kubernetes, wallet hunting, throwaway exfil endpoints and LLM APIs in PowerShell history and command lines
$huntSets = @(
  @{ n = 'Cloud instance metadata queried from a shell or job'; c = 'Credential access'; f = 'cloud-metadata-access.txt'; r = '169\.254\.169\.254|169\.254\.170\.2|metadata\.google\.internal|100\.100\.100\.200|/latest/meta-data|/latest/api/token|/computeMetadata/v1|/metadata/identity/oauth2|/metadata/instance'; w = 'Metadata services hand out the instance''s cloud credentials (T1552.005).' },
  @{ n = 'Secret store or cloud identity commands run'; c = 'Credential access'; f = 'secret-store-access.txt'; r = 'secretsmanager +get-secret-value|ssm +get-parameters?.*with-decryption|vault +(kv +get|read|token +create)|az +keyvault +secret +(show|download)|Get-AzKeyVaultSecret|gcloud +secrets +versions +access|kubectl .*get +secrets?|aws +sts +(get-caller-identity|assume-role)|aws +iam +(create-access-key|list-access-keys|attach-.*-policy)'; w = 'Agentic operators go straight for secret stores once they hold a cloud key.' },
  @{ n = 'Kubernetes service-account token or cluster-admin abuse'; c = 'Privilege escalation'; f = 'kubernetes-abuse.txt'; r = 'secrets[\\/]kubernetes\.io|serviceaccount[\\/]token|kubectl .*(create +(clusterrolebinding|token|sa|serviceaccount)|auth +can-i|--privileged|hostPID|hostNetwork)|clusterrolebinding .*cluster-admin|kubectl +(apply|create|run).*(daemonset|cronjob|--overrides)'; w = '' },
  @{ n = 'Search for cryptocurrency wallets or seed phrases'; c = 'Collection'; f = 'wallet-hunting.txt'; r = '(Get-ChildItem|gci|dir|ls|Select-String|sls|findstr|where|rg)( .*)?(UTC--[0-9]|wallet\.dat|Ethereum|keystore|Electrum|MetaMask|Exodus|mnemonic|seed.?phrase|xprv|bip39)|xprv[1-9A-HJ-NP-Za-km-z]{40,}'; w = 'Wallet keystores, seed phrases and extended private keys were targets in recent ARTEX-linked intrusions.' },
  @{ n = 'Data sent to a throwaway web endpoint'; c = 'Exfiltration'; f = 'exfil-endpoints.txt'; r = 'webhook\.site|requestbin|pipedream\.net|interact\.sh|oast\.(pro|fun|live|site|online|me)|transfer\.sh|api\.telegram\.org/bot|discord(app)?\.com/api/webhooks|trycloudflare\.com|ngrok(-free)?\.(io|app)'; w = 'The FBI reports ARTEX operators posting command output to rotating webhook.site addresses.' },
  @{ n = 'LLM API called from a shell, job or process'; c = 'Command and control'; f = 'llm-api-from-shell.txt'; r = 'api\.deepseek\.com|open\.bigmodel\.cn|api\.x\.ai|api\.anthropic\.com|api\.openai\.com|generativelanguage\.googleapis\.com|openrouter\.ai|xcai\.pro|api\.moonshot\.cn|dashscope\.aliyuncs\.com'; w = 'A server talking to DeepSeek, GLM, Grok or similar APIs directly is a sign an agent is planning from this host.' }
)
$huntSrc = New-Object System.Collections.Generic.List[string]
foreach ($pf in @(Get-ChildItem 'C:\Users' -Directory -Force -ErrorAction SilentlyContinue) + @(Get-Item "$env:windir\System32\config\systemprofile" -ErrorAction SilentlyContinue)) {
  $h = Join-Path $pf.FullName 'AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt'
  if (Test-Path $h) { $i = 0; foreach ($l in (Get-Content $h -ErrorAction SilentlyContinue)) { $i++; $huntSrc.Add("${h}:${i}: $l") } }
}
foreach ($p in $plist) { if ($p.CommandLine -and $p.CommandLine -notmatch 'hca-windows') { $huntSrc.Add("running-process PID $($p.PID): $($p.CommandLine)") } }
foreach ($t in @(Get-ScheduledTask -ErrorAction SilentlyContinue)) { foreach ($a in @($t.Actions)) { if ($a.Execute) { $huntSrc.Add("task $($t.TaskPath)$($t.TaskName): $($a.Execute) $($a.Arguments)") } } }
foreach ($s in $huntSets) {
  $hits = @($huntSrc | Where-Object { $_ -match "(?i)$($s.r)" -and -not (Test-Self (($_ -split ':\d+: ', 2)[0])) } | Select-Object -First 60)
  if ($hits.Count) {
    $hits | Set-Content (Join-Path $Raw $s.f) -Encoding UTF8
    $eg = (($hits | Select-Object -First 2) | ForEach-Object { $x = $_ -replace '(xprv[1-9A-Za-z]{6})[1-9A-Za-z]+', '$1...' -replace '(sk-[A-Za-z0-9_-]{6})[A-Za-z0-9_-]+', '$1...'; if ($x.Length -gt 200) { $x.Substring(0, 200) } else { $x } }) -join '; '
    Add-Finding 'HIGH' $s.c $s.n "$($hits.Count) lines, e.g. $eg. $($s.w)" "raw\$($s.f)"
  }
}
# Cloud and cluster credentials held on this host (paths only; never copied)
$credFiles = foreach ($pf in @(Get-ChildItem 'C:\Users' -Directory -Force -ErrorAction SilentlyContinue)) {
  foreach ($c in '.aws\credentials', '.azure\msal_token_cache.json', '.azure\accessTokens.json', '.kube\config', '.docker\config.json', '.oci\config', 'AppData\Roaming\gcloud\application_default_credentials.json', 'AppData\Roaming\gcloud\credentials.db') {
    $p = Join-Path $pf.FullName $c; if (Test-Path $p) { Get-Item $p -Force }
  }
}
foreach ($f in @($credFiles)) {
  $sev = if ($f.LastWriteTime -ge $Since) { 'MEDIUM' } else { 'INFO' }
  Add-Finding $sev 'Credential access' 'Cloud or cluster credential file' "$($f.FullName) (modified $($f.LastWriteTime)). Cloud or cluster credentials stored on this host; rotate them if the host is compromised." ''
}
foreach ($r in @($webRootsAll)) {
  if (-not $r -or -not (Test-Path $r)) { continue }
  foreach ($f in @(Get-ChildItem $r -Recurse -File -Force -ErrorAction SilentlyContinue -Include '.env*', '*.env', '*.js', '*.json', '*.config', '*.yml', '*.yaml', '*.properties', '*.ini', '*.php' | Where-Object { $_.Length -lt 2097152 } | Select-Object -First 50000)) {
    if (Test-Self $f.FullName) { continue }
    $m = Select-String -Path $f.FullName -Pattern '(AKIA|ASIA)[0-9A-Z]{16}|"type": *"service_account"|DefaultEndpointsProtocol=https;AccountName=[^;]+;AccountKey=' -List -ErrorAction SilentlyContinue
    if ($m) {
      $k = if ($m.Line -match '((AKIA|ASIA)[0-9A-Z]{4})') { " ($($Matches[1])...)" } else { '' }
      Add-Finding 'HIGH' 'Initial access' 'Cloud access key exposed in web content' "$($f.FullName) holds a cloud credential$k. Anything under the web root can be fetched by an attacker; rotate the key and review its cloud activity." ''
    }
  }
}
# H. Network summary
$ns = New-Object System.Collections.Generic.List[string]
$ns.Add("HCAT network summary for $HostName at $((Get-Date).ToUniversalTime().ToString('s'))Z")
if ($ct) {
  $ns.Add(''); $ns.Add('== Listening TCP ports (address, process)')
  foreach ($c in ($ct | Where-Object State -eq 'Listen' | Sort-Object Local -Unique)) { $ns.Add("$($c.Local) $($c.Process)") }
  $ns.Add(''); $ns.Add('== Established sessions by remote address (count, address)')
  foreach ($g in ($ct | Where-Object State -eq 'Established' | Group-Object RemoteIP | Sort-Object Count -Descending | Select-Object -First 40)) { $ns.Add("$($g.Count) $($g.Name)") }
  $ns.Add(''); $ns.Add('== Established sessions by remote port')
  foreach ($g in ($ct | Where-Object State -eq 'Established' | Group-Object RemotePort | Sort-Object Count -Descending | Select-Object -First 20)) { $ns.Add("$($g.Count) $($g.Name)") }
  $ns.Add(''); $ns.Add('== Half-open outbound attempts (scanning)')
  foreach ($g in ($ct | Where-Object State -eq 'SynSent' | Group-Object RemoteIP | Sort-Object Count -Descending | Select-Object -First 20)) { $ns.Add("$($g.Count) $($g.Name)") }
  $ns.Add(''); $ns.Add('== Campaign ports (19443 proxy, 8787/8788 ARTEX console)')
  foreach ($c in ($ct | Where-Object { $_.Local -match ':(19443|8787|8788)$' -or $_.RemotePort -in 19443, 8787, 8788 })) { $ns.Add("$($c.State) $($c.Local) -> $($c.Remote) $($c.Process)") }
  $ns.Add(''); $ns.Add('== Sessions with known attacker addresses')
  foreach ($ip in ($ct.RemoteIP | Sort-Object -Unique)) { $hit = Test-IocIp $ip; if ($hit) { $ns.Add("$ip matches $hit ($(Get-IocDesc $hit))") } }
}
$ns.Add(''); $ns.Add('== Adapters (overlay and tunnel adapters included)')
foreach ($a in @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue)) { $ns.Add("$($a.InterfaceAlias) $($a.IPAddress)/$($a.PrefixLength)") }
$ns | Set-Content (Join-Path $Raw 'network-summary.txt') -Encoding UTF8
$estN = @($ct | Where-Object State -eq 'Established').Count
Add-Finding 'INFO' 'Network' 'Network summary' "$(@($ct | Where-Object State -eq 'Listen').Count) listening TCP sockets, $estN established sessions with $(@($ct | Where-Object State -eq 'Established' | Select-Object -ExpandProperty RemoteIP -Unique).Count) remote addresses. See raw\network-summary.txt." 'raw\network-summary.txt'

# ---------------------------------------------------------------------------
Say '15/16 Security posture'
$mp = Get-MpComputerStatus
if ($mp) {
  Save-Raw 'defender-status.txt' ($mp | Format-List | Out-String)
  if (-not $mp.RealTimeProtectionEnabled) { Add-Finding 'HIGH' 'Posture' 'Defender real-time protection off' '' 'raw\defender-status.txt' }
  if (-not $mp.AntivirusEnabled) { Add-Finding 'MEDIUM' 'Posture' 'Defender antivirus disabled' '(may be expected if another AV is installed)' 'raw\defender-status.txt' }
  if ($mp.AntivirusSignatureAge -gt 7) { Add-Finding 'LOW' 'Posture' 'Defender signatures out of date' "$($mp.AntivirusSignatureAge) days old" 'raw\defender-status.txt' }
  if ($mp.IsTamperProtected -eq $false) { Add-Finding 'LOW' 'Posture' 'Defender tamper protection off' '' 'raw\defender-status.txt' }
  $pref = Get-MpPreference
  $ex = @($pref.ExclusionPath) + @($pref.ExclusionProcess) + @($pref.ExclusionExtension) | Where-Object { $_ }
  Save-Raw 'defender-exclusions.txt' $ex
  foreach ($e in $ex) { if ($e -match '(?i)(^[a-z]:\\?$|\\Users\\?$|\\Users\\[^\\]+\\?$|\\ProgramData\\?$|\\Temp\\?$|\\AppData|\\Users\\Public|^\.?(exe|dll|ps1|bat|cmd|js|vbs|hta)$|powershell|cmd\.exe|rundll32|regsvr32|mshta)') { Add-Finding 'HIGH' 'Posture' 'Broad or risky Defender exclusion' $e 'raw\defender-exclusions.txt' } }
  $th = Get-MpThreatDetection | Where-Object InitialDetectionTime -ge $Since
  Save-Raw 'defender-detections.txt' ($th | Format-List | Out-String)
}
$edr = Get-Service | Where-Object { $_.Name -match '(?i)(CSFalcon|SentinelAgent|CbDefense|carbonblack|cylance|Sophos|McAfee|Trellix|TmCCSF|ds_agent|ekrn|avp|Symantec|SepMasterService|xagt|elastic-agent|winlogbeat|Wazuh|ossec|Sysmon|velociraptor|Tanium|qualys|rapid7|Cortex|traps|cyserver|WinDefend|MsSense)' } | Select-Object Name, Status
Save-Raw 'security-agents.csv' $edr
foreach ($s in ($edr | Where-Object Status -ne 'Running')) { Add-Finding 'MEDIUM' 'Posture' 'Security agent service not running' "$($s.Name) is $($s.Status)" 'raw\security-agents.csv' }
$psl = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
if ($psl.EnableScriptBlockLogging -ne 1) { Add-Finding 'INFO' 'Posture' 'PowerShell script block logging not enforced by policy' '' '' }
$smb1 = Get-SmbServerConfiguration | Select-Object -ExpandProperty EnableSMB1Protocol
if ($smb1) { Add-Finding 'LOW' 'Posture' 'SMBv1 server enabled' '' '' }

# ---------------------------------------------------------------------------
Save-Raw 'events-key.csv' ($evRows | Sort-Object Time)
# HCAT-SOURCE: part of the Host Compromise Assessment Toolkit (not an indicator)
# ---------------------------------------------------------------------------
Say "Account access removal and lockout (ATT&CK T1531)"
$admins = @()
try { $admins = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | ForEach-Object { ($_.Name -split '\\')[-1] }) } catch {
  $admins = @((net localgroup administrators 2>$null) | Select-Object -Skip 6 | Where-Object { $_ -and $_ -notmatch 'command completed' } | ForEach-Object { ($_ -split '\\')[-1].Trim() })
}
$acctEv = @{ 4720 = 'created'; 4722 = 'enabled'; 4723 = 'changed own password'; 4724 = 'password reset by another account'; 4725 = 'disabled'; 4726 = 'deleted';
  4738 = 'changed'; 4740 = 'locked out'; 4781 = 'renamed'; 4729 = 'removed from global group'; 4733 = 'removed from local group'; 4757 = 'removed from universal group' }
$rows = New-Object System.Collections.Generic.List[object]
foreach ($e in (Get-Events 'Security' @($acctEv.Keys) 20000)) {
  $d = EvData $e
  $tgt = $d['TargetUserName']; if ($e.Id -in 4729, 4733, 4757) { $tgt = ($d['MemberName'] -replace '^CN=([^,]+).*', '$1'); if (-not $tgt) { $tgt = $d['MemberSid'] } }
  $rows.Add([pscustomobject]@{ Time = $e.TimeCreated.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); Event = $e.Id; Action = $acctEv[$e.Id]; Account = $tgt
      By = "$($d['SubjectDomainName'])\$($d['SubjectUserName'])"; Group = $d['TargetUserName']; Caller = $d['CallerComputerName'] })
}
Save-Raw 'account-changes-by-account.csv' $rows
foreach ($g in ($rows | Group-Object Account | Sort-Object Count -Descending | Select-Object -First 25)) {
  $s = $g.Group | Sort-Object Time
  $acts = ($s | Group-Object Action | ForEach-Object { "$($_.Name) x$($_.Count)" }) -join ', '
  $by = ($s | Group-Object By | ForEach-Object { $_.Name }) -join ', '
  $isAdmin = $admins -contains $g.Name -or $g.Name -match '^(Administrator|admin)'
  $sev = if ($isAdmin -or ($s.Event -contains 4724) -or ($s.Event -contains 4725)) { 'HIGH' } else { 'MEDIUM' }
  Add-Finding $sev 'Impact' 'Account changed during the window' "'$($g.Name)'$(if ($isAdmin) { ' (administrator)' }): $acts between $($s[0].Time) and $($s[-1].Time), by $by. Password resets, disables and lockouts by another account are how an intruder keeps the real administrators out." 'raw\account-changes-by-account.csv'
  foreach ($x in ($s | Select-Object -Last 20)) { Add-TL $x.Time 'security log' "Account $($x.Action): $($g.Name)" "EID $($x.Event) by $($x.By) $($x.Caller)" }
}
foreach ($u in (Get-LocalUser)) {
  if ($admins -contains $u.Name -and -not $u.Enabled -and $u.SID.Value -notmatch '-500$') {
    Add-Finding 'HIGH' 'Impact' 'Administrator account disabled' "Local administrator '$($u.Name)' is disabled (last logon $($u.LastLogon))." 'Get-LocalUser'
  }
  if ($admins -contains $u.Name -and $u.PasswordLastSet -and $u.PasswordLastSet -ge $Since) {
    Add-Finding 'HIGH' 'Impact' 'Administrator password changed during the incident window' "Password for local administrator '$($u.Name)' set $($u.PasswordLastSet.ToUniversalTime().ToString('s'))Z. If the owner did not change it, the attacker has taken the account and locked its owner out." 'Get-LocalUser'
  }
}
$sec = Join-Path $Raw 'secpol-rights.inf'
& secedit.exe /export /areas USER_RIGHTS /cfg $sec /quiet 2>$null | Out-Null
if (Test-Path $sec) {
  foreach ($l in (Get-Content $sec | Where-Object { $_ -match '^(SeDenyInteractiveLogonRight|SeDenyRemoteInteractiveLogonRight|SeDenyNetworkLogonRight)\s*=' })) {
    if ($l -match 'S-1-5-32-544|Administrators|Domain Admins|-512\b') { Add-Finding 'HIGH' 'Impact' 'Administrators denied logon by user rights' "$l. This blocks console or RDP logon for administrators." 'raw\secpol-rights.inf' }
    else { Add-Finding 'LOW' 'Impact' 'Deny-logon user right configured' $l 'raw\secpol-rights.inf' }
  }
}
# Hyper-V host: guest disks mounted on the host give direct access to guest credentials (SAM, NTDS.dit)
if (Get-Command Get-VM -ErrorAction SilentlyContinue) {
  $vms = @(Get-VM -ErrorAction SilentlyContinue)
  if ($vms.Count) {
    Add-Finding 'INFO' 'Context' 'Host is a Hyper-V hypervisor' "$($vms.Count) guest(s): $((($vms | Select-Object -First 15).Name) -join ', '). Administrator rights on this host give full access to these guests' disks and memory." 'Get-VM'
    foreach ($dk in (Get-Disk -ErrorAction SilentlyContinue | Where-Object { $_.Location -match '\.(a?vhdx?)$' -or $_.BusType -eq 'File Backed Virtual' })) {
      Add-Finding 'HIGH' 'Credential access' 'Guest virtual disk mounted on the host' "$($dk.Location) is attached as disk $($dk.Number). Attackers mount guest disks to copy SAM/SYSTEM hives or NTDS.dit (T1006, T1003)." 'Get-Disk'
    }
  }
}

# ---------------------------------------------------------------------------
# HCAT v2 hub export (read-only): host.json, logons, events, connections, processes and file dossiers
Say "Hub export: logons, events, connections, processes and file dossiers"
$HubDir = Join-Path $Raw 'hub'; $FileDir = Join-Path $Raw 'files'
New-Item -ItemType Directory -Force -Path $HubDir, $FileDir | Out-Null
function U($t) { if ($t) { try { return ([datetime]$t).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } catch { return $null } } return $null }
function Write-Jsonl($Name, $Rows) {
  $p = Join-Path $HubDir $Name
  $sw = New-Object System.IO.StreamWriter($p, $false, (New-Object System.Text.UTF8Encoding($false)))
  foreach ($r in $Rows) { $sw.WriteLine(($r | ConvertTo-Json -Compress -Depth 4)) }
  $sw.Close()
}
$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$ips = @(Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notmatch '^(127\.|169\.254\.)' } | Select-Object -ExpandProperty IPAddress)
$roles = @()
if (Get-Service W3SVC) { $roles += 'web (IIS)' }
if (Get-Service NTDS) { $roles += 'domain controller' }
if (Get-Service MSSQLSERVER) { $roles += 'database (SQL Server)' }
if (Get-Service 'MSExchangeIS') { $roles += 'Exchange' }
[pscustomobject]@{ hostname = $HostName; fqdn = "$HostName.$($cs.Domain)"; ips = $ips; os = $os.Caption; build = $os.BuildNumber; domain = $cs.Domain
  role = ($roles -join ', '); collected = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); window_days = $Days; hca_version = $Version } |
  ConvertTo-Json -Compress | Set-Content -Path (Join-Path $HubDir 'host.json') -Encoding UTF8

$logons = New-Object System.Collections.Generic.List[object]
foreach ($e in (Get-Events 'Security' @(4624, 4625, 4648))) {
  $d = EvData $e
  $lt = $d['LogonType']
  if ($e.Id -eq 4624 -and $lt -notin @('2', '3', '7', '8', '9', '10', '11')) { continue }
  $ip = $d['IpAddress']; if ($ip -in @('-', '::1', '127.0.0.1')) { $ip = $null }
  if ($e.Id -eq 4624 -and -not $ip -and $lt -ne '10') { continue }
  $usr = $d['TargetUserName']; if ($d['TargetDomainName']) { $usr = "$($d['TargetDomainName'])\$usr" }
  $logons.Add([pscustomobject]@{ ts = (U $e.TimeCreated); kind = @{4624 = 'logon'; 4625 = 'logon_fail'; 4648 = 'explicit_cred' }[$e.Id]; src_ip = $ip; usr = $usr
      process = $d['ProcessName']; detail = "EID $($e.Id) type $lt auth $($d['AuthenticationPackageName']) from $($d['WorkstationName'])"; dst_port = $null })
}
foreach ($e in (Get-Events 'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational' @(1149))) {
  $x = [xml]$e.ToXml(); $ud = $x.Event.UserData.EventXML
  $logons.Add([pscustomobject]@{ ts = (U $e.TimeCreated); kind = 'rdp_auth'; src_ip = $ud.Param3; usr = "$($ud.Param2)\$($ud.Param1)"; process = 'rdp'; detail = 'EID 1149 RDP authentication'; dst_port = 3389 })
}
Write-Jsonl 'logons.jsonl' $logons

$evMap = @{ 7045 = 'service_install'; 4697 = 'service_install'; 4698 = 'task_create'; 4720 = 'account_create'; 4728 = 'group_add'; 4732 = 'group_add'; 4756 = 'group_add'; 1102 = 'log_clear'; 104 = 'log_clear' }
$evs = New-Object System.Collections.Generic.List[object]
foreach ($pair in @(@('System', @(7045, 104)), @('Security', @(4697, 4698, 4720, 4728, 4732, 4756, 1102)))) {
  foreach ($e in (Get-Events $pair[0] $pair[1] 5000)) {
    $d = EvData $e
    $det = switch ($e.Id) { 7045 { "$($d['ServiceName']) -> $($d['ImagePath'])" } 4697 { "$($d['ServiceName']) -> $($d['ServiceFileName'])" } 4698 { "$($d['TaskName'])" }
      default { "$($d['TargetUserName']) $($d['MemberName'])" } }
    $evs.Add([pscustomobject]@{ ts = (U $e.TimeCreated); kind = $evMap[$e.Id]; usr = $d['SubjectUserName']; process = $null; src_ip = $null; detail = "EID $($e.Id) $det" })
  }
}
$execIdx = @{}
function Add-Exec($path, $t, $how) {
  if (-not $path) { return }
  $k = $path.ToLower()
  if (-not $execIdx.ContainsKey($k)) { $execIdx[$k] = New-Object System.Collections.Generic.List[object] }
  $execIdx[$k].Add(@($t, $how))
}
foreach ($e in (Get-Events 'Microsoft-Windows-Sysmon/Operational' @(1, 3) 10000)) {
  $d = EvData $e
  if ($e.Id -eq 1) {
    Add-Exec $d['Image'] $e.TimeCreated 'Sysmon 1'
    $evs.Add([pscustomobject]@{ ts = (U $e.TimeCreated); kind = 'process'; usr = $d['User']; process = $d['Image']; src_ip = $null; detail = "EID 1 $($d['CommandLine']) (parent $($d['ParentImage']))" })
  } elseif ($d['DestinationIp']) {
    $evs.Add([pscustomobject]@{ ts = (U $e.TimeCreated); kind = 'net_conn'; usr = $d['User']; process = $d['Image']; src_ip = $d['SourceIp']; dst_ip = $d['DestinationIp']; dst_port = $d['DestinationPort']; detail = "EID 3 $($d['Image']) -> $($d['DestinationIp']):$($d['DestinationPort'])" })
  }
}
foreach ($e in (Get-Events 'Security' @(4688) 20000)) { $d = EvData $e; Add-Exec $d['NewProcessName'] $e.TimeCreated '4688' }
Write-Jsonl 'events.jsonl' $evs

$procs = @(Get-CimInstance Win32_Process)
$conns = foreach ($c in (Get-NetTCPConnection -State Established, SynSent)) {
  $pn = ($procs | Where-Object ProcessId -eq $c.OwningProcess | Select-Object -First 1)
  [pscustomobject]@{ ts = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); kind = 'net_conn'; src_ip = $c.LocalAddress; dst_ip = $c.RemoteAddress; dst_port = $c.RemotePort
    process = $pn.ExecutablePath; detail = "$($c.State) $($c.LocalAddress):$($c.LocalPort) -> $($c.RemoteAddress):$($c.RemotePort) pid $($c.OwningProcess)" }
}
Write-Jsonl 'connections.jsonl' $conns
$running = @{}
$prow = foreach ($p in $procs) {
  if ($p.ExecutablePath) { $running[$p.ExecutablePath.ToLower()] = $p.CreationDate; Add-Exec $p.ExecutablePath $p.CreationDate 'running now' }
  [pscustomobject]@{ ts = (U $p.CreationDate); kind = 'process'; process = $p.ExecutablePath; usr = $null; detail = ([string]$p.CommandLine).Substring(0, [Math]::Min(500, ([string]$p.CommandLine).Length)) }
}
Write-Jsonl 'processes.jsonl' $prow

# Execution evidence: Prefetch and BAM
$pf = @{}
Get-ChildItem "$env:SystemRoot\Prefetch\*.pf" | ForEach-Object { $n = ($_.Name -replace '-[0-9A-F]{8}\.pf$', '').ToLower(); if (-not $pf.ContainsKey($n)) { $pf[$n] = @() }; $pf[$n] += $_ }
$bam = @{}
foreach ($k in (Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings', 'HKLM:\SYSTEM\CurrentControlSet\Services\bam\UserSettings')) {
  $props = Get-ItemProperty -Path $k.PSPath
  foreach ($pr in $props.PSObject.Properties) {
    if ($pr.Value -is [byte[]] -and $pr.Value.Length -ge 8 -and $pr.Name -match '\\') {
      $t = [datetime]::FromFileTimeUtc([BitConverter]::ToInt64($pr.Value, 0))
      $bam[(($pr.Name -replace '^\\Device\\HarddiskVolume\d+', '')).ToLower()] = $t
    }
  }
}
$persistRefs = @()
$persistRefs += Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\*' | Where-Object ImagePath | ForEach-Object { "service $($_.PSChildName): $($_.ImagePath)" }
$persistRefs += Get-ScheduledTask | ForEach-Object { $t = $_; $t.Actions | Where-Object Execute | ForEach-Object { "task $($t.TaskPath)$($t.TaskName): $($_.Execute) $($_.Arguments)" } }

# Static analysis (same capability rules as the hub)
$FaRules = @(
  @{ id = 'net_client'; n = 'Network client (HTTP/TCP)'; t = 'T1071'; p = @('\bW[i]nHttp(Open|C[o]nnect|S[e]ndRequest)\b', '\bI[n]ternet(Open|C[o]nnect)Url?A?\b', '\bU[R]LDownloadToFile', '\bW[S]AStartup\b', '\bc[o]nnect\b.*\bs[o]cket\b', 'net/http', '\bhttp\.C[l]ient\b', 'r[e]qwest|h[y]per::c[l]ient', 'l[i]bcurl|curl_easy_p[e]rform', 'S[y]stem\.Net\.(W[e]bClient|Http)'); w = @{ implant = 1; downloader = 2 } },
  @{ id = 'c2_http'; n = 'HTTP C2 beaconing'; t = 'T1071.001'; p = @('/api/v\d/[a-z_/]*(c[h]eck_?in|b[e]acon|task|r[e]sult|t[e]lemetry)', '\bUser-A[g]ent\b.*M[o]zilla', '\bs[l]eep(Time|_time|I[n]terval|J[i]tter)\b', '\bj[i]tter\b', '\bb[e]acon\b', '\bt[a]sking\b'); w = @{ implant = 4 } },
  @{ id = 'socks_tunnel'; n = 'Tunnel or SOCKS proxy'; t = 'T1572 / T1090'; p = @('\bs[o]cks5?\b', 'S[O]CKS5 p[r]oxy', '\by[a]mux\b', '\bc[h]isel\b', '\bl[i]golo\b', '\br[e]verse[_ -]?t[u]nnel', '\bport[_ -]?f[o]rward', '\bfrp(c|s)\b', 't[a]ilscale|t[s]net|w[i]reguard|derp', '\bkcp\b', 'smux'); w = @{ tunnel = 5 } },
  @{ id = 'remote_shell'; n = 'Remote shell / command execution'; t = 'T1059'; p = @('/bin/(ba)?sh\b.*-c', 'cmd(\.exe)?\s*/c', '\bC[r]eateProcess[AW]?\b', '\bS[h]ellExecute(Ex)?[AW]?\b', '\be[x]ecve\b', 'os/exec', 'std::p[r]ocess::C[o]mmand', 'R[u]ntime\.g[e]tRuntime\(\)\.exec', '\bp[o]pen\b', '\bpty\b|f[o]rkpty|o[p]enpty', 'p[o]wershell(\.exe)?\s+-'); w = @{ implant = 3; webshell = 2; downloader = 1 } },
  @{ id = 'webshell'; n = 'Web shell request handling'; t = 'T1505.003'; p = @('r[e]quest\.g[e]tParameter', '\$_(POST|GET|R[E]QUEST|C[O]OKIE)\[', 'R[e]quest\.(Form|Q[u]eryString)\[', 'eval\s*\(\s*(base64_d[e]code|\$_)', 'act=(exec|term)', 'File M[a]nager', 'cmd=|c[o]mmand=', 'B[C]rypt\.c[h]eckpw'); w = @{ webshell = 6 } },
  @{ id = 'cred_access'; n = 'Credential access'; t = 'T1003 / T1552'; p = @('\bl[s]ass(\.exe)?\b', 's[e]kurlsa|l[s]adump|l[o]gonpasswords', 'M[i]niDumpWriteDump', 'S[a]mIConnect|S[a]mrQuery', '/etc/s[h]adow', '\bid_rsa\b|a[u]thorized_keys', '\.aws/c[r]edentials|\.kube/c[o]nfig', 'L[o]gin Data|l[o]gins\.json|key[34]\.db', 'pam_get_item|PAM_A[U]THTOK', 'v[a]ultcli|C[r]edEnumerate'); w = @{ stealer = 5 } },
  @{ id = 'keylog_screen'; n = 'Keylogging or screen capture'; t = 'T1056.001 / T1113'; p = @('G[e]tAsyncKeyState|S[e]tWindowsHookEx', 'B[i]tBlt|G[e]tDC\b|C[o]pyFromScreen', 'i[m]port -w[i]ndow root', 'xwd\b|s[c]rot\b|\.png\b.*s[c]reen', 's[c]reenshot'); w = @{ stealer = 3; implant = 2 } },
  @{ id = 'injection'; n = 'Process injection'; t = 'T1055'; p = @('V[i]rtualAllocEx', 'W[r]iteProcessMemory', 'C[r]eateRemoteThread', 'N[t]UnmapViewOfSection|Z[w]UnmapViewOfSection', 'Q[u]eueUserAPC', 'p[t]race\(P[T]RACE_(POKE|A[T]TACH)', 'p[r]ocess_vm_w[r]itev', 'm[e]mfd_c[r]eate'); w = @{ implant = 3; loader = 4 } },
  @{ id = 'persistence'; n = 'Persistence installation'; t = 'T1547 / T1053 / T1543'; p = @('C[u]rrentVersion\\\\?Run', 's[c]htasks|I[T]askService|T[a]skScheduler', 'C[r]eateService[AW]?|sc(\.exe)?\s+c[r]eate', 'c[r]ontab|/etc/cron', 's[y]stemctl\s+e[n]able|/etc/s[y]stemd/s[y]stem', '\.b[a]shrc|\.p[r]ofile|rc\.l[o]cal', 'ld\.so\.p[r]eload', 'a[u]thorized_keys', 'WMI.*__E[v]entFilter|E[v]entConsumer'); w = @{ implant = 2; persistence = 4 } },
  @{ id = 'privesc'; n = 'Privilege escalation exploit'; t = 'T1068'; p = @('G[C]ONV_PATH', 'p[k]exec', 'CVE-\d{4}-\d{4,7}', 'S[e]DebugPrivilege|A[d]justTokenPrivileges', 's[e]tuid\(0\)|s[e]tresuid', '\be[x]ploit\b', 'd[i]rty(pipe|cow)', 'o[v]erlayfs', '/proc/self/mem'); w = @{ exploit = 5 } },
  @{ id = 'discovery'; n = 'Network scanning and discovery'; t = 'T1046 / T1018'; p = @('\bport ?scan', '\bnmap\b|m[a]sscan|f[s]can', '\bping s[w]eep|icmp', '\bn[e]tbios|\bsmb(v1|v2)?\b.*(scan|b[r]ute)', '\bb[r]ute(f[o]rce)?\b', '\bw[o]rdlist\b|p[a]sswords?\.txt', '\bs[u]bnet\b|CIDR', '\bvuln(e[r]ability)? ?scan'); w = @{ scanner = 5 } },
  @{ id = 'lateral'; n = 'Lateral movement tooling'; t = 'T1021 / T1550'; p = @('n[t]lmrelayx|s[m]bexec|w[m]iexec|p[s]exec|a[t]exec|d[c]omexec', '\bpass[-_ ]the[-_ ]hash\b', 'R[e]sponder', '\bk[e]rberos\b.*(t[i]cket|tgt)', '\bW[i]nRM\b|w[s]man', 'IPC\$|A[D]MIN\$'); w = @{ lateral = 5 } },
  @{ id = 'crypto_mining'; n = 'Crypto-mining'; t = 'T1496'; p = @('s[t]ratum\+(tcp|ssl)://', 'x[m]rig|r[a]ndomx|c[r]yptonight', '\bh[a]shrate\b', 'd[o]nate-l[e]vel'); w = @{ miner = 8 } },
  @{ id = 'ransom'; n = 'Ransomware behaviour'; t = 'T1486 / T1490'; p = @('v[s]sadmin(\.exe)? +d[e]lete +s[h]adows', 'w[b]admin +d[e]lete', 'b[c]dedit.*r[e]coveryenabled', '\.(l[o]cked|e[n]crypted|c[r]ypt)\b', 'R[E]ADME.*(D[E]CRYPT|R[E]STORE)', 'C[r]yptEncrypt|B[C]ryptEncrypt|C[h]aCha20|S[a]lsa20'); w = @{ ransomware = 6 } },
  @{ id = 'defense_evasion'; n = 'Defence evasion'; t = 'T1562 / T1070'; p = @('A[m]siScanBuffer|amsi\.dll', 'E[t]wEventWrite', 'Set-M[p]Preference|D[i]sableRealtimeMonitoring', 'w[e]vtutil +cl|C[l]ear-E[v]entLog', 'h[i]story +-c|H[I]STFILE=/dev/null|u[n]set +H[I]STFILE', 't[o]uch +-r|t[i]mestomp', 's[e]tenforce +0|i[p]tables +-F', 'C[h]eckRemoteDebuggerPresent|N[t]QueryInformationProcess.*D[e]bug'); w = @{ implant = 1; loader = 1 } },
  @{ id = 'downloader'; n = 'Download and execute'; t = 'T1105'; p = @('(curl|wget)\s+[^|;]*h[t]tps?://', 'D[o]wnloadString|D[o]wnloadFile|I[n]voke-W[e]bRequest|iwr\s', 'c[e]rtutil.*-u[r]lcache', 'b[i]tsadmin.*/t[r]ansfer', 'U[R]LDownloadToFile', '\|\s*(ba)?sh\b'); w = @{ downloader = 5 } },
  @{ id = 'ai_agent'; n = 'AI agent or LLM integration'; t = 'T1588.007'; p = @('api\.a[n]thropic\.com|api\.o[p]enai\.com|g[e]nerativelanguage\.g[o]ogleapis', 'A[N]THROPIC_API_KEY|O[P]ENAI_API_KEY|A[R]TEX_', 'm[c]pServers|m[o]delcontextprotocol', '\bc[l]aude\b|\bgpt-4|\bllm\b', 'p[l]anner|w[o]rker.*a[g]ent'); w = @{ ai_framework = 4 } },
  @{ id = 'obfuscation'; n = 'Packing or obfuscation'; t = 'T1027'; p = @('\bUPX[0-9!]\b', 'M[P]RESS|T[h]emida|V[M]Protect|C[o]nfuserEx', 'F[r]omBase64S[t]ring|base64_d[e]code|b64d[e]code', '\\x[0-9a-f]{2}\\x[0-9a-f]{2}\\x[0-9a-f]{2}', 'g[z]inflate|str_rot13'); w = @{ loader = 2 } }
)
$FaPurposes = @{
  tunnel = 'Tunnel / proxy implant (covert access path into the network)'
  implant = 'Remote access implant or C2 agent'
  webshell = 'Web shell (remote control through web requests)'
  stealer = 'Credential or data stealer'
  loader = 'Loader / injector (runs hidden payloads)'
  downloader = 'Downloader / dropper'
  exploit = 'Privilege escalation exploit'
  scanner = 'Scanner / brute-force or reconnaissance tool'
  lateral = 'Lateral movement or credential relay tool'
  miner = 'Crypto-miner'
  ransomware = 'Ransomware or destructive tool'
  persistence = 'Persistence installer'
  ai_framework = 'AI agent or AI-driven attack framework component'
}
function Get-Entropy([byte[]]$b, [int]$off, [int]$len) {
  if ($len -le 0) { return 0 }
  $len = [Math]::Min($len, 262144); $c = New-Object int[] 256
  for ($i = $off; $i -lt $off + $len -and $i -lt $b.Length; $i++) { $c[$b[$i]]++ }
  $h = 0.0; foreach ($x in $c) { if ($x) { $p = $x / $len; $h -= $p * [Math]::Log($p, 2) } }
  return [Math]::Round($h, 2)
}
function Read-PE([byte[]]$b) {
  if ($b.Length -lt 256 -or $b[0] -ne 0x4D -or $b[1] -ne 0x5A) { return $null }
  $pe = [BitConverter]::ToInt32($b, 0x3C)
  if ($pe -lt 0 -or $pe + 256 -gt $b.Length -or [BitConverter]::ToUInt32($b, $pe) -ne 0x4550) { return $null }
  $r = @{}
  $mach = [BitConverter]::ToUInt16($b, $pe + 4); $nsec = [BitConverter]::ToUInt16($b, $pe + 6)
  $r.compiled = ([datetime]'1970-01-01Z').ToUniversalTime().AddSeconds([BitConverter]::ToUInt32($b, $pe + 8)).ToString('yyyy-MM-ddTHH:mm:ssZ')
  $optsz = [BitConverter]::ToUInt16($b, $pe + 20); $chr = [BitConverter]::ToUInt16($b, $pe + 22)
  $opt = $pe + 24; $is64 = ([BitConverter]::ToUInt16($b, $opt) -eq 0x20b)
  $r.arch = @{ 0x14c = 'x86'; 0x8664 = 'x64'; 0xaa64 = 'ARM64'; 0x1c4 = 'ARM' }[[int]$mach]
  $r.dll = [bool]($chr -band 0x2000)
  $r.subsystem = @{ 2 = 'GUI'; 3 = 'console'; 1 = 'native' }[[int][BitConverter]::ToUInt16($b, $opt + 68)]
  $dd = $opt + $(if ($is64) { 112 } else { 96 })
  $impRva = [BitConverter]::ToUInt32($b, $dd + 8)
  $r.dotnet = ([BitConverter]::ToUInt32($b, $dd + 14 * 8) -ne 0)
  $r.signed_blob = ([BitConverter]::ToUInt32($b, $dd + 4 * 8 + 4) -ne 0)
  $secs = @(); $so = $opt + $optsz
  for ($i = 0; $i -lt $nsec -and $so + 40 * ($i + 1) -le $b.Length; $i++) {
    $o = $so + 40 * $i
    $nm = ([Text.Encoding]::ASCII.GetString($b, $o, 8)).Trim([char]0)
    $s = @{ name = $nm; vsize = [BitConverter]::ToUInt32($b, $o + 8); va = [BitConverter]::ToUInt32($b, $o + 12); rsize = [BitConverter]::ToUInt32($b, $o + 16); rptr = [BitConverter]::ToUInt32($b, $o + 20) }
    $s.entropy = Get-Entropy $b ([int]$s.rptr) ([int][Math]::Min($s.rsize, $b.Length - $s.rptr))
    $secs += $s
  }
  $r.sections = @($secs | ForEach-Object { @{ name = $_.name; entropy = $_.entropy; size = $_.rsize } })
  $r.packed_hint = [bool]($secs | Where-Object { $_.entropy -gt 7.2 -and $_.rsize -gt 4096 }) -or [bool]($secs | Where-Object { $_.name -match '(?i)upx|mpress|themida|vmp|aspack' })
  function R2O([uint32]$rva) { foreach ($s in $secs) { $sz = [Math]::Max($s.vsize, $s.rsize); if ($rva -ge $s.va -and $rva -lt $s.va + $sz) { return [int]($rva - $s.va + $s.rptr) } }; return -1 }
  function CStr([int]$o) { if ($o -lt 0 -or $o -ge $b.Length) { return '' }; $e = $o; while ($e -lt $b.Length -and $b[$e] -ne 0 -and $e - $o -lt 256) { $e++ }; return [Text.Encoding]::ASCII.GetString($b, $o, $e - $o) }
  $imps = New-Object System.Collections.Generic.List[string]
  $io = R2O $impRva
  if ($impRva -and $io -ge 0) {
    for ($k = 0; $k -lt 256; $k++) {
      $d = $io + 20 * $k; if ($d + 20 -gt $b.Length) { break }
      $oft = [BitConverter]::ToUInt32($b, $d); $nameRva = [BitConverter]::ToUInt32($b, $d + 12); $ft = [BitConverter]::ToUInt32($b, $d + 16)
      if (-not $nameRva) { break }
      $dll = CStr (R2O $nameRva)
      $th = R2O $(if ($oft) { $oft } else { $ft }); $w = $(if ($is64) { 8 } else { 4 })
      for ($j = 0; $j -lt 2000 -and $th -ge 0 -and $th + $w -le $b.Length; $j++) {
        $v = if ($is64) { [BitConverter]::ToUInt64($b, $th) } else { [uint64][BitConverter]::ToUInt32($b, $th) }
        if ($v -eq 0) { break }
        $ord = if ($is64) { ($v -shr 63) -eq 1 } else { ($v -shr 31) -eq 1 }
        if (-not $ord) { $imps.Add("$dll!" + (CStr ((R2O ([uint32]($v -band 0x7fffffff))) + 2))) }
        $th += $w
      }
      if ($imps.Count -gt 3000) { break }
    }
  }
  $r.imports = @($imps)
  return $r
}
function Analyse-File([string]$Path) {
  $fi = Get-Item -LiteralPath $Path -Force
  $len = [Math]::Min($fi.Length, 67108864)
  $fs = [IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite, Delete'); $b = New-Object byte[] $len; [void]$fs.Read($b, 0, $len); $fs.Close()
  $r = @{ path = $Path; size = $fi.Length; sha256 = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLower(); md5 = (Get-FileHash -LiteralPath $Path -Algorithm MD5).Hash.ToLower() }
  $r.entropy = Get-Entropy $b 0 $b.Length
  $pe = Read-PE $b
  if ($pe) { $r.ftype = 'PE'; foreach ($k in $pe.Keys) { $r[$k] = $pe[$k] } }
  elseif ($b.Length -gt 4 -and $b[0] -eq 0x50 -and $b[1] -eq 0x4B) { $r.ftype = 'ZIP/JAR' }
  else { $r.ftype = 'script or data' }
  $sig = Get-AuthenticodeSignature -LiteralPath $Path
  $r.signer = if ($sig.Status -eq 'Valid') { 'Valid: ' + ($sig.SignerCertificate.Subject -replace '^CN=([^,]+).*', '$1') } else { [string]$sig.Status }
  $scan = [Math]::Min($b.Length, 16777216)
  $a = [Text.Encoding]::GetEncoding(28591).GetString($b, 0, $scan)
  $u = [Text.Encoding]::Unicode.GetString($b, 0, $scan - ($scan % 2))
  $strs = (([regex]::Matches($a, '[\x20-\x7e]{5,}') | ForEach-Object Value) + ([regex]::Matches($u, '[\x20-\x7e]{5,}') | ForEach-Object Value)) -join "`n"
  $txt = $strs + "`n" + (@($r.imports) -join "`n")
  $tc = @()
  if ($txt -match 'Go build ID|runtime\.gopanic|go\.buildid') { $tc += 'Go' }
  if ($txt -match '\.rs\b.*panicked|rust_panic|/rustc/') { $tc += 'Rust' }
  if ($txt -match 'PyInstaller|_MEIPASS|python3\d\.dll') { $tc += 'PyInstaller' }
  if ($txt -match 'nimMain|NimMain|@nim') { $tc += 'Nim' }
  if ($r.dotnet) { $tc += '.NET' }
  $r.toolchain = $tc
  $ind = @{}
  foreach ($p in @(@('urls', 'https?://[A-Za-z0-9._~:/?#@!$&()*+,;=%-]{4,200}'), @('ips', '\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b'),
                   @('registry', '(?:HKLM|HKCU|HKEY_[A-Z_]+)\\[A-Za-z0-9_ \\.-]{4,160}'), @('commands', '(?i)(?:cmd(?:\.exe)? /c [^\r\n]{3,160}|powershell[^\r\n]{3,200})'))) {
    $v = @([regex]::Matches($txt, $p[1]) | ForEach-Object Value | Where-Object { $_ -notin @('127.0.0.1', '0.0.0.0') } | Select-Object -Unique -First 25)
    if ($v.Count) { $ind[$p[0]] = $v }
  }
  $r.indicators = $ind
  $caps = @(); $scores = @{}
  foreach ($rule in $FaRules) {
    $hits = @()
    foreach ($p in $rule.p) { $m = [regex]::Match($txt, $p, 'IgnoreCase'); if ($m.Success) { $hits += $m.Value.Substring(0, [Math]::Min(80, $m.Value.Length)) } }
    if ($hits.Count) {
      $caps += @{ id = $rule.id; name = $rule.n; attack = $rule.t; evidence = @($hits | Select-Object -First 4) }
      foreach ($k in $rule.w.Keys) { $scores[$k] = [int]$scores[$k] + $rule.w[$k] * [Math]::Min($hits.Count, 3) }
    }
  }
  if ($r.packed_hint) { $caps += @{ id = 'packed'; name = 'High-entropy or packed sections'; attack = 'T1027.002'; evidence = @() }; $scores['loader'] = [int]$scores['loader'] + 2 }
  $r.capabilities = $caps
  $best = $scores.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 1
  if ($best -and $best.Value -ge 5) {
    $r.purpose = $FaPurposes[$best.Key]; $r.confidence = $(if ($best.Value -ge 10) { 'high' } else { 'medium' })
    $r.reasoning = ($caps | Select-Object -First 5 | ForEach-Object { "$($_.name) ($((@($_.evidence) | Select-Object -First 2) -join ', '))" }) -join '; '
  } elseif ($caps.Count) { $r.purpose = 'No clear malicious purpose (only generic capabilities)'; $r.confidence = 'low'; $r.reasoning = 'Generic capabilities only: ' + (($caps | ForEach-Object { $_.name }) -join '; ') }
  else { $r.purpose = 'No malicious capability recognised'; $r.confidence = 'low'; $r.reasoning = 'No capability rule matched; review manually if the file is unexpected.' }
  return @{ info = $r; bytes = $b }
}

# Candidate files: paths named in HIGH/MEDIUM findings, unusual running binaries, persistence targets
$SecretRx = '(?i)(\\SAM$|\\SECURITY$|\\SYSTEM$|NTDS\.dit|\.kdbx$|\.pfx$|\.p12$|\.pem$|\.key$|id_rsa|credentials|\.rdg$|unattend\.xml|\\Microsoft\\(Credentials|Protect)\\|Login Data|logins\.json|key[34]\.db)'
$PathRx = '[A-Za-z]:\\[^"|<>*?\r\n;,]+?\.(exe|dll|sys|ps1|psm1|bat|cmd|vbs|vbe|js|jse|hta|scr|com|cpl|jsp|jspx|aspx|ashx|asmx|asp|php|war|jar|py|msi|lnk)\b'
$cands = New-Object System.Collections.Generic.List[object]; $seenC = @{}
function Add-Cand($p, $why) {
  if (-not $p) { return }; $p = [Environment]::ExpandEnvironmentVariables($p.Trim('"', ' '))
  if ($seenC.ContainsKey($p.ToLower()) -or $p -match $SecretRx -or $p.StartsWith($Out, 'OrdinalIgnoreCase')) { return }
  if (Test-Path -LiteralPath $p -PathType Leaf) { $seenC[$p.ToLower()] = 1; $cands.Add(@($p, $why)) }
}
foreach ($f in ($Findings | Where-Object { $_.severity -in @('HIGH', 'MEDIUM') })) { foreach ($m in [regex]::Matches([string]$f.detail, $PathRx)) { Add-Cand $m.Value "$($f.severity) finding: $($f.check)" } }
foreach ($p in $running.Keys) { if ($p -match $UserWritable) { Add-Cand $p 'running from a user-writable folder' } }
foreach ($line in $persistRefs) { foreach ($m in [regex]::Matches($line, $PathRx)) { if ($m.Value -match $UserWritable) { Add-Cand $m.Value "persistence target ($($line.Split(':')[0]))" } } }
$cands = @($cands | Select-Object -First 200)

$SampleDir = Join-Path $Out 'samples'; $total = 0
if ($CollectSamples) { New-Item -ItemType Directory -Force -Path $SampleDir | Out-Null }
$fw = New-Object System.IO.StreamWriter((Join-Path $FileDir 'files.jsonl'), $false, (New-Object System.Text.UTF8Encoding($false)))
foreach ($c in $cands) {
  $p = $c[0]
  try { $res = Analyse-File $p } catch { continue }
  $r = $res.info; $fi = Get-Item -LiteralPath $p -Force
  $r.created = U $fi.CreationTime; $r.modified = U $fi.LastWriteTime; $r.accessed = U $fi.LastAccessTime; $r.reason = $c[1]
  $ev = @(); $times = @()
  $x = $execIdx[$p.ToLower()]; if ($x) { foreach ($t in $x) { $times += [datetime]$t[0] }; $ev += (($x | ForEach-Object { $_[1] } | Group-Object | ForEach-Object { "$($_.Name) x$($_.Count)" }) -join ', ') }
  $pfn = ([IO.Path]::GetFileName($p)).ToLower()
  if ($pf.ContainsKey($pfn)) { foreach ($q in $pf[$pfn]) { $times += $q.CreationTime; $times += $q.LastWriteTime }; $ev += "Prefetch $($pf[$pfn].Count) file(s): first $((U ($pf[$pfn] | Sort-Object CreationTime | Select-Object -First 1).CreationTime)), last $((U ($pf[$pfn] | Sort-Object LastWriteTime -Descending | Select-Object -First 1).LastWriteTime))" }
  $tail = ($p -replace '^[A-Za-z]:', '').ToLower()
  if ($bam.ContainsKey($tail)) { $times += $bam[$tail]; $ev += "BAM last run $(U $bam[$tail])" }
  $refs = @($persistRefs | Where-Object { $_.ToLower().Contains($p.ToLower()) } | Select-Object -First 4); if ($refs) { $ev += "referenced by: " + ($refs -join ' | ') }
  if ($times.Count) { $s = $times | Sort-Object; $r.first_exec = U $s[0]; $r.last_exec = U $s[-1] }
  $r.exec_count = if ($x) { $x.Count } else { $null }
  $r.exec_evidence = $ev
  if ($CollectSamples -and $fi.Length -le 20971520 -and $total + $fi.Length -le 209715200 -and ($r.confidence -in @('high', 'medium') -or $c[1] -match 'IOC|persistence|user-writable')) {
    $enc = New-Object byte[] ($res.bytes.Length + 8)
    [Text.Encoding]::ASCII.GetBytes('HCATSMP1').CopyTo($enc, 0)
    for ($i = 0; $i -lt $res.bytes.Length; $i++) { $enc[$i + 8] = $res.bytes[$i] -bxor 0x5A }
    [IO.File]::WriteAllBytes((Join-Path $SampleDir "$($r.sha256).bin"), $enc); $total += $fi.Length; $r.sample = $true
  }
  $fw.WriteLine(($r | ConvertTo-Json -Compress -Depth 5))
}
$fw.Close()
Say ("   {0} logons, {1} events, {2} connections, {3} file dossiers{4}" -f $logons.Count, $evs.Count, @($conns).Count, $cands.Count, $(if ($CollectSamples) { ", $([int]($total / 1048576)) MB neutralised samples" } else { '' }))


# ---------------------------------------------------------------------------
Say '16/16 Reports (PDF, HTML, CSV)'
$KB = @'
{"checks": {"Known IOC: malicious file hash": {"tactic": "Execution", "technique": "T1204 / T1587.001", "why": "The file's SHA-256 exactly matches a binary recovered from a confirmed intrusion. A hash match is the strongest single indicator in this report: the attacker's own tool is on this host.", "action": "Do not run or delete the file. Isolate the host from the network while keeping it powered on, preserve evidence, then hunt for the same indicator on every other host. Block the hash in EDR/AV across the estate.", "basis": "IOC match"}, "Known IOC: suspicious file or path name": {"tactic": "Execution", "technique": "T1036 / T1105", "why": "The path matches naming used by the same attacker (campaign marker, implant, staging folder or tool name). Names can collide by chance, so confirm with the file content or hash, but these names were chosen by the operator and are rarely found on clean systems.", "action": "Hash the file and compare with the IOC list, check its timestamps against the timeline, and isolate the host from the network while keeping it powered on, preserve evidence, then hunt for the same indicator on every other host.", "basis": "IOC match"}, "Known IOC: many name matches": {"tactic": "Execution", "technique": "T1105", "why": "A large number of paths match campaign naming, which points to an extensive foothold or a large staging area.", "action": "Review the full list in the evidence file and treat the host as compromised. Preserve the host (do not reboot, wipe or clean it yet), collect memory and disk images if possible, and escalate to the incident response team.", "basis": "IOC match"}, "Known IOC: indicator string in file": {"tactic": "Command and control", "technique": "T1071 / T1098.004", "why": "The file contains a string unique to this attacker: a C2 domain, an implant name, an auth key, an operator identity, an SSH key or a web shell password hash. Configuration files, keys and scripts holding these strings show the attacker's work on this host.", "action": "Preserve the file, identify which program or service uses it, remove access the string grants (for example an SSH key or Tailscale key) only after evidence capture, and assume every credential used on or stored on this host is compromised: reset passwords, keys and tokens from a clean machine.", "basis": "IOC match"}, "Known IOC: connection to attacker infrastructure": {"tactic": "Command and control", "technique": "T1071 / T1572", "why": "A live network connection goes to an address used by the attacker. This means an implant or operator session is active now.", "action": "Isolate the host immediately but keep it running for memory capture. Block the address at the perimeter and search firewall and NetFlow logs for other hosts talking to it.", "basis": "IOC match"}, "Known IOC: attacker IP or domain in logs": {"tactic": "Initial access", "technique": "T1190 / T1078", "why": "Log entries show contact with attacker infrastructure. Depending on the log this is exploitation, logons, C2 traffic or name lookups. The first entry gives an early point on the intrusion timeline.", "action": "Read the matching lines (evidence file) to see what the attacker did, record the first and last times, block the addresses and check the same logs on other servers.", "basis": "IOC match"}, "Known IOC: attacker IP, domain or URI in logs": {"tactic": "Initial access", "technique": "T1190 / T1071", "why": "Web, firewall or HTTP error logs show requests from attacker addresses or to C2 or web shell URIs.", "action": "Review the matching lines, identify the targeted pages and files, and block the addresses. Check whether the requests succeeded (status 200).", "basis": "IOC match"}, "Known IOC: activity from attacker address range": {"tactic": "Initial access", "technique": "T1190", "why": "Requests or logons came from inside a network range the attacker has used. Other addresses in the same block are likely under the same control.", "action": "Block the whole range at the perimeter and review all activity from it.", "basis": "IOC match"}, "Known IOC: C2 or web shell URI in web logs": {"tactic": "Command and control", "technique": "T1071.001 / T1505.003", "why": "Requests hit URIs used by this attacker's implants or web shells. If clients are internal, this server is being used to relay C2 for other infected machines.", "action": "List the client addresses in the evidence file and examine each of them; block the URIs at the web server or WAF after evidence capture.", "basis": "IOC match"}, "Known IOC: attacker domain in name resolution files": {"tactic": "Command and control", "technique": "T1565.001", "why": "The hosts file or resolver configuration references attacker infrastructure.", "action": "Preserve and then correct the file, and look for the process that changed it.", "basis": "IOC match"}, "Known IOC: attacker domain resolved by this host": {"tactic": "Command and control", "technique": "T1071.004", "why": "This host has recently looked up an attacker C2 domain, so something on it tried to reach the C2 server.", "action": "Find the process responsible (EDR, Sysmon event 22 or packet capture) and isolate the host.", "basis": "IOC match"}, "Known IOC: operator account": {"tactic": "Execution", "technique": "T1059", "why": "An AI coding agent on this host is signed in with an account seen operating against other compromised servers. The attacker has used this host interactively.", "action": "Preserve the agent's session transcripts as evidence, isolate the host from the network while keeping it powered on, preserve evidence, then hunt for the same indicator on every other host. Report the account misuse to the AI provider.", "basis": "IOC match"}, "Known IOC: logon activity from attacker address": {"tactic": "Initial access", "technique": "T1078 / T1110", "why": "Successful or failed logons came from an attacker address.", "action": "Disable or reset the targeted accounts and review what the session did.", "basis": "IOC match"}, "Known IOC: malicious scheduled task name": {"tactic": "Persistence", "technique": "T1053.005", "why": "A scheduled task uses the attacker's naming. These tasks ran network sweeps and started the tunnel implant as SYSTEM.", "action": "Export the task XML as evidence, then disable it, and review what its target script did.", "basis": "IOC match"}, "Known IOC: malicious service name": {"tactic": "Lateral movement", "technique": "T1569.002 / T1021.002", "why": "A service name matches services created by the attacker's remote execution tool.", "action": "Collect the 7045 events and see what commands ran; reset the credentials used to create them.", "basis": "IOC match"}, "Administrator account locked": {"tactic": "Impact", "technique": "T1531", "why": "A locked password on an administrator account stops its owner logging in. Intruders lock or change administrator accounts to keep responders out.", "action": "From the console or a rescue boot, image the disk first, then unlock the account and reset its password; find who locked it in raw/account-admin-actions.txt.", "basis": "Behaviour"}, "Administrator account has no login shell": {"tactic": "Impact", "technique": "T1531", "why": "Setting an administrator's shell to nologin or false blocks every interactive login for that account.", "action": "Restore the shell from a clean record after evidence capture and find who changed /etc/passwd.", "basis": "Behaviour"}, "Administrator account expired": {"tactic": "Impact", "technique": "T1531", "why": "An expiry date in the past blocks all logins for the account.", "action": "Reset the expiry with chage after evidence capture and find who changed it.", "basis": "Behaviour"}, "Administrator password changed during the incident window": {"tactic": "Impact", "technique": "T1531 / T1098", "why": "An administrator password changed during the incident period, unless its owner did it, means the account has been taken over and its owner locked out.", "action": "Confirm with the owner. If not authorised, treat the account as compromised, reset it from the console after imaging, and reset the same password wherever it was reused.", "basis": "Behaviour"}, "Account changed during the window": {"tactic": "Impact", "technique": "T1531 / T1098", "why": "Password resets, renames, disables, lockouts or group removals during the incident period are how intruders take over accounts and keep administrators out. The logins just before each change show which session made it.", "action": "Check each change with its owner; for unauthorised ones, block the session's source, reset the account from a clean machine and look for the same actor on other hosts.", "basis": "Behaviour"}, "/etc/nologin present: all non-root logins refused": {"tactic": "Impact", "technique": "T1531", "why": "While /etc/nologin exists, PAM refuses every login except root.", "action": "Preserve the file contents and timestamps, then remove it from the console.", "basis": "Behaviour"}, "SSH server configuration changed during the window": {"tactic": "Impact", "technique": "T1531 / T1556", "why": "Changes to sshd configuration, especially AllowUsers, AllowGroups or DenyUsers, can lock administrators out or open a backdoor.", "action": "Compare with the package default or configuration management, preserve the file, then restore it.", "basis": "Behaviour"}, "Login denial rules added": {"tactic": "Impact", "technique": "T1531", "why": "Deny rules in /etc/security/access.conf block named users or sources from logging in.", "action": "Preserve the file and remove rules that were not authorised.", "basis": "Behaviour"}, "Failed-logon lock recorded for administrator": {"tactic": "Impact", "technique": "T1110 / T1531", "why": "pam_faillock counts failures; enough of them lock the account, whether from guessing or deliberate lockout.", "action": "Review the sources of the failures and reset with faillock --reset after evidence capture.", "basis": "Behaviour"}, "Console login disabled": {"tactic": "Impact", "technique": "T1531", "why": "Masking the console getty stops local and out-of-band console logins, which blocks recovery.", "action": "Unmask the unit from a rescue boot after evidence capture.", "basis": "Behaviour"}, "Boot loader password set during the window": {"tactic": "Impact", "technique": "T1531 / T1542", "why": "A new GRUB password stops administrators editing boot entries to recover the system.", "action": "Boot rescue media, image the disk, then restore the boot configuration.", "basis": "Behaviour"}, "Administrator SSH keys changed during the window": {"tactic": "Persistence", "technique": "T1098.004", "why": "New or replaced keys for administrator accounts give the intruder direct logins and can push out the legitimate keys.", "action": "Compare every key with the owners' records; preserve and remove unknown keys after evidence capture.", "basis": "Behaviour"}, "Host is a Proxmox VE hypervisor": {"tactic": "Context", "technique": "", "why": "Root on a hypervisor gives full access to every guest's disks and memory, and Proxmox clusters share root SSH keys between nodes.", "action": "Treat all guests and cluster nodes as in scope.", "basis": "Context"}, "Host is a Hyper-V hypervisor": {"tactic": "Context", "technique": "", "why": "Administrator rights on a Hyper-V host give full access to every guest's disks and memory.", "action": "Treat all guests as in scope.", "basis": "Context"}, "Guest VM disk mounted on the hypervisor": {"tactic": "Credential access", "technique": "T1006 / T1003.002", "why": "Mounting a guest's disk on the host reads its files directly, bypassing the guest's security: attackers take Windows registry hives (SAM, SYSTEM, SECURITY), NTDS.dit or /etc/shadow this way.", "action": "Record the mount, image the mounted volume, unmount only after capture, and treat every credential in that guest as stolen (local accounts, cached domain logons, service accounts; reset krbtgt twice for a domain controller).", "basis": "Behaviour"}, "Guest disk attached as a loop or mapped device": {"tactic": "Credential access", "technique": "T1006", "why": "A guest disk attached as a loop, nbd or device-mapper device on the host is being read outside the guest.", "action": "Capture the mapping and the process holding it, then treat the guest's credentials as stolen.", "basis": "Behaviour"}, "Guest virtual disk mounted on the host": {"tactic": "Credential access", "technique": "T1006 / T1003.002", "why": "A guest's VHD or VHDX attached on the host gives direct access to its registry hives and NTDS.dit.", "action": "Record the attachment, image it, then treat the guest's credentials as stolen.", "basis": "Behaviour"}, "qemu-nbd exporting a disk": {"tactic": "Credential access", "technique": "T1006", "why": "qemu-nbd exposes a guest disk image as a block device so it can be mounted on the host.", "action": "Capture the command line and the device, then treat the guest's credentials as stolen.", "basis": "Behaviour"}, "Folder named after a guest VM": {"tactic": "Collection", "technique": "T1006 / T1074.001", "why": "A folder whose name contains a guest ID is typical of a mount point or staging area for that guest's disk.", "action": "Check whether it is or was a mount point (findmnt, shell history), image its contents and review the guest.", "basis": "Behaviour"}, "Guest disk or credential extraction commands in shell history": {"tactic": "Credential access", "technique": "T1003 / T1006", "why": "The shell history shows guest disks being opened or credential stores (SAM, SYSTEM, NTDS.dit) being copied or parsed.", "action": "Preserve the history; list every guest involved and reset their credentials from a clean machine.", "basis": "Behaviour"}, "Proxmox cluster SSH trust changed": {"tactic": "Lateral movement", "technique": "T1098.004 / T1021.004", "why": "Keys in /etc/pve/priv/authorized_keys give root on every node of the cluster.", "action": "Compare with the node keys, preserve the file, then remove unknown keys and run pvecm updatecerts after containment.", "basis": "Behaviour"}, "Proxmox users, passwords, tokens or second factors changed": {"tactic": "Impact", "technique": "T1531 / T1098", "why": "Changes to Proxmox user, password, token or second-factor files can lock administrators out of the web interface or add attacker access.", "action": "Review the users, tokens and second factors with pveum and the files' history; remove unknown entries after evidence capture.", "basis": "Behaviour"}, "Proxmox user disabled": {"tactic": "Impact", "technique": "T1531", "why": "A disabled Proxmox user cannot log in to the web interface or API.", "action": "Confirm with the owner; re-enable only after the account is secured.", "basis": "Behaviour"}, "Guest hook script configured": {"tactic": "Persistence", "technique": "T1053 / T1543", "why": "A hookscript runs as root on the host every time the guest starts or stops.", "action": "Preserve and review the script; remove it if not authorised.", "basis": "Behaviour"}, "Guest configurations changed during the window": {"tactic": "Persistence", "technique": "T1578", "why": "Guest configuration changes can add disks, change boot media, add hook scripts or expose consoles.", "action": "Compare each changed file with backups or the task log.", "basis": "Behaviour"}, "Guest backups created during the window": {"tactic": "Collection", "technique": "T1005 / T1537", "why": "A full guest backup is an easy way to take a server's entire disk.", "action": "Check each backup against the scheduled jobs; look for copies leaving the network.", "basis": "Behaviour"}, "Administrator account disabled": {"tactic": "Impact", "technique": "T1531", "why": "A disabled administrator account cannot log in.", "action": "Confirm with the owner; check the 4725 event for who disabled it.", "basis": "Behaviour"}, "Administrators denied logon by user rights": {"tactic": "Impact", "technique": "T1531 / T1484", "why": "Deny-logon user rights that include administrators block console or RDP access.", "action": "Find the GPO or local policy that sets it and restore the setting after evidence capture.", "basis": "Behaviour"}, "Deny-logon user right configured": {"tactic": "Context", "technique": "T1531", "why": "A deny-logon right is configured; confirm it is intended.", "action": "Review the listed accounts.", "basis": "Configuration"}, "Run key starts a program named like a Windows system binary from the wrong folder": {"tactic": "Persistence", "technique": "T1547.001 / T1036.005", "why": "Malware names itself svchost.exe, lsass.exe or similar and starts from a Run key in a folder where the real binary never lives.", "action": "Hash and preserve the file, then remove the Run value after evidence capture.", "basis": "Behaviour"}, "Run key runs from user-writable path or script host": {"tactic": "Persistence", "technique": "T1547.001", "why": "A Run key starts a program from a user-writable folder or through a script host, a common persistence method.", "action": "Preserve and examine the target, then remove the value after evidence capture.", "basis": "Behaviour"}, "Run key entry": {"tactic": "Context", "technique": "T1547.001", "why": "Listed for review: programs started at logon.", "action": "Confirm each entry is expected.", "basis": "Context"}, "Service runs from user-writable path or script host": {"tactic": "Persistence", "technique": "T1543.003", "why": "A service starting from a user-writable folder or through a script host is a common persistence and lateral movement method.", "action": "Preserve the target and the service key; disable after evidence capture.", "basis": "Behaviour"}, "Service created or changed within window": {"tactic": "Persistence", "technique": "T1543.003", "why": "A service key was written during the incident window.", "action": "Confirm the service against change records.", "basis": "Behaviour"}, "Scheduled task runs from user-writable path or script host": {"tactic": "Persistence", "technique": "T1053.005", "why": "The task runs a script host or a program from a user-writable folder.", "action": "Export the task file as evidence and review what it runs.", "basis": "Behaviour"}, "Scheduled task created or changed within window": {"tactic": "Persistence", "technique": "T1053.005", "why": "A scheduled task file changed during the incident window.", "action": "Confirm it against change records.", "basis": "Behaviour"}, "Startup folder item": {"tactic": "Persistence", "technique": "T1547.001", "why": "Files in Startup folders run at logon.", "action": "Confirm each item.", "basis": "Behaviour"}, "Executable or script created in user-writable folder within window": {"tactic": "Execution", "technique": "T1105", "why": "New programs and scripts in ProgramData, user profiles or Temp during the window are typical of tools dropped by an intruder.", "action": "Hash each file, check it against the IOC list and HCAT Hub file analysis.", "basis": "Behaviour"}, "Winlogon Userinit or Shell modified": {"tactic": "Persistence", "technique": "T1547.004", "why": "Changing Winlogon Userinit or Shell runs a program at every logon.", "action": "Preserve the hive and restore the default value after evidence capture.", "basis": "Behaviour"}, "Offline examination": {"tactic": "Context", "technique": "", "why": "The system was examined from rescue media, so running processes, network connections and memory are out of scope.", "action": "Combine with network data in HCAT Hub.", "basis": "Context"}, "Event logs copied for HCAT Hub": {"tactic": "Context", "technique": "", "why": "Windows event logs were copied for analysis in HCAT Hub.", "action": "Ingest the archive into HCAT Hub with python-evtx installed.", "basis": "Context"}, "System binary differs from its package": {"tactic": "Defense evasion", "technique": "T1554 / T1014", "why": "A binary in a system folder does not match the checksum its package installed. Trojaned sshd, sudo, ps, ls or PAM modules capture passwords and hide the intruder.", "action": "Preserve the file for analysis and reinstall the package from trusted media when rebuilding.", "basis": "Behaviour"}, "ld.so.preload in use": {"tactic": "Defense evasion", "technique": "T1574.006 / T1014", "why": "Libraries in /etc/ld.so.preload load into every program, which userland rootkits use to hide files, processes and connections.", "action": "Preserve the library; examine the system only from rescue media until it is rebuilt.", "basis": "Behaviour"}, "systemd unit runs from temporary or hidden path": {"tactic": "Persistence", "technique": "T1543.002", "why": "A service that starts a program from /tmp, /dev/shm or a hidden folder is a typical implant launcher.", "action": "Preserve the unit and its target; disable after evidence capture.", "basis": "Behaviour"}, "Malformed hosts file line": {"tactic": "Defense evasion", "technique": "T1565.001", "why": "Lines in /etc/hosts that are not address-to-name entries usually come from a scripted edit that went wrong, which points to automated changes to name resolution.", "action": "Find who edited /etc/hosts and when; compare with a known-good copy.", "basis": "Behaviour"}, "Kernel tainted by unexplained out-of-tree or unsigned module": {"tactic": "Defense evasion", "technique": "T1014 / T1547.006", "why": "An out-of-tree or unsigned module that is not a recognised vendor driver may be a rootkit.", "action": "Identify the module file and its package; if it has none, image memory and disk before unloading anything.", "basis": "Behaviour"}, "Kernel taint explained by installed vendor modules": {"tactic": "Context", "technique": "", "why": "The kernel is tainted only by package-owned vendor modules such as ZFS or NVIDIA drivers, which is normal.", "action": "No action unless other findings point at the kernel.", "basis": "Context"}, "Suspicious script in temporary directory": {"tactic": "Execution", "technique": "T1059.004", "why": "A script in a temp folder contains download, decode or shell patterns.", "action": "Preserve and review the script.", "basis": "Behaviour"}, "Extra UID 0 account": {"tactic": "Persistence", "technique": "T1136.001 / T1078.003", "why": "Any account with UID 0 is root. Attackers add a second root account (often with an innocent name such as 'netops') so they keep root access even if the real root password is changed.", "action": "Record the entry, then remove or lock the account after evidence capture. Rotate root and all local passwords.", "basis": "Behaviour"}, "Duplicate UID": {"tactic": "Persistence", "technique": "T1136.001", "why": "Two names sharing a UID share all permissions; this is a way to hide an extra privileged identity.", "action": "Identify which account was added and when.", "basis": "Behaviour"}, "Account with empty password": {"tactic": "Credential access", "technique": "T1078", "why": "An account that accepts an empty password lets anyone log in.", "action": "Lock the account or set a strong password, then check its logon history.", "basis": "Configuration"}, "Password changed within window": {"tactic": "Persistence", "technique": "T1098", "why": "A password change during the incident period may be the attacker taking over an account.", "action": "Confirm with the account owner or change records.", "basis": "Behaviour"}, "Account database modified": {"tactic": "Persistence", "technique": "T1136", "why": "The account database changed during the window. Combined with other findings this may be the moment an account was added or altered.", "action": "Compare with a backup or known-good copy to see what changed.", "basis": "Behaviour"}, "System account with login shell": {"tactic": "Exposure / posture", "technique": "T1078.003", "why": "Service or system accounts with an interactive shell can be used for logins if their password or key is set.", "action": "Set the shell to nologin unless it is required.", "basis": "Configuration"}, "Members of root-equivalent group*": {"tactic": "Privilege escalation", "technique": "T1078.003", "why": "Members of docker, lxd or disk groups can become root.", "action": "Remove members who do not need it.", "basis": "Configuration"}, "Passwordless sudo rule": {"tactic": "Privilege escalation", "technique": "T1548.003", "why": "Passwordless sudo lets anyone who controls that account become root without a password.", "action": "Limit NOPASSWD rules to specific commands and named administrators.", "basis": "Configuration"}, "sudoers changed within window": {"tactic": "Privilege escalation", "technique": "T1548.003", "why": "sudoers changed during the incident period. Attackers add files such as /etc/sudoers.d/zz-* granting web accounts full root.", "action": "Review the change, remove unauthorised rules after evidence capture.", "basis": "Behaviour"}, "Service account has sudo rights": {"tactic": "Privilege escalation", "technique": "T1548.003", "why": "A web or database account (www-data, tomcat, geoserver, postgres) has sudo. Any web shell running under that account becomes root instantly. This exact backdoor was used in the reference intrusions.", "action": "Remove the rule after evidence capture and review everything that account ran.", "basis": "Behaviour"}, "SSH authorized_keys changed within window": {"tactic": "Persistence", "technique": "T1098.004", "why": "A new or changed SSH key gives the attacker password-less return access even after passwords are reset.", "action": "Compare keys with the owner's known keys; remove unknown keys after capture and search other hosts for the same key.", "basis": "Behaviour"}, "SSH key with forced options": {"tactic": "Persistence", "technique": "T1098.004", "why": "Keys with command= or permitopen= options can hide tunnels or restricted backdoors.", "action": "Review each option and confirm it is intended.", "basis": "Behaviour"}, "root has SSH keys": {"tactic": "Persistence", "technique": "T1098.004", "why": "Direct root SSH keys bypass individual accountability and are a common backdoor location.", "action": "Confirm each key belongs to an approved administrator.", "basis": "Configuration"}, "SSH key on service account": {"tactic": "Persistence", "technique": "T1098.004", "why": "Service accounts rarely need SSH keys. Attackers add keys to postgres, tomcat or www-data homes because defenders seldom look there.", "action": "Remove unknown keys after capture and check SSH logs for logins as that account.", "basis": "Behaviour"}, "Service account with password and login shell": {"tactic": "Persistence", "technique": "T1078.003", "why": "A service account that can log in with a password is an easy foothold for spraying and reuse.", "action": "Lock the password and set a nologin shell.", "basis": "Configuration"}, "SSH allows root password login": {"tactic": "Exposure / posture", "technique": "T1110", "why": "Root password logins are a brute force target.", "action": "Set PermitRootLogin prohibit-password or no.", "basis": "Configuration"}, "Non-default SSH key source": {"tactic": "Persistence", "technique": "T1098.004", "why": "A custom AuthorizedKeysFile or AuthorizedKeysCommand can quietly add keys from another location.", "action": "Confirm the setting is intended and inspect the referenced file or command.", "basis": "Behaviour"}, "SSH server config changed": {"tactic": "Persistence", "technique": "T1098", "why": "The SSH server configuration changed during the incident period.", "action": "Compare with the previous version.", "basis": "Behaviour"}, "sshd binary changed within window": {"tactic": "Credential access", "technique": "T1556 / T1554", "why": "A trojanised sshd records passwords and allows backdoor logins.", "action": "Verify the binary against the package and reinstall from trusted media after evidence capture.", "basis": "Behaviour"}, "Guest account enabled": {"tactic": "Initial access", "technique": "T1078.001", "why": "The Guest account allows anonymous-like access.", "action": "Disable it.", "basis": "Configuration"}, "Local account name ends in $": {"tactic": "Persistence", "technique": "T1136.001 / T1036", "why": "Names ending in $ imitate computer accounts and are hidden from some tools.", "action": "Investigate and disable the account.", "basis": "Behaviour"}, "Enabled account with no password required": {"tactic": "Credential access", "technique": "T1078", "why": "The account may be usable without a password.", "action": "Require a password or disable it.", "basis": "Configuration"}, "Password set within window": {"tactic": "Persistence", "technique": "T1098", "why": "Passwords changed during the incident period may indicate takeover.", "action": "Confirm with owners.", "basis": "Behaviour"}, "Local administrator member": {"tactic": "Context", "technique": "T1078", "why": "Listed for review: local administrators can do anything on the host.", "action": "Confirm each member is expected.", "basis": "Context"}, "AD account created within window": {"tactic": "Persistence", "technique": "T1136.002", "why": "A domain account created during the incident period may be an attacker account.", "action": "Confirm with the identity team.", "basis": "Behaviour"}, "Privileged AD group changed within window": {"tactic": "Privilege escalation", "technique": "T1098", "why": "Changes to Domain Admins or similar groups during an intrusion usually mean domain compromise.", "action": "Review membership changes and the account that made them; reset privileged credentials.", "basis": "Behaviour"}, "AdminSDHolder modified within window": {"tactic": "Persistence", "technique": "T1484 / T1098", "why": "Changing AdminSDHolder gives persistent control over every protected account.", "action": "Restore the default ACL and investigate the account that changed it.", "basis": "Behaviour"}, "User account created": {"tactic": "Persistence", "technique": "T1136", "why": "A local or domain account was created during the window.", "action": "Confirm the account is authorised; disable if not.", "basis": "Behaviour"}, "Member added to group": {"tactic": "Privilege escalation", "technique": "T1098", "why": "Group membership changed; additions to admin or remote access groups give the attacker more reach.", "action": "Review each addition against change records.", "basis": "Behaviour"}, "Password resets by another account": {"tactic": "Persistence", "technique": "T1098", "why": "One account reset another account's password, which attackers do to take over accounts.", "action": "Confirm each reset with the helpdesk or owner.", "basis": "Behaviour"}, "SSH logon from public IP": {"tactic": "Initial access", "technique": "T1078 / T1133", "why": "SSH access directly from the internet is a common entry route after password guessing or key theft.", "action": "Confirm the user and address; restrict SSH to VPN or management networks.", "basis": "Behaviour"}, "Interactive logon from public IP": {"tactic": "Initial access", "technique": "T1078 / T1133", "why": "An interactive login came from an internet address.", "action": "Confirm with the user; restrict remote access.", "basis": "Behaviour"}, "Brute force followed by successful logon": {"tactic": "Credential access", "technique": "T1110", "why": "Many failures followed by a success from the same address means a guessed password.", "action": "Reset the account, review what the session did, block the source.", "basis": "Behaviour"}, "Repeated failed logons": {"tactic": "Credential access", "technique": "T1110", "why": "Password guessing or spraying against this host.", "action": "Block the source and confirm no logon succeeded.", "basis": "Behaviour"}, "Logon from public IP": {"tactic": "Initial access", "technique": "T1078 / T1133", "why": "Windows logons came from internet addresses. RDP (type 10) from the internet is a top ransomware entry point.", "action": "Confirm the user and source; close direct RDP exposure.", "basis": "Behaviour"}, "Account used for NTLM network logons from many sources": {"tactic": "Lateral movement", "technique": "T1550.002", "why": "One account authenticating with NTLM from many machines matches pass-the-hash or relay activity.", "action": "Reset the account and investigate the source machines.", "basis": "Behaviour"}, "RDP logons in window": {"tactic": "Context", "technique": "T1021.001", "why": "Listed for review: who connected over RDP during the window.", "action": "Confirm each session.", "basis": "Context"}, "Interactive or RDP logons at night": {"tactic": "Initial access", "technique": "T1078", "why": "Logons outside working hours may be an attacker using stolen credentials.", "action": "Confirm with the users.", "basis": "Behaviour"}, "RDP connection from public IP": {"tactic": "Initial access", "technique": "T1133", "why": "An RDP connection came from the internet.", "action": "Close RDP exposure and review the session.", "basis": "Behaviour"}, "Logins from overlay VPN (100.64.0.0/10) addresses": {"tactic": "Command and control", "technique": "T1133 / T1572", "why": "Logins came from CGNAT-range addresses used by mesh VPNs such as Tailscale. In the reference intrusions the attacker logged in as root over their own tailnet, bypassing the firewall.", "action": "Identify the VPN software and its account; if not organisational, remove the host from that network after evidence capture and rotate credentials.", "basis": "Behaviour"}, "Logins through Tailscale SSH": {"tactic": "Command and control", "technique": "T1021.004 / T1133", "why": "Tailscale SSH sessions bypass sshd and its normal logs.", "action": "Review the session log, confirm the tailnet owner, disable Tailscale SSH if not approved.", "basis": "Behaviour"}, "Shell history linked to /dev/null": {"tactic": "Defense evasion", "technique": "T1070.003", "why": "Linking history to /dev/null is a deliberate step to avoid leaving a command record.", "action": "Treat the account as used by an attacker; rely on other logs (auditd, journald) for activity.", "basis": "Behaviour"}, "History logging disabled in shell profile": {"tactic": "Defense evasion", "technique": "T1562.003", "why": "Global history suppression hides attacker commands.", "action": "Remove the setting after evidence capture.", "basis": "Behaviour"}, "Login records empty": {"tactic": "Defense evasion", "technique": "T1070.002", "why": "Empty login records on a long-running host suggest they were wiped.", "action": "Recover from backups or central logs.", "basis": "Behaviour"}, "Login record file missing": {"tactic": "Defense evasion", "technique": "T1070.002", "why": "The login record file is missing.", "action": "Check whether logging was removed.", "basis": "Behaviour"}, "Main log file empty": {"tactic": "Defense evasion", "technique": "T1070.002", "why": "A main log file is empty; it may have been truncated.", "action": "Compare with central logging.", "basis": "Behaviour"}, "No logging daemon running": {"tactic": "Defense evasion", "technique": "T1562.001", "why": "No system logger is running, so activity is not being recorded.", "action": "Restore logging and forward logs to a central server.", "basis": "Behaviour"}, "Security log cleared": {"tactic": "Defense evasion", "technique": "T1070.001", "why": "Clearing the Security log is a classic step to hide an intrusion.", "action": "Recover events from SIEM or forwarding; investigate the account that cleared it.", "basis": "Behaviour"}, "Event log cleared": {"tactic": "Defense evasion", "technique": "T1070.001", "why": "An event log was cleared.", "action": "Recover events from central collection.", "basis": "Behaviour"}, "Audit policy changed": {"tactic": "Defense evasion", "technique": "T1562.002", "why": "Audit policy was changed, which can switch off logging of attacker activity.", "action": "Review and restore the policy.", "basis": "Behaviour"}, "Very few Security log records": {"tactic": "Defense evasion", "technique": "T1070.001", "why": "The Security log is almost empty on a host that has been up for days.", "action": "Check whether it was cleared or auditing is off.", "basis": "Behaviour"}, "Small Security log": {"tactic": "Exposure / posture", "technique": "", "why": "A small log rolls over quickly, losing history needed for investigations.", "action": "Increase the size to at least 1 GB on servers or forward to a SIEM.", "basis": "Configuration"}, "auditd installed but not running": {"tactic": "Exposure / posture", "technique": "T1562.001", "why": "auditd is not running, so detailed command auditing is lost.", "action": "Start and enable auditd.", "basis": "Configuration"}, "Fileless process (memfd)": {"tactic": "Defense evasion", "technique": "T1620", "why": "A program running from memory (memfd) leaves no file on disk, which is typical of loaders and implants.", "action": "Capture process memory before anything else, then isolate the host from the network while keeping it powered on, preserve evidence, then hunt for the same indicator on every other host.", "basis": "Behaviour"}, "Process running from deleted file": {"tactic": "Defense evasion", "technique": "T1070.004", "why": "A program still running after its file was deleted is a common way to hide malware.", "action": "Copy the binary from /proc/<pid>/exe and capture memory before stopping it.", "basis": "Behaviour"}, "Process binary replaced on disk": {"tactic": "Context", "technique": "", "why": "Usually a pending restart after a package upgrade.", "action": "Restart the service during maintenance if it is a known package.", "basis": "Context"}, "Process running from temporary location": {"tactic": "Execution", "technique": "T1059 / T1036.005", "why": "Legitimate services do not run from /tmp, /dev/shm or similar. Implants, tunnels and miners do.", "action": "Copy the binary and memory, then isolate the host from the network while keeping it powered on, preserve evidence, then hunt for the same indicator on every other host.", "basis": "Behaviour"}, "Process running from configuration, data or web folder": {"tactic": "Defense evasion", "technique": "T1036.005", "why": "Programs do not normally run from /etc, database data folders or web roots. The reference Go implants ran as /etc/udev/udevd and /etc/maven/mavened.", "action": "Capture the binary and memory, compare the hash with IOCs, and isolate.", "basis": "Behaviour"}, "Web server binary running from unusual path": {"tactic": "Command and control", "technique": "T1090", "why": "A second nginx or httpd running from a non-standard path is used as a hidden proxy or C2 relay.", "action": "Capture the binary and its config, then isolate.", "basis": "Behaviour"}, "User process disguised as kernel thread": {"tactic": "Defense evasion", "technique": "T1036.004", "why": "A user-space program named like a kernel thread ([kworker]) is a common miner and implant disguise.", "action": "Capture and isolate.", "basis": "Behaviour"}, "Known attack, tunnel or miner tool name": {"tactic": "Execution", "technique": "T1588.002", "why": "A process name or command line matches offensive, tunnelling or mining tools.", "action": "Confirm the process; if unauthorised, capture and isolate.", "basis": "Behaviour"}, "Reverse shell or tunnel style command line": {"tactic": "Command and control", "technique": "T1059 / T1572", "why": "The command line matches reverse shells or tunnels (/dev/tcp, nc -e, ssh -R, curl|bash).", "action": "Capture the process and isolate the host.", "basis": "Behaviour"}, "Process started with LD_PRELOAD": {"tactic": "Defense evasion", "technique": "T1574.006", "why": "LD_PRELOAD injects a library into a process; rootkits use it to hide files and processes.", "action": "Capture the library and investigate.", "basis": "Behaviour"}, "Process hidden from ps": {"tactic": "Defense evasion", "technique": "T1014", "why": "A process visible in /proc but not in ps points to a userland rootkit.", "action": "Do not trust tools on this host; take a memory image and investigate offline.", "basis": "Behaviour"}, "Sustained high CPU process": {"tactic": "Impact", "technique": "T1496", "why": "High CPU may be crypto-mining.", "action": "Identify the process and its origin.", "basis": "Behaviour"}, "Known attack, tunnel, remote-access or miner tool running": {"tactic": "Execution", "technique": "T1588.002 / T1219", "why": "A running process matches offensive, tunnelling, remote access or mining tools.", "action": "Confirm it is authorised; otherwise capture and isolate.", "basis": "Behaviour"}, "Suspicious command line": {"tactic": "Execution", "technique": "T1059.001", "why": "Encoded, download or credential-theft command lines are rarely legitimate.", "action": "Investigate the parent process and user.", "basis": "Behaviour"}, "Server or office application spawned a shell": {"tactic": "Execution", "technique": "T1505.003 / T1059", "why": "IIS, SQL Server, Java or Office starting cmd or PowerShell indicates web shell use, xp_cmdshell or a malicious document.", "action": "Capture the process tree and the parent's recent files; isolate the host.", "basis": "Behaviour"}, "Unsigned process running from user-writable folder": {"tactic": "Execution", "technique": "T1204.002", "why": "Unsigned programs in user-writable folders are a common malware location.", "action": "Hash the file and check reputation.", "basis": "Behaviour"}, "Unsigned binary running from System32": {"tactic": "Defense evasion", "technique": "T1036.005", "why": "System32 should contain signed Microsoft binaries.", "action": "Verify the file and its origin.", "basis": "Behaviour"}, "System process name running from wrong folder": {"tactic": "Defense evasion", "technique": "T1036.005", "why": "A system process name running from outside System32 is masquerading malware.", "action": "Capture and isolate.", "basis": "Behaviour"}, "svchost without service group": {"tactic": "Defense evasion", "technique": "T1036.005", "why": "svchost.exe normally runs with -k <group>.", "action": "Inspect the process.", "basis": "Behaviour"}, "More than one lsass.exe": {"tactic": "Credential access", "technique": "T1036.005", "why": "There should be one lsass.exe; a second is likely a fake.", "action": "Capture and isolate.", "basis": "Behaviour"}, "Established external connections": {"tactic": "Context", "technique": "T1071", "why": "Listed for review: connections to internet addresses at collection time.", "action": "Check unfamiliar destinations against threat intelligence.", "basis": "Context"}, "Interpreter or tool with external connection": {"tactic": "Command and control", "technique": "T1059 / T1071", "why": "Shells and script interpreters rarely hold direct internet connections.", "action": "Capture and investigate the process.", "basis": "Behaviour"}, "Connection to port used by miners, C2 or proxies": {"tactic": "Command and control", "technique": "T1571", "why": "The destination port is commonly used by miners, C2 frameworks or SOCKS proxies.", "action": "Check the destination and the process.", "basis": "Behaviour"}, "Suspicious listening socket": {"tactic": "Command and control", "technique": "T1090 / T1571", "why": "A shell, interpreter or tool listening for connections can be a bind shell, SOCKS proxy or relay. The reference intrusions used Perl and Python listeners and a SOCKS5 proxy on port 1080.", "action": "Capture the process and isolate.", "basis": "Behaviour"}, "Interface in promiscuous mode": {"tactic": "Credential access", "technique": "T1040", "why": "Promiscuous mode is used for sniffing traffic.", "action": "Identify the process using it.", "basis": "Behaviour"}, "Custom hosts file entry": {"tactic": "Context", "technique": "T1565.001", "why": "Custom hosts entries can redirect traffic.", "action": "Confirm entries are intended.", "basis": "Context"}, "hosts file changed within window": {"tactic": "Defense evasion", "technique": "T1565.001", "why": "The hosts file changed during the incident period.", "action": "Review the change.", "basis": "Behaviour"}, "NAT redirect or DNAT rules present": {"tactic": "Command and control", "technique": "T1090", "why": "NAT rules can expose hidden services or forward traffic for an attacker.", "action": "Confirm each rule is expected.", "basis": "Behaviour"}, "IP forwarding enabled": {"tactic": "Context", "technique": "T1090", "why": "A host that forwards packets can be used as a pivot.", "action": "Confirm forwarding is needed.", "basis": "Context"}, "Suspicious process with external connection": {"tactic": "Command and control", "technique": "T1071", "why": "A script host, LOLBin or tool holds an internet connection.", "action": "Capture and isolate.", "basis": "Behaviour"}, "Suspicious listening port": {"tactic": "Command and control", "technique": "T1090", "why": "A listener belongs to a suspicious program.", "action": "Capture and isolate.", "basis": "Behaviour"}, "netsh port proxy rules present": {"tactic": "Command and control", "technique": "T1090.001", "why": "netsh port proxies forward traffic through this host; attackers use them to tunnel into internal networks.", "action": "Record and remove after evidence capture.", "basis": "Behaviour"}, "Firewall allow rule for suspicious program": {"tactic": "Defense evasion", "technique": "T1562.004", "why": "A firewall exception for a program in a user folder lets malware receive connections.", "action": "Remove after evidence capture.", "basis": "Behaviour"}, "Windows Firewall profile disabled": {"tactic": "Defense evasion", "technique": "T1562.004", "why": "A disabled firewall profile removes a layer of protection.", "action": "Re-enable the profile.", "basis": "Configuration"}, "RDP enabled without Network Level Authentication": {"tactic": "Exposure / posture", "technique": "T1021.001", "why": "RDP without NLA exposes the logon screen to unauthenticated attacks.", "action": "Enable NLA.", "basis": "Configuration"}, "RDP on non-standard port": {"tactic": "Context", "technique": "T1021.001", "why": "RDP on a non-standard port is sometimes set by attackers to keep access.", "action": "Confirm with administrators.", "basis": "Context"}, "Non-default SMB share": {"tactic": "Context", "technique": "T1039", "why": "Listed for review: shares can expose data.", "action": "Confirm each share is needed.", "basis": "Context"}, "Many outbound connection attempts in progress": {"tactic": "Discovery", "technique": "T1046", "why": "Many half-open outbound connections indicate this host is scanning other systems.", "action": "Identify the scanning process and isolate.", "basis": "Behaviour"}, "IP target list in working folder": {"tactic": "Discovery", "technique": "T1046 / T1018", "why": "Lists of IP addresses in temp folders are scan results or target lists (alive.txt, .winhosts.txt in the reference intrusions).", "action": "Preserve the file; the listed hosts may be next targets.", "basis": "Behaviour"}, "Script interpreter listening on Windows service port": {"tactic": "Credential access", "technique": "T1557.001", "why": "A Python or Perl process listening on SMB, LDAP, Kerberos or HTTP ports is the signature of Responder or ntlmrelayx capturing and relaying Windows credentials.", "action": "Isolate the host and reset credentials of Windows users and services in the same network segments.", "basis": "Behaviour"}, "Suspicious cron entry": {"tactic": "Persistence", "technique": "T1053.003", "why": "Cron entries that download, decode, or run watchdog scripts are a classic way to keep implants alive (for example a per-minute tunnel watchdog).", "action": "Copy the entry and referenced script, then disable it after evidence capture.", "basis": "Behaviour"}, "Cron file changed within window": {"tactic": "Persistence", "technique": "T1053.003", "why": "A cron file changed during the incident period.", "action": "Review the entries and their scripts.", "basis": "Behaviour"}, "at jobs present": {"tactic": "Persistence", "technique": "T1053.002", "why": "at jobs can run attacker commands later.", "action": "Review the jobs.", "basis": "Behaviour"}, "systemd unit runs suspicious command": {"tactic": "Persistence", "technique": "T1543.002", "why": "A systemd unit runs a downloader, interpreter or binary from an unusual location.", "action": "Capture the unit and its binary, then disable after evidence capture.", "basis": "Behaviour"}, "systemd unit created or changed within window": {"tactic": "Persistence", "technique": "T1543.002", "why": "A systemd unit was created or changed during the incident period.", "action": "Confirm it belongs to an approved change.", "basis": "Behaviour"}, "rc.local has commands": {"tactic": "Persistence", "technique": "T1037.004", "why": "rc.local runs at boot and is used for persistence.", "action": "Review the commands.", "basis": "Behaviour"}, "Init script changed within window": {"tactic": "Persistence", "technique": "T1037", "why": "An init script changed during the window.", "action": "Review the change.", "basis": "Behaviour"}, "/etc/ld.so.preload is in use": {"tactic": "Defense evasion", "technique": "T1574.006", "why": "ld.so.preload forces a library into every process; it is the standard userland rootkit hook.", "action": "Do not trust tools on this host; capture the library and investigate offline.", "basis": "Behaviour"}, "Library preload set in global environment": {"tactic": "Defense evasion", "technique": "T1574.006", "why": "A global LD_PRELOAD injects code into every program.", "action": "Capture the library and investigate.", "basis": "Behaviour"}, "Suspicious command in login script": {"tactic": "Persistence", "technique": "T1546.004", "why": "Login scripts that download or run hidden programs execute every time someone logs in.", "action": "Review and clean after evidence capture.", "basis": "Behaviour"}, "Login or MOTD script changed within window": {"tactic": "Persistence", "technique": "T1546.004", "why": "Shell profile or MOTD scripts changed during the window.", "action": "Review the change.", "basis": "Behaviour"}, "udev rule runs suspicious command": {"tactic": "Persistence", "technique": "T1546", "why": "udev rules can run commands when devices appear.", "action": "Review the rule.", "basis": "Behaviour"}, "udev rule changed within window": {"tactic": "Persistence", "technique": "T1546", "why": "A udev rule changed during the window.", "action": "Review the change.", "basis": "Behaviour"}, "PAM module changed within window": {"tactic": "Credential access", "technique": "T1556.003", "why": "A PAM module changed; PAM backdoors capture passwords or accept a magic password.", "action": "Verify against the package and investigate.", "basis": "Behaviour"}, "PAM config changed within window": {"tactic": "Credential access", "technique": "T1556.003", "why": "PAM configuration changed during the window.", "action": "Review which modules were added.", "basis": "Behaviour"}, "Risky PAM rule": {"tactic": "Credential access", "technique": "T1556.003", "why": "pam_exec or a sufficient pam_permit can bypass authentication or log passwords.", "action": "Review and remove if not intended.", "basis": "Behaviour"}, "PAM module not owned by any package": {"tactic": "Credential access", "technique": "T1556.003", "why": "A PAM module loaded by the system does not come from any installed package. The reference intrusion injected pam_tunecheck.so into system-auth to capture or bypass passwords.", "action": "Treat all passwords used on this host as stolen; rebuild the host rather than cleaning it.", "basis": "Behaviour"}, "Root service socket exposed to web account": {"tactic": "Privilege escalation", "technique": "T1543.002 / T1068", "why": "A systemd socket lets the web server account trigger a root service. This was used as a rescue-console backdoor that kept root command execution working even when the main web application was offline.", "action": "Capture the socket and service units and the script they run; disable after evidence capture.", "basis": "Behaviour"}, "Self-healing web shell dropper": {"tactic": "Persistence", "technique": "T1053.003 / T1505.003", "why": "A scheduled script restores web shells from encoded data and back-dates them. Deleting the web shells alone will not remove the attacker.", "action": "Capture the script and its payload source, disable the schedule and remove every restored file at the same time.", "basis": "Behaviour"}, "Scheduled script forges file timestamps": {"tactic": "Defense evasion", "technique": "T1070.006", "why": "touch -r/-d in scheduled scripts back-dates files to hide them.", "action": "Review the script.", "basis": "Behaviour"}, "Suspicious autorun command": {"tactic": "Persistence", "technique": "T1547.001", "why": "A Run key, startup item or Winlogon entry starts an encoded, download or script command.", "action": "Export the entry and remove after evidence capture.", "basis": "Behaviour"}, "Unsigned autorun in user-writable folder": {"tactic": "Persistence", "technique": "T1547.001", "why": "Autostart of unsigned code from user folders is typical malware persistence.", "action": "Hash and investigate the file.", "basis": "Behaviour"}, "Autorun points to missing file": {"tactic": "Context", "technique": "T1547.001", "why": "Stale entries are common; occasionally they show cleaned-up malware.", "action": "Review and remove stale entries.", "basis": "Context"}, "Winlogon Shell modified": {"tactic": "Persistence", "technique": "T1547.004", "why": "A modified Winlogon Shell runs attacker code at logon.", "action": "Restore explorer.exe after evidence capture.", "basis": "Behaviour"}, "Winlogon Userinit modified": {"tactic": "Persistence", "technique": "T1547.004", "why": "A modified Userinit runs attacker code at logon.", "action": "Restore the default after evidence capture.", "basis": "Behaviour"}, "Winlogon Notify package": {"tactic": "Persistence", "technique": "T1547.004", "why": "Winlogon Notify packages load DLLs into winlogon.", "action": "Verify the DLL.", "basis": "Behaviour"}, "Image File Execution Options debugger hijack": {"tactic": "Persistence", "technique": "T1546.012", "why": "An IFEO debugger runs another program whenever the target starts.", "action": "Remove after evidence capture.", "basis": "Behaviour"}, "IFEO silent process exit monitoring": {"tactic": "Persistence", "technique": "T1546.012", "why": "Silent process exit monitoring can launch programs when a process exits.", "action": "Review.", "basis": "Behaviour"}, "SilentProcessExit monitor process": {"tactic": "Persistence", "technique": "T1546.012", "why": "A monitor process runs when the named program exits.", "action": "Remove after evidence capture.", "basis": "Behaviour"}, "AppInit_DLLs active": {"tactic": "Persistence", "technique": "T1546.010", "why": "AppInit_DLLs load into most processes.", "action": "Remove after evidence capture.", "basis": "Behaviour"}, "Winlogon *": {"tactic": "Persistence", "technique": "T1547.004", "why": "A non-default Winlogon value can load attacker code at logon.", "action": "Verify the value and remove if unknown.", "basis": "Behaviour"}, "Unexpected LSA*": {"tactic": "Credential access", "technique": "T1556.002 / T1547.005", "why": "Unknown LSA packages or password filters can capture every password change and logon.", "action": "Verify the DLL against installed security software; remove if unknown.", "basis": "Behaviour"}, "Unknown netsh helper DLL": {"tactic": "Persistence", "technique": "T1546.007", "why": "netsh helper DLLs load when netsh runs.", "action": "Verify the DLL.", "basis": "Behaviour"}, "Accessibility binary replaced (sticky keys backdoor)": {"tactic": "Persistence", "technique": "T1546.008", "why": "A replaced accessibility binary gives a SYSTEM shell from the logon screen.", "action": "Restore from trusted media and investigate.", "basis": "Behaviour"}, "Startup folder item added within window": {"tactic": "Persistence", "technique": "T1547.001", "why": "A startup item was added during the window.", "action": "Review it.", "basis": "Behaviour"}, "Service binary in user-writable folder": {"tactic": "Persistence", "technique": "T1543.003", "why": "A service running from a user-writable folder is typical of malware persistence.", "action": "Capture the binary and isolate.", "basis": "Behaviour"}, "Service runs shell or script command": {"tactic": "Persistence", "technique": "T1543.003 / T1569.002", "why": "A service whose path is a shell or script is typical of remote execution tools and malware.", "action": "Capture and remove after evidence capture.", "basis": "Behaviour"}, "Remote access or attack tool service": {"tactic": "Command and control", "technique": "T1219", "why": "A remote access or attack tool runs as a service.", "action": "Confirm it is approved.", "basis": "Behaviour"}, "Unsigned service binary": {"tactic": "Persistence", "technique": "T1543.003", "why": "Unsigned service binaries deserve a reputation check.", "action": "Hash and check.", "basis": "Behaviour"}, "Unquoted service path": {"tactic": "Exposure / posture", "technique": "T1574.009", "why": "Unquoted service paths can allow privilege escalation.", "action": "Quote the path.", "basis": "Configuration"}, "ServiceDll outside System32": {"tactic": "Persistence", "technique": "T1543.003", "why": "A service DLL outside System32 is unusual.", "action": "Verify the DLL.", "basis": "Behaviour"}, "Service installed": {"tactic": "Persistence", "technique": "T1543.003", "why": "A service was installed during the window; remote execution tools create short-lived services.", "action": "Review the service command.", "basis": "Behaviour"}, "Scheduled task created or updated": {"tactic": "Persistence", "technique": "T1053.005", "why": "A scheduled task was created or changed during the window.", "action": "Review the action.", "basis": "Behaviour"}, "Scheduled task runs suspicious command": {"tactic": "Persistence", "technique": "T1053.005", "why": "A task runs encoded, download or script commands, often from C:\\Windows\\Temp. The reference intrusion used SYSTEM tasks to run network sweeps and start the tunnel implant.", "action": "Export the task XML and target script, then disable after evidence capture.", "basis": "Behaviour"}, "Scheduled task runs from user-writable folder": {"tactic": "Persistence", "technique": "T1053.005", "why": "A task runs a program from a user-writable folder.", "action": "Review the program.", "basis": "Behaviour"}, "Hidden scheduled task": {"tactic": "Defense evasion", "technique": "T1053.005", "why": "Hidden tasks are used to avoid notice.", "action": "Review the task.", "basis": "Behaviour"}, "Scheduled task file created or changed within window": {"tactic": "Persistence", "technique": "T1053.005", "why": "A task definition file was created or changed during the window.", "action": "Review the task.", "basis": "Behaviour"}, "Scheduled task with removed security descriptor": {"tactic": "Defense evasion", "technique": "T1053.005 / T1564", "why": "Removing a task's security descriptor hides it from schtasks and Task Scheduler (Tarrask technique).", "action": "Investigate the task in the registry and remove after evidence capture.", "basis": "Behaviour"}, "WMI event consumer": {"tactic": "Persistence", "technique": "T1546.003", "why": "WMI event consumers run code on system events and survive reboots.", "action": "Export and remove after evidence capture.", "basis": "Behaviour"}, "Permanent WMI event subscription registered": {"tactic": "Persistence", "technique": "T1546.003", "why": "A permanent WMI subscription was registered.", "action": "Export and investigate.", "basis": "Behaviour"}, "BITS job present": {"tactic": "Persistence", "technique": "T1197", "why": "BITS jobs can download and run code.", "action": "Review the job.", "basis": "Behaviour"}, "BITS transfer to unusual URL": {"tactic": "Command and control", "technique": "T1197", "why": "BITS fetched content from an unusual URL.", "action": "Check the URL and the downloaded file.", "basis": "Behaviour"}, "Per-user COM object in user-writable folder": {"tactic": "Persistence", "technique": "T1546.015", "why": "Per-user COM registration of a DLL in a user folder is a hijack technique.", "action": "Verify the DLL.", "basis": "Behaviour"}, "ELF binary in temporary directory": {"tactic": "Execution", "technique": "T1105", "why": "Compiled programs in /tmp or /dev/shm are typical of downloaded implants, exploits (PwnKit) and tunnels.", "action": "Hash and preserve the file; isolate if not explained.", "basis": "Behaviour"}, "Executable scripts in temporary directories": {"tactic": "Context", "technique": "T1059", "why": "Listed for review.", "action": "Review the list.", "basis": "Context"}, "Deceptively named hidden path": {"tactic": "Defense evasion", "technique": "T1564.001", "why": "Names such as '...' or '. ' hide attacker folders from casual listing.", "action": "Inspect the contents.", "basis": "Behaviour"}, "Regular file inside /dev": {"tactic": "Defense evasion", "technique": "T1564.001", "why": "Rootkits hide files in /dev.", "action": "Inspect the file.", "basis": "Behaviour"}, "Unusual hidden directories": {"tactic": "Context", "technique": "T1564.001", "why": "Listed for review.", "action": "Review the list.", "basis": "Context"}, "System files changed with no package activity": {"tactic": "Defense evasion", "technique": "T1554", "why": "System binaries changed without any package activity, which suggests trojanised tools.", "action": "Verify with package checksums and reinstall from trusted media.", "basis": "Behaviour"}, "System files changed within window": {"tactic": "Context", "technique": "", "why": "Changes coincide with package updates.", "action": "Compare with package verification.", "basis": "Context"}, "New or changed files in /usr/local/bin or sbin": {"tactic": "Persistence", "technique": "T1036.005", "why": "Attackers drop tools and watchdog scripts in /usr/local/bin (for example a tunnel watchdog run from cron).", "action": "Confirm each file is expected.", "basis": "Behaviour"}, "Packaged binaries fail checksum verification": {"tactic": "Defense evasion", "technique": "T1554", "why": "Packaged binaries no longer match the vendor checksum; core tools (ssh, sudo, ps, libc, PAM) are trojanised by rootkits.", "action": "Rebuild the host from trusted media.", "basis": "Behaviour"}, "SUID/SGID binary in unusual location": {"tactic": "Privilege escalation", "technique": "T1548.001", "why": "A SUID binary outside system folders is a root backdoor.", "action": "Preserve and remove after evidence capture.", "basis": "Behaviour"}, "SUID/SGID binary changed within window": {"tactic": "Privilege escalation", "technique": "T1548.001", "why": "A SUID file changed during the window.", "action": "Verify against the package.", "basis": "Behaviour"}, "SUID set on shell, interpreter or GTFOBin": {"tactic": "Privilege escalation", "technique": "T1548.001", "why": "A SUID shell or interpreter gives any user root.", "action": "Remove the SUID bit after evidence capture.", "basis": "Behaviour"}, "Dangerous file capability on interpreter": {"tactic": "Privilege escalation", "technique": "T1548", "why": "Capabilities such as cap_setuid on an interpreter give root.", "action": "Remove the capability.", "basis": "Behaviour"}, "Immutable or append-only flag on key file": {"tactic": "Defense evasion", "technique": "T1222.002", "why": "Attackers set immutable flags so their persistence cannot be removed easily.", "action": "Review the file; clear the flag only after evidence capture.", "basis": "Behaviour"}, "Large recent archive or database dump": {"tactic": "Collection", "technique": "T1560 / T1074", "why": "Large recent archives and dumps in unusual places suggest data staged for theft (root config harvests and fleet archives in the reference intrusions).", "action": "Identify the contents and creator; check outbound transfer logs.", "basis": "Behaviour"}, "Executable staged in database data directory": {"tactic": "Execution", "technique": "T1105", "why": "Programs inside database data folders were used to stage the tunnel arsenal for many CPU types.", "action": "Preserve and hash; check database logs for command execution.", "basis": "Behaviour"}, "ELF program stored in configuration or web folder": {"tactic": "Defense evasion", "technique": "T1036.005", "why": "Compiled programs do not belong in /etc or web roots; implants were hidden as /etc/udev/udevd and /etc/maven/mavened.", "action": "Hash, preserve and isolate.", "basis": "Behaviour"}, "New script in shared or system temp folder": {"tactic": "Execution", "technique": "T1059", "why": "Scripts dropped into Windows\\Temp, ProgramData or Public were used for network sweeps and lateral movement.", "action": "Preserve and review the script.", "basis": "Behaviour"}, "New unsigned executable in user-writable folder": {"tactic": "Execution", "technique": "T1105", "why": "A new unsigned program in a user-writable folder, a common implant location.", "action": "Hash and check; isolate if unexplained.", "basis": "Behaviour"}, "Attack or remote-access tool file": {"tactic": "Execution", "technique": "T1588.002", "why": "A file named like an attack or remote access tool.", "action": "Confirm it is authorised.", "basis": "Behaviour"}, "New unsigned binary in System32": {"tactic": "Defense evasion", "technique": "T1036.005", "why": "New unsigned binaries in System32 are suspicious.", "action": "Verify the file.", "basis": "Behaviour"}, "Driver added within window": {"tactic": "Defense evasion", "technique": "T1014 / T1068", "why": "New drivers can be rootkits or vulnerable drivers used to kill security tools.", "action": "Verify the signer and purpose.", "basis": "Behaviour"}, "Large recent archive, dump or backup": {"tactic": "Collection", "technique": "T1560 / T1003", "why": "Large archives or memory dumps may be staged data or credential dumps.", "action": "Check the contents.", "basis": "Behaviour"}, "Credential dump or hive copy on disk": {"tactic": "Credential access", "technique": "T1003", "why": "Copies of lsass dumps, SAM/SYSTEM hives or NTDS.dit mean credentials were stolen.", "action": "Reset all affected credentials, including the krbtgt account if NTDS.dit was copied.", "basis": "Behaviour"}, "Dual-use or attack tool executed (Prefetch)": {"tactic": "Execution", "technique": "T1588.002", "why": "Prefetch shows the tool ran recently.", "action": "Investigate who ran it.", "basis": "Behaviour"}, "Suspicious commands in PowerShell history": {"tactic": "Execution", "technique": "T1059.001", "why": "PowerShell history contains attacker-style commands.", "action": "Review the history file.", "basis": "Behaviour"}, "Suspicious commands in shell history": {"tactic": "Execution", "technique": "T1059.004", "why": "Shell history contains attacker-style commands (downloads, tunnels, Tailscale enrolment, decompiling, relay tools).", "action": "Review the full history; it often lists attacker steps in order.", "basis": "Behaviour"}, "Suspicious sudo commands": {"tactic": "Execution", "technique": "T1548.003", "why": "sudo was used for attacker-style commands.", "action": "Review who ran them.", "basis": "Behaviour"}, "Account changes in logs": {"tactic": "Persistence", "technique": "T1136 / T1098", "why": "Accounts were created or changed during the window.", "action": "Confirm each change.", "basis": "Behaviour"}, "Web shell pattern": {"tactic": "Persistence", "technique": "T1505.003", "why": "The file contains code that runs operating system commands from web requests, or a known web shell family marker.", "action": "Preserve the file and access logs, find how it was uploaded, then remove all shells at once and patch the entry point.", "basis": "Behaviour"}, "Script file inside upload or media folder": {"tactic": "Persistence", "technique": "T1505.003", "why": "Executable scripts in upload folders are almost always web shells.", "action": "Preserve and remove after evidence capture.", "basis": "Behaviour"}, "Script file in upload or media folder": {"tactic": "Persistence", "technique": "T1505.003", "why": "Executable scripts in upload folders are almost always web shells.", "action": "Preserve and remove after evidence capture.", "basis": "Behaviour"}, "Code hidden in image file": {"tactic": "Defense evasion", "technique": "T1027.003", "why": "PHP or eval code inside an image file is a hidden web shell.", "action": "Preserve and remove after evidence capture.", "basis": "Behaviour"}, "Malicious .htaccess directive": {"tactic": "Persistence", "technique": "T1505.003", "why": ".htaccess rules that make images executable or prepend files are web shell loaders.", "action": "Preserve and clean.", "basis": "Behaviour"}, "Heavily obfuscated web script": {"tactic": "Defense evasion", "technique": "T1027", "why": "Very long encoded lines in web scripts are typical of obfuscated shells.", "action": "Review the file.", "basis": "Behaviour"}, "Web files changed within window": {"tactic": "Context", "technique": "T1505.003", "why": "Listed for review against deployments.", "action": "Compare with release records.", "basis": "Context"}, "Attack patterns in web access logs": {"tactic": "Initial access", "technique": "T1190", "why": "Requests match exploitation patterns; 2xx responses may mean success.", "action": "Review successful requests and the targeted files.", "basis": "Behaviour"}, "Rarely used scripts receiving successful POSTs": {"tactic": "Persistence", "technique": "T1505.003", "why": "Scripts that are almost never used yet receive successful POST requests are typical web shell traffic.", "action": "Inspect each listed script.", "basis": "Behaviour"}, "Web server account running shell or recon command": {"tactic": "Execution", "technique": "T1505.003 / T1059", "why": "The web server account running shells or recon commands means a web shell is being used now.", "action": "Capture the process tree and isolate.", "basis": "Behaviour"}, "Web server config changed within window": {"tactic": "Persistence", "technique": "T1505", "why": "Web server configuration changed during the window.", "action": "Compare with the previous version.", "basis": "Behaviour"}, "Apache module changed within window": {"tactic": "Persistence", "technique": "T1505.004", "why": "Malicious Apache modules intercept requests and act as backdoors.", "action": "Verify against the package.", "basis": "Behaviour"}, "Search-engine cloaking rule in web server config": {"tactic": "Impact", "technique": "T1491.002 / T1565", "why": "The web server serves different content to search crawlers, the signature of SEO spam injection. It damages the organisation's reputation and search ranking and shows the attacker had root.", "action": "Preserve the config, restore a clean version and reload; check all virtual hosts and other servers.", "basis": "Behaviour"}, "Crawler user-agent condition in web server config": {"tactic": "Context", "technique": "", "why": "Crawler-specific rules are sometimes legitimate.", "action": "Confirm intent.", "basis": "Context"}, "Web server config backup created within window": {"tactic": "Defense evasion", "technique": "T1505", "why": "Attackers back up configs before injecting rules (for example *.bak-<marker>-seo-*).", "action": "Diff the backup and live file.", "basis": "Behaviour"}, "Web server routes requests to unusual path": {"tactic": "Persistence", "technique": "T1505.003", "why": "Web config routing to /opt, /tmp or home folders can expose a hidden console.", "action": "Review the target files.", "basis": "Behaviour"}, "PHP script outside normal web roots": {"tactic": "Persistence", "technique": "T1505.003", "why": "PHP files outside the document root, reachable through custom routing, were used as a hidden root rescue console.", "action": "Inspect the file and the web config that references it.", "basis": "Behaviour"}, "Encoded server-side code hidden in web content file": {"tactic": "Persistence", "technique": "T1027 / T1505.003", "why": "A template or text file carries a Base64 web shell that a scheduled script restores.", "action": "Preserve, then remove together with the restoring script.", "basis": "Behaviour"}, "Web files with back-dated timestamps": {"tactic": "Defense evasion", "technique": "T1070.006", "why": "Script files whose change time is recent but whose modification time is old were probably back-dated to look original.", "action": "Inspect each listed file.", "basis": "Behaviour"}, "Server relaying C2 traffic for internal hosts": {"tactic": "Command and control", "technique": "T1090.002", "why": "Internal hosts post implant check-ins to this server, so it acts as a C2 redirector and the clients are infected.", "action": "Isolate this server and investigate every listed client.", "basis": "Behaviour"}, "Unusual IIS native module": {"tactic": "Persistence", "technique": "T1505.004", "why": "IIS native modules outside inetsrv or unsigned can capture requests and credentials.", "action": "Verify and remove if unknown.", "basis": "Behaviour"}, "IIS configuration changed within window": {"tactic": "Persistence", "technique": "T1505", "why": "IIS configuration changed during the window.", "action": "Review the change.", "basis": "Behaviour"}, "Web scripts created or changed within window": {"tactic": "Context", "technique": "T1505.003", "why": "Listed for review.", "action": "Compare with deployments.", "basis": "Context"}, "Web server process spawned shell (live web shell use)": {"tactic": "Execution", "technique": "T1505.003", "why": "w3wp, Java or PHP running cmd/PowerShell means a web shell is in use.", "action": "Capture and isolate.", "basis": "Behaviour"}, "GeoServer remote code execution attempts (CVE-2024-36401)": {"tactic": "Initial access", "technique": "T1190", "why": "Requests match the GeoServer OGC filter RCE (GetPropertyValue with valueReference=exec(...)), the initial access used in the reference intrusions.", "action": "Patch GeoServer, restrict /geoserver/wfs and /rest, and look for files and processes created at the request times.", "basis": "Behaviour"}, "GeoServer REST resource upload or download": {"tactic": "Exfiltration", "technique": "T1567 / T1105", "why": "The GeoServer REST resource store was used to upload or download files; attackers used it to exfiltrate /etc/shadow, keys and history files.", "action": "Inspect the data directory and rotate the GeoServer admin password.", "basis": "Behaviour"}, "Tomcat Manager deployment requests": {"tactic": "Initial access", "technique": "T1190 / T1078", "why": "Requests to deploy applications through Tomcat Manager; with weak credentials this deploys web shells.", "action": "Review deployed apps and remove Manager from production.", "basis": "Behaviour"}, "JSP or PHP web shell command parameters": {"tactic": "Execution", "technique": "T1505.003", "why": "Requests carry command parameters typical of web shells (act=exec, cmd=whoami).", "action": "Identify the target scripts and remove them after capture.", "basis": "Behaviour"}, "Out-of-band shell payload in request": {"tactic": "Exfiltration", "technique": "T1048 / T1059.004", "why": "Requests carry /dev/tcp or encoded shell payloads; command output was smuggled out over raw TCP.", "action": "Find the receiving host and investigate it.", "basis": "Behaviour"}, "Implant C2 URIs requested on this server": {"tactic": "Command and control", "technique": "T1071.001", "why": "Implant check-in URIs were requested on this server.", "action": "Investigate the source addresses.", "basis": "Behaviour"}, "Search-engine crawler test requests": {"tactic": "Context", "technique": "", "why": "Crawler user agents, sometimes used by attackers to test cloaking.", "action": "Review together with cloaking findings.", "basis": "Context"}, "Weak Tomcat Manager credentials": {"tactic": "Initial access", "technique": "T1078 / T1110.001", "why": "Tomcat Manager with a guessable password lets anyone deploy a JSP web shell. This was the initial access in one of the reference intrusions.", "action": "Change the password, remove Manager from production, and review deployed applications.", "basis": "Behaviour"}, "Tomcat Manager account enabled": {"tactic": "Exposure / posture", "technique": "T1078", "why": "Manager access on a production server is a high-value target.", "action": "Restrict to a management network or remove.", "basis": "Configuration"}, "Tomcat Manager application deployed": {"tactic": "Exposure / posture", "technique": "T1190", "why": "The Manager application is an attack surface on production.", "action": "Remove or restrict it.", "basis": "Configuration"}, "Web application deployed or changed within window": {"tactic": "Persistence", "technique": "T1505.003", "why": "A web application changed during the window; rogue WARs were deployed in the reference intrusion.", "action": "Confirm with release records.", "basis": "Behaviour"}, "Tomcat users file changed within window": {"tactic": "Persistence", "technique": "T1098", "why": "Tomcat user accounts changed during the window.", "action": "Review the change.", "basis": "Behaviour"}, "Tomcat deployments logged within window": {"tactic": "Context", "technique": "T1505.003", "why": "Deployments in the window.", "action": "Compare with release records.", "basis": "Context"}, "GeoServer vulnerable to CVE-2024-36401": {"tactic": "Exposure / posture", "technique": "T1190", "why": "This GeoServer version allows unauthenticated remote code execution and was the root cause of the reference Linux intrusion.", "action": "Upgrade immediately and review the host for compromise.", "basis": "Configuration"}, "GeoServer present": {"tactic": "Exposure / posture", "technique": "T1190", "why": "GeoServer admin and REST interfaces were abused even on patched versions using stolen admin credentials.", "action": "Rotate the admin password and restrict /geoserver/rest and /web.", "basis": "Configuration"}, "Suspicious file in GeoServer data directory": {"tactic": "Exfiltration", "technique": "T1567 / T1074", "why": "Scripts, password files or keys in the GeoServer data directory show it was used as a drop box.", "action": "Preserve the files and rotate exposed credentials.", "basis": "Behaviour"}, "Command execution or file access through the database": {"tactic": "Execution", "technique": "T1059 / T1505.001", "why": "Database logs show OS command execution or server file access (COPY FROM PROGRAM, lo_export, C functions).", "action": "Review the database account used, rotate its password and restrict superuser rights.", "basis": "Behaviour"}, "Tailscale mesh VPN on server": {"tactic": "Command and control", "technique": "T1133 / T1572", "why": "A mesh VPN gives a private path into the server that bypasses perimeter firewalls. The attacker enrolled compromised servers into their own tailnet and logged in as root through it.", "action": "Confirm the tailnet belongs to the organisation; if not, preserve state files, remove the node and rotate credentials.", "basis": "Behaviour"}, "Tailscale file transfers received": {"tactic": "Command and control", "technique": "T1105", "why": "Taildrop folders show files were pushed to this host over Tailscale; folder names reveal the sending identities.", "action": "Preserve the folder and identify the identities.", "basis": "Behaviour"}, "Tailscale enrolled with auth key from command line": {"tactic": "Command and control", "technique": "T1133", "why": "'tailscale up --authkey' in history or logs shows non-interactive enrolment, typical of an attacker using a pre-generated key.", "action": "Compare the key prefix with the IOC list and revoke the node.", "basis": "Behaviour"}, "VPN or tunnel interface present": {"tactic": "Command and control", "technique": "T1572", "why": "A VPN or tunnel interface exists.", "action": "Confirm it is approved.", "basis": "Behaviour"}, "Tunnelling or overlay software running": {"tactic": "Command and control", "technique": "T1572", "why": "Tunnelling or overlay software is running.", "action": "Confirm it is approved.", "basis": "Behaviour"}, "Web server instance started from temporary folder": {"tactic": "Command and control", "technique": "T1090", "why": "A private nginx started from /tmp acted as a hidden reverse proxy in the reference intrusion.", "action": "Capture its config and binary, then isolate.", "basis": "Behaviour"}, "Mesh VPN or tunnel service on host": {"tactic": "Command and control", "technique": "T1133 / T1572", "why": "A mesh VPN or tunnel service on a server can give the attacker a private way in.", "action": "Confirm it is organisational; otherwise remove after evidence capture.", "basis": "Behaviour"}, "Connection over overlay VPN (100.64.0.0/10) address": {"tactic": "Command and control", "technique": "T1572", "why": "A connection uses a CGNAT/mesh VPN address.", "action": "Identify the VPN and its owner.", "basis": "Behaviour"}, "Tunnel implant output log in staging folder": {"tactic": "Command and control", "technique": "T1572", "why": "Output logs from a tunnel implant (Tailscale, SOCKS5, SSH, connection errors) sit in a staging folder.", "action": "Preserve the logs; they show C2 attempts and timing.", "basis": "Behaviour"}, "AI coding agent running on server": {"tactic": "Execution", "technique": "T1059", "why": "An AI coding agent is running on the server. In one reference intrusion the operator ran an AI agent as root to inventory web shells, decompile application classes and extract database and payment API secrets. On servers this is rarely legitimate.", "action": "Preserve the session transcripts and the signed-in account details; confirm with the server owner whether it is approved; report misuse to the AI provider.", "basis": "Behaviour"}, "AI coding agent running on host": {"tactic": "Execution", "technique": "T1059", "why": "An AI coding agent is running. On servers this is rarely legitimate and has been used by intruders to speed up post-exploitation.", "action": "Confirm with the owner; preserve session transcripts.", "basis": "Behaviour"}, "AI coding agent profile on server": {"tactic": "Execution", "technique": "T1059", "why": "An AI coding agent has been used on this server. Its session transcripts record every command and file it handled, which is valuable evidence if it was used by an intruder.", "action": "Review the copied transcripts; confirm the signed-in account is a known administrator; report misuse to the AI provider.", "basis": "Behaviour"}, "AI coding agent profile on host": {"tactic": "Execution", "technique": "T1059", "why": "An AI coding agent has been used on this host. On servers, confirm it was an administrator, not an intruder.", "action": "Review transcripts and the signed-in account.", "basis": "Behaviour"}, "pkexec vulnerable to PwnKit (CVE-2021-4034)": {"tactic": "Privilege escalation", "technique": "T1068", "why": "Any local user, including a web shell, can become root through PwnKit; it was used in a reference intrusion.", "action": "Patch polkit or remove the SUID bit from pkexec.", "basis": "Configuration"}, "PwnKit exploitation artefact": {"tactic": "Privilege escalation", "technique": "T1068", "why": "Files used by PwnKit exploits (GCONV_PATH directories, pwnkit libraries) were found.", "action": "Assume root compromise; preserve and rebuild.", "basis": "Behaviour"}, "PwnKit exploitation attempt in logs": {"tactic": "Privilege escalation", "technique": "T1068", "why": "Log messages typical of PwnKit exploitation.", "action": "Assume root compromise.", "basis": "Behaviour"}, "SQL Server brute force or password spraying": {"tactic": "Credential access", "technique": "T1110", "why": "Many failed SQL logins for sa or administrator accounts came from one source; this preceded xp_cmdshell abuse in the reference intrusion.", "action": "Block the source, check for a following successful login, disable sa.", "basis": "Behaviour"}, "SQL Server command execution feature enabled": {"tactic": "Execution", "technique": "T1505.001 / T1059.003", "why": "xp_cmdshell, OLE Automation or CLR was switched on; attackers enable these to run OS commands through SQL Server.", "action": "Disable the option, review SQL logins and audit logs around the change.", "basis": "Behaviour"}, "SQL Server OS command execution currently enabled": {"tactic": "Execution", "technique": "T1505.001", "why": "xp_cmdshell or similar is enabled now, so anyone with sysadmin rights can run OS commands.", "action": "Disable it unless formally required.", "basis": "Behaviour"}, "SQL sysadmin login created or changed within window": {"tactic": "Persistence", "technique": "T1136 / T1098", "why": "A sysadmin SQL login was created or changed during the window.", "action": "Confirm with the DBA team.", "basis": "Behaviour"}, "SQL sa login enabled": {"tactic": "Exposure / posture", "technique": "T1110", "why": "The sa login is the main brute force target.", "action": "Disable or rename sa.", "basis": "Configuration"}, "SQL Agent job runs OS commands": {"tactic": "Persistence", "technique": "T1053", "why": "SQL Agent jobs with CmdExec or PowerShell steps can run attacker commands on a schedule.", "action": "Review the job steps.", "basis": "Behaviour"}, "Impacket or PsExec style remote execution service": {"tactic": "Lateral movement", "technique": "T1021.002 / T1569.002", "why": "The service command matches Impacket smbexec/wmiexec or PsExec. The attacker used valid admin credentials over SMB to run commands as SYSTEM.", "action": "Identify the source host and account from the 4624/4697 events, reset that account, and check the source host.", "basis": "Behaviour"}, "Impacket command output file on disk": {"tactic": "Lateral movement", "technique": "T1021.002", "why": "Impacket writes command output to C:\\__output or ADMIN$ files.", "action": "Preserve the file and find the source of the remote execution.", "basis": "Behaviour"}, "LLMNR enabled": {"tactic": "Exposure / posture", "technique": "T1557.001", "why": "LLMNR lets Responder capture NTLM hashes on the local network; the attacker ran Responder and ntlmrelayx against Windows servers.", "action": "Disable LLMNR by Group Policy.", "basis": "Configuration"}, "NetBIOS over TCP/IP enabled": {"tactic": "Exposure / posture", "technique": "T1557.001", "why": "NBT-NS can be poisoned to capture credentials.", "action": "Disable NetBIOS over TCP/IP where not needed.", "basis": "Configuration"}, "SMB signing not required": {"tactic": "Exposure / posture", "technique": "T1557.001", "why": "Without required SMB signing, captured authentication can be relayed to this server.", "action": "Require SMB signing.", "basis": "Configuration"}, "WPAD auto-proxy service running on server": {"tactic": "Exposure / posture", "technique": "T1557", "why": "WPAD lookups can be poisoned.", "action": "Disable WPAD where not needed.", "basis": "Configuration"}, "WDigest cleartext credential caching enabled": {"tactic": "Credential access", "technique": "T1003.001", "why": "Attackers enable WDigest so passwords are kept in clear text in memory.", "action": "Set UseLogonCredential to 0 and reset passwords of users who logged on since.", "basis": "Behaviour"}, "RDP Restricted Admin enabled": {"tactic": "Exposure / posture", "technique": "T1550.002", "why": "Restricted Admin allows pass-the-hash over RDP.", "action": "Disable unless required.", "basis": "Configuration"}, "LSA protection (RunAsPPL) not enabled": {"tactic": "Exposure / posture", "technique": "T1003.001", "why": "Without LSA protection, credential dumping from lsass is easier.", "action": "Enable RunAsPPL.", "basis": "Configuration"}, "Kernel tainted by out-of-tree or unsigned module": {"tactic": "Defense evasion", "technique": "T1014", "why": "An unsigned or out-of-tree module is loaded; rootkits load this way, as do some vendor drivers.", "action": "Identify the module.", "basis": "Behaviour"}, "Kernel taint flag set": {"tactic": "Context", "technique": "", "why": "The kernel taint flag is set.", "action": "Review.", "basis": "Context"}, "Loaded module with no file on disk": {"tactic": "Defense evasion", "technique": "T1014", "why": "A loaded kernel module with no file is a strong rootkit sign.", "action": "Take a memory image and rebuild the host.", "basis": "Behaviour"}, "Kernel module file changed within window": {"tactic": "Defense evasion", "technique": "T1547.006", "why": "A kernel module file changed during the window.", "action": "Verify against the package.", "basis": "Behaviour"}, "Known rootkit module name loaded": {"tactic": "Defense evasion", "technique": "T1014", "why": "A loaded module has a known rootkit name.", "action": "Take a memory image and rebuild.", "basis": "Behaviour"}, "Crypto-miner configuration": {"tactic": "Impact", "technique": "T1496", "why": "Miner configuration files were found.", "action": "Remove after evidence capture and look for the entry point.", "basis": "Behaviour"}, "File hidden in system temp socket folder": {"tactic": "Defense evasion", "technique": "T1564.001", "why": "Files hidden in X11 or ICE socket folders are a common malware location.", "action": "Inspect the file.", "basis": "Behaviour"}, "YARA match:*": {"tactic": "Execution", "technique": "T1587.001", "why": "A YARA rule matched the file.", "action": "Review the rule and the file.", "basis": "Behaviour"}, "Container with host-level access": {"tactic": "Privilege escalation", "technique": "T1611", "why": "A privileged container or one with host mounts can take over the host.", "action": "Confirm it is required.", "basis": "Behaviour"}, "Container from suspicious image": {"tactic": "Execution", "technique": "T1610", "why": "A container image name matches attack or mining tools.", "action": "Inspect the container.", "basis": "Behaviour"}, "Defender detection": {"tactic": "Execution", "technique": "T1204", "why": "Microsoft Defender detected malware.", "action": "Review the detection and whether it was cleaned; look for related files.", "basis": "Behaviour"}, "Defender protection disabled": {"tactic": "Defense evasion", "technique": "T1562.001", "why": "Defender protection was switched off.", "action": "Re-enable and find who disabled it.", "basis": "Behaviour"}, "Defender configuration weakened": {"tactic": "Defense evasion", "technique": "T1562.001", "why": "Exclusions or disabled features weaken Defender; attackers exclude their staging folders.", "action": "Review and remove unexpected exclusions.", "basis": "Behaviour"}, "Defender real-time protection off": {"tactic": "Defense evasion", "technique": "T1562.001", "why": "Real-time protection is off.", "action": "Re-enable it.", "basis": "Behaviour"}, "Broad or risky Defender exclusion": {"tactic": "Defense evasion", "technique": "T1562.001", "why": "Exclusions for temp folders, whole drives or script hosts hide malware from scanning.", "action": "Remove the exclusion.", "basis": "Behaviour"}, "Defender antivirus disabled": {"tactic": "Defense evasion", "technique": "T1562.001", "why": "Defender antivirus is disabled; this may be expected if another AV is used.", "action": "Confirm another AV is active.", "basis": "Configuration"}, "Defender signatures out of date": {"tactic": "Exposure / posture", "technique": "", "why": "Old signatures miss recent malware.", "action": "Update signatures.", "basis": "Configuration"}, "Defender tamper protection off": {"tactic": "Exposure / posture", "technique": "T1562.001", "why": "Without tamper protection, malware can switch Defender off.", "action": "Enable tamper protection.", "basis": "Configuration"}, "Security agent service not running": {"tactic": "Defense evasion", "technique": "T1562.001", "why": "A security agent is stopped; attackers stop EDR before acting.", "action": "Restart it and investigate.", "basis": "Behaviour"}, "Sysmon not installed": {"tactic": "Exposure / posture", "technique": "", "why": "Without Sysmon or EDR, process and network history is limited.", "action": "Deploy Sysmon or an EDR.", "basis": "Configuration"}, "PowerShell script block logging not enforced by policy": {"tactic": "Exposure / posture", "technique": "", "why": "Script block logging records PowerShell code, which recovered the attacker's sweep script in a reference case.", "action": "Enable it by Group Policy.", "basis": "Configuration"}, "SMBv1 server enabled": {"tactic": "Exposure / posture", "technique": "T1210", "why": "SMBv1 is outdated and exploitable.", "action": "Disable SMBv1.", "basis": "Configuration"}, "SELinux not enforcing": {"tactic": "Exposure / posture", "technique": "", "why": "SELinux is not enforcing.", "action": "Enable enforcing mode where supported.", "basis": "Configuration"}, "Remote access or dual-use tool installed": {"tactic": "Command and control", "technique": "T1219", "why": "Remote access tools are used by attackers for persistence.", "action": "Confirm it is approved.", "basis": "Behaviour"}, "Software installed within window": {"tactic": "Context", "technique": "", "why": "Software installed during the window.", "action": "Confirm with change records.", "basis": "Context"}, "Suspicious PowerShell script blocks": {"tactic": "Execution", "technique": "T1059.001", "why": "Logged PowerShell code matches attacker techniques; in the reference case it recovered a Base64-dropped network sweep script.", "action": "Review the blocks in the evidence file.", "basis": "Behaviour"}, "Suspicious process creation (4688)": {"tactic": "Execution", "technique": "T1059", "why": "Process creation events show attacker-style commands.", "action": "Review the events.", "basis": "Behaviour"}, "Suspicious process (Sysmon)": {"tactic": "Execution", "technique": "T1059", "why": "Sysmon recorded attacker-style processes.", "action": "Review the events.", "basis": "Behaviour"}, "Process holding AI provider credentials": {"tactic": "Execution", "technique": "T1059 / T1588.007", "why": "A running process has AI provider keys or endpoints in its environment. On a compromised server this is how an operator runs an AI agent or AI-driven framework from the host.", "action": "Identify the program and its owner; if not approved, capture memory and the binary, then revoke the key with the provider.", "basis": "Behaviour"}, "AI provider API key stored on server": {"tactic": "Command and control", "technique": "T1588.007 / T1552.001", "why": "An AI provider API key is stored on the server. Where it sits in attacker working folders, it identifies the account the operator used and can be reported for suspension.", "action": "Record the masked key and file, report the key to the provider for revocation, and remove it after evidence capture.", "basis": "Behaviour"}, "AI provider credentials in environment variables": {"tactic": "Execution", "technique": "T1588.007", "why": "AI provider keys are set in persistent environment variables, so agents can run unattended on this host.", "action": "Confirm the owner and purpose; remove and revoke if not approved.", "basis": "Behaviour"}, "Offensive MCP server configured for AI agent": {"tactic": "Execution", "technique": "T1059 / T1588.002", "why": "An AI agent is connected through MCP to offensive tooling (for example HexStrike, Kali, Metasploit, sqlmap, shell servers). This lets the model run scans and exploits by itself at machine speed.", "action": "Preserve the configuration and the agent transcripts; treat the host as an attack platform and isolate it.", "basis": "Behaviour"}, "AI agent configured to run without approval": {"tactic": "Execution", "technique": "T1059", "why": "The agent's permission prompts are disabled (bypassPermissions, --dangerously-skip-permissions, never-approve), so it can run any command without a human confirming it.", "action": "Preserve the settings file; remove the setting after evidence capture.", "basis": "Behaviour"}, "Offensive AI framework present": {"tactic": "Execution", "technique": "T1588.002", "why": "An AI-driven offensive framework (HexStrike AI, PentAGI, PentestGPT, CAI, Villager or offensive MCP servers) is installed. Attackers use these to automate reconnaissance, exploitation and lateral movement.", "action": "Preserve the folder and its logs, establish who installed it and when, and isolate the host if it was not an authorised test.", "basis": "Behaviour"}, "Offensive AI framework running": {"tactic": "Execution", "technique": "T1588.002", "why": "An AI-driven offensive framework is running now.", "action": "Capture memory and the process tree, then isolate the host.", "basis": "Behaviour"}, "Local AI model runtime on server": {"tactic": "Execution", "technique": "T1588.007", "why": "A local model runtime (Ollama, llama.cpp, vLLM and similar) is running on a server. Attackers run local models to avoid provider monitoring and account bans.", "action": "Confirm it is an approved workload.", "basis": "Behaviour"}, "Local AI model API listening": {"tactic": "Execution", "technique": "T1588.007", "why": "A local AI model API is listening on this host.", "action": "Confirm it is approved and not exposed.", "basis": "Behaviour"}, "AI agent run unattended or with approvals disabled": {"tactic": "Execution", "technique": "T1059", "why": "Shell history, scheduled tasks or processes show an AI agent run in non-interactive mode or with safety prompts switched off. This is how operators let an agent work through a target on its own.", "action": "Review the commands and transcripts; preserve them as evidence.", "basis": "Behaviour"}, "AI agent session worked inside server or web folders": {"tactic": "Execution", "technique": "T1059 / T1505.003", "why": "An AI agent session ran inside web roots, application servers or system folders, the pattern seen when an operator used an agent to inventory web shells and extract secrets.", "action": "Read the transcript to see exactly which files and secrets it touched; rotate those secrets.", "basis": "Behaviour"}, "Server contacted AI provider services": {"tactic": "Command and control", "technique": "T1071.001", "why": "The server reached AI provider APIs. Unless an approved application does this, it suggests an agent or AI framework was run from the host.", "action": "Identify the process and user that made the calls.", "basis": "Behaviour"}, "Operator proof, marker or loot files": {"tactic": "Collection", "technique": "T1074.001", "why": "Files named as proof, markers, probes or loot record each step of an intrusion. Automated and AI-driven operators commonly write them to verify success.", "action": "Preserve them; their timestamps give a precise timeline of the attacker's steps.", "basis": "Behaviour"}, "Vulnerable software: *": {"tactic": "Exposure / posture", "technique": "T1190 / T1068", "why": "The installed version or configuration matches a known exploited weakness. On its own this is exposure, not proof of attack; the correlated assessment section shows whether exploitation attempts or follow-on activity were also found.", "action": "Patch or mitigate as a priority; if exploitation attempts are also reported, investigate the host as compromised before patching removes evidence.", "basis": "Configuration"}, "Exploitation attempts: *": {"tactic": "Initial access", "technique": "T1190 / T1068", "why": "Logs or artefacts show attempts to exploit this specific weakness. Responses with 2xx or 5xx status, or follow-on persistence, suggest the attempt worked.", "action": "Review the matching requests and their times, compare with file creation and process activity at the same time, and block the sources.", "basis": "Behaviour"}, "ARTEX console or recording proxy port listening": {"tactic": "Command and control", "technique": "T1588.002 / T1090", "why": "Ports 8787 and 8788 are the defaults for the ARTEX agentic attack framework's console and traffic-recording proxy. A listener here suggests the host is being used to run AI-driven attacks.", "action": "Identify the process, preserve its database and logs, and isolate the host.", "basis": "Behaviour"}, "Offensive AI framework container": {"tactic": "Execution", "technique": "T1610 / T1588.002", "why": "A container runs an AI-driven offensive framework. Some public ARTEX images were themselves backdoored.", "action": "Preserve the container (docker export) and its volumes, then isolate the host.", "basis": "Behaviour"}, "Attack tool user agent in web logs": {"tactic": "Reconnaissance", "technique": "T1595.002", "why": "Requests carry the user agent of a scanner or attack tool that agentic frameworks drive (nuclei, ffuf, sqlmap, dalfox, katana, artex-enrich).", "action": "Review what the source requested and whether any request succeeded; block the source.", "basis": "Behaviour"}, "Machine-speed request bursts in web logs": {"tactic": "Reconnaissance", "technique": "T1595 / T1190", "why": "Hundreds of requests or errors per minute from one source is the pace of automated and AI-driven tooling. Agentic frameworks are fast and noisy, which makes this a useful early signal.", "action": "Correlate the burst window with exploitation attempts and file changes; rate-limit or block the source.", "basis": "Behaviour"}, "Hidden executable file": {"tactic": "Persistence", "technique": "T1564.001", "why": "An executable or script with a hidden name or attribute sits in a system, staging or web folder.", "action": "Hash and inspect the file; find what launches it.", "basis": "Behaviour"}, "Package manager hook runs custom command": {"tactic": "Persistence", "technique": "T1546", "why": "An apt hook runs a custom command on every package operation, a quiet persistence method.", "action": "Review and remove after evidence capture.", "basis": "Behaviour"}, "Package manager plugin changed within window": {"tactic": "Persistence", "technique": "T1546", "why": "A yum/dnf plugin changed during the window.", "action": "Review the change.", "basis": "Behaviour"}, "Custom systemd generator": {"tactic": "Persistence", "technique": "T1543.002", "why": "Systemd generators run at every boot before normal services, and are rarely checked.", "action": "Inspect the generator.", "basis": "Behaviour"}, "Library injection configured system-wide": {"tactic": "Defense evasion", "technique": "T1574.006", "why": "LD_AUDIT or LD_PRELOAD set system-wide injects code into every process.", "action": "Capture the library and investigate.", "basis": "Behaviour"}, "inetd/xinetd service spawns a shell": {"tactic": "Persistence", "technique": "T1543", "why": "An inetd service hands a shell to anyone connecting to its port.", "action": "Disable after evidence capture.", "basis": "Behaviour"}, "Shell function overrides a system command": {"tactic": "Defense evasion", "technique": "T1574 / T1056", "why": "A shell function replaces sudo, ssh, ls or ps to capture passwords or hide attacker files and processes.", "action": "Remove after evidence capture and treat typed passwords as stolen.", "basis": "Behaviour"}, "Process holding a raw packet socket": {"tactic": "Command and control", "technique": "T1205.002", "why": "A process outside the usual networking tools holds a raw packet socket. Passive backdoors (BPFDoor) wait for a magic packet instead of opening a port, so port scans miss them.", "action": "Capture the process memory and binary; isolate the host.", "basis": "Behaviour"}, "BPF programs loaded": {"tactic": "Defense evasion", "technique": "T1014", "why": "eBPF programs can be used by rootkits and passive backdoors, as well as by legitimate monitoring tools.", "action": "Confirm each program belongs to known software.", "basis": "Behaviour"}, "Hidden alternate data stream": {"tactic": "Defense evasion", "technique": "T1564.004", "why": "Data is hidden in an NTFS alternate data stream behind an innocent file, a known way to store payloads.", "action": "Extract the stream (Get-Content -Stream) and analyse it.", "basis": "Behaviour"}, "Fileless payload stored in registry": {"tactic": "Defense evasion", "technique": "T1027.011 / T1112", "why": "A large encoded script or PE file is stored in a registry value, a fileless persistence technique that file scanners miss.", "action": "Export the value as evidence, find what reads it (tasks, Run keys, WMI), then remove it.", "basis": "Behaviour"}, "IIS handler mapped to unusual binary": {"tactic": "Persistence", "technique": "T1505.004", "why": "An IIS handler points to a binary outside Windows or known products, which can be a request-handling backdoor.", "action": "Verify the binary and remove if unknown.", "basis": "Behaviour"}, "Scheduled task loads payload from registry or hidden stream": {"tactic": "Persistence", "technique": "T1053.005 / T1027.011", "why": "A task reads code from the registry or a hidden stream and runs it, a fileless persistence pattern.", "action": "Export the task and the payload source.", "basis": "Behaviour"}, "Not run as root": {"tactic": "Context", "technique": "", "why": "Checks were limited by permissions.", "action": "Re-run as root.", "basis": "Context"}, "Not run as administrator": {"tactic": "Context", "technique": "", "why": "Checks were limited by permissions.", "action": "Re-run elevated.", "basis": "Context"}, "Known attacker account name": {"tactic": "Persistence", "technique": "T1136.001 / T1078.003", "why": "An account on this host has a name the attacker created on other compromised servers. A rogue account with UID 0 is a second root login that survives password resets of the real root account.", "action": "Record the account (passwd and shadow lines, home folder, keys, last logons), then lock it with an expiry and nologin shell rather than deleting it, so evidence stays. Assume every credential used on or stored on this host is compromised: reset passwords, keys and tokens from a clean machine.", "basis": "Behaviour"}, "Accounts created seconds apart": {"tactic": "Persistence", "technique": "T1136", "why": "Several accounts were created within a minute or two of each other. The FBI describes this as a mark of AI-driven intrusions: an agent creates accounts at a pace and with a naming regularity that people do not.", "action": "Confirm with the system owner whether any of these accounts were requested. Lock unrequested accounts, check what each did, and search other hosts for the same names.", "basis": "Behaviour"}, "Password spraying followed by a successful logon": {"tactic": "Credential access", "technique": "T1110.003 / T1078", "why": "One source tried many different accounts and then logged in. Spraying followed straight away by use of the credential is typical of automated and agentic operators, which test every credential they find at once.", "action": "Reset the account that succeeded from a clean machine, review the session it opened, and block the source. Check other hosts for logons from the same source.", "basis": "Behaviour"}, "Password spraying": {"tactic": "Credential access", "technique": "T1110.003", "why": "One source tried many different account names. This is password spraying, usually automated.", "action": "Block the source, enforce lockout or rate limits, and check whether any of the tried accounts logged in elsewhere.", "basis": "Behaviour"}, "One source logged in to many accounts": {"tactic": "Lateral movement", "technique": "T1078", "why": "A single address logged in successfully as several accounts. Operators who harvest credentials on one host replay them quickly against the next.", "action": "Confirm whether the address is an approved jump host or automation server. If not, reset the accounts and examine the source host.", "basis": "Behaviour"}, "Machine-speed command or logon bursts": {"tactic": "Execution", "technique": "T1059", "why": "Twenty or more privileged commands or logons in one minute is faster than a person types. It points to a script or an AI agent driving the session.", "action": "Read the commands in the burst window, identify the session and the source, and treat the account used as compromised.", "basis": "Behaviour"}, "Machine-speed logon bursts": {"tactic": "Execution", "technique": "T1078", "why": "Twenty or more logons in one minute from one source point to a script or an AI agent.", "action": "Identify the source and the accounts used, and treat them as compromised if the source is not an approved system.", "basis": "Behaviour"}, "Remote logins to many hosts from this server": {"tactic": "Lateral movement", "technique": "T1021.004", "why": "Shell history, cron or running commands show SSH or copy sessions to many different hosts. This is how the campaign spreads from server to server.", "action": "List the target hosts from the evidence file, assess each of them, and block server-to-server SSH that is not needed.", "basis": "Behaviour"}, "Open admin sessions to many hosts": {"tactic": "Lateral movement", "technique": "T1021", "why": "This host holds open admin protocol sessions (SSH, SMB, RDP, WinRM, Proxmox) to many hosts at once, which is unusual for anything but a management server.", "action": "Confirm the host's role. If it is not a management server, isolate it and assess every target listed.", "basis": "Behaviour"}, "Rogue proxy port 19443 listening": {"tactic": "Command and control", "technique": "T1090", "why": "A process listens on port 19443, which this campaign uses for its proxies.", "action": "Record the process, its binary and connections, then isolate the host. Block port 19443 between segments.", "basis": "Behaviour"}, "Connection to a port 19443 proxy": {"tactic": "Command and control", "technique": "T1090", "why": "The host is connected to a port 19443 proxy used by this campaign.", "action": "Identify the process and the remote host, and assess the remote host as compromised.", "basis": "Behaviour"}, "Live sessions with overlay VPN (100.64.0.0/10) peers": {"tactic": "Command and control", "technique": "T1572 / T1133", "why": "Established sessions use mesh VPN addresses (Tailscale and similar use 100.64.0.0/10). The attacker enrols servers in its own tailnet to reach them without passing the firewall.", "action": "Identify the overlay software and its tailnet, remove unapproved enrolments after evidence capture, and block Tailscale control servers if the organisation does not use it.", "basis": "Behaviour"}, "Host holds an overlay VPN address": {"tactic": "Command and control", "technique": "T1133", "why": "An interface has a 100.64.0.0/10 address, so the host is in a mesh VPN.", "action": "Confirm the mesh is an approved organisational one; otherwise treat it as attacker access.", "basis": "Behaviour"}, "Hidden .cache executable": {"tactic": "Defense evasion", "technique": "T1564.001", "why": "A hidden file named .cache.* is executable. Implants in this campaign are staged under such names to look like cache files.", "action": "Hash the file and compare with the IOC list; isolate the host from the network while keeping it powered on, preserve evidence, then hunt for the same indicator on every other host.", "basis": "Behaviour"}, "Cloud instance metadata queried from a shell or job": {"tactic": "Credential access", "technique": "T1552.005", "why": "Commands reached the cloud metadata service, which hands out the instance's credentials. Agentic operators query it straight after landing on a cloud host.", "action": "Rotate the instance role credentials, review cloud audit logs (CloudTrail, Azure Activity, GCP Audit) for use of them, and require IMDSv2 or the equivalent.", "basis": "Behaviour"}, "Secret store or cloud identity commands run": {"tactic": "Credential access", "technique": "T1555 / T1552", "why": "Commands read secret stores or cloud identities. In the Barracuda intrusion the operator went from one exposed key to secret stores in many cloud accounts within hours.", "action": "Rotate every secret the commands could reach and review the secret store's audit log for the same period.", "basis": "Behaviour"}, "Kubernetes service-account token or cluster-admin abuse": {"tactic": "Privilege escalation", "technique": "T1528 / T1098", "why": "Commands read Kubernetes service-account tokens or created bindings, tokens or privileged workloads. A service-account token with broad rights gives control of the cluster.", "action": "Rotate service-account tokens, review RBAC bindings and audit logs, and remove workloads and bindings nobody can account for.", "basis": "Behaviour"}, "Kubernetes object created during the window": {"tactic": "Persistence", "technique": "T1098 / T1610", "why": "A cluster-admin binding, DaemonSet, CronJob or admission webhook was created during the window. The Barracuda operator left a Kubernetes backdoor of this kind.", "action": "Check each object against change records; delete unrecognised ones after exporting their YAML as evidence.", "basis": "Behaviour"}, "Kubernetes static pod manifest changed": {"tactic": "Persistence", "technique": "T1610", "why": "A static pod manifest changed. Static pods run on the node outside the API server's control.", "action": "Compare the manifest with the cluster build and restore it if it was not an approved change.", "basis": "Behaviour"}, "Search for cryptocurrency wallets or seed phrases": {"tactic": "Collection", "technique": "T1005 / T1552.001", "why": "Commands searched for wallet keystores, seed phrases or extended private keys. Recent ARTEX-linked intrusions hunted for these on servers.", "action": "Move any wallet material off the host and to new keys, and treat the host as compromised.", "basis": "Behaviour"}, "Data sent to a throwaway web endpoint": {"tactic": "Exfiltration", "technique": "T1567", "why": "Commands sent data to request-capture or tunnel services such as webhook.site. The FBI reports ARTEX operators posting command output to rotating webhook.site addresses.", "action": "Block these services at the proxy, work out what data was sent from the command lines, and treat the host as compromised.", "basis": "Behaviour"}, "LLM API called from a shell, job or process": {"tactic": "Command and control", "technique": "T1071.001", "why": "A shell, job or process called an LLM API directly. Agentic frameworks call DeepSeek, GLM, Grok and other models to plan each step; a server doing this outside an approved application is likely running the agent.", "action": "Identify the process and its working folder, preserve its files and logs, and report the API account to the provider.", "basis": "Behaviour"}, "LLM API called from a shell or job": {"tactic": "Command and control", "technique": "T1071.001", "why": "A shell or job called an LLM API directly, which an agent planning from this host would do.", "action": "Preserve the history and the files it touched, and report the API account to the provider.", "basis": "Behaviour"}, "Cloud or cluster credential file": {"tactic": "Credential access", "technique": "T1552.001", "why": "Cloud or cluster credentials are stored on this host. Anyone who controls the host can use them; an exposed cloud key was the entry point into Barracuda's cloud estate.", "action": "Rotate the credentials from a clean machine and review cloud audit logs for their use during the window.", "basis": "Configuration"}, "Cloud access key exposed in web content": {"tactic": "Initial access", "technique": "T1552.001", "why": "A cloud access key or service-account credential sits under the web root where anyone may fetch it. This is the kind of exposure that opened the Barracuda intrusion.", "action": "Remove the file from the web root, rotate the key at once, and review cloud audit logs for its use.", "basis": "Behaviour"}, "Network summary": {"tactic": "Discovery", "technique": "", "why": "A one-page view of listeners, remote peers, scanning, overlay sessions, campaign ports and attacker addresses at collection time.", "action": "Read it alongside the findings; unexpected listeners and peers are worth a second look.", "basis": "Context"}}, "categories": {"_default": {"tactic": "Context", "technique": "", "why": "This item is listed for analyst review.", "action": "Review against change records.", "basis": "Context"}, "IOC": {"tactic": "Execution", "technique": "T1036 / T1105", "why": "The path matches naming used by the same attacker (campaign marker, implant, staging folder or tool name). Names can collide by chance, so confirm with the file content or hash, but these names were chosen by the operator and are rarely found on clean systems.", "action": "Hash the file and compare with the IOC list, check its timestamps against the timeline, and isolate the host from the network while keeping it powered on, preserve evidence, then hunt for the same indicator on every other host.", "basis": "IOC match"}, "Accounts": {"tactic": "Persistence", "technique": "T1098", "why": "Account changes or settings that can give an attacker access.", "action": "Confirm with the owner.", "basis": "Behaviour"}, "Logons": {"tactic": "Initial access", "technique": "T1078", "why": "Logon activity worth review.", "action": "Confirm with the user.", "basis": "Behaviour"}, "Logs": {"tactic": "Defense evasion", "technique": "T1070", "why": "Logging is reduced or tampered.", "action": "Restore logging.", "basis": "Behaviour"}, "Processes": {"tactic": "Execution", "technique": "T1059", "why": "Process behaviour worth review.", "action": "Investigate the process.", "basis": "Behaviour"}, "Network": {"tactic": "Command and control", "technique": "T1071", "why": "Network activity worth review.", "action": "Investigate the connection.", "basis": "Behaviour"}, "Persistence": {"tactic": "Persistence", "technique": "T1547", "why": "A mechanism that can restart attacker code.", "action": "Review and remove after evidence capture.", "basis": "Behaviour"}, "Files": {"tactic": "Execution", "technique": "T1105", "why": "File system item worth review.", "action": "Inspect the file.", "basis": "Behaviour"}, "Web": {"tactic": "Persistence", "technique": "T1505.003", "why": "Web server item worth review.", "action": "Inspect the file or request.", "basis": "Behaviour"}, "Malware": {"tactic": "Execution", "technique": "T1204", "why": "Malware indicator.", "action": "Investigate.", "basis": "Behaviour"}, "Kernel": {"tactic": "Defense evasion", "technique": "T1014", "why": "Kernel-level item worth review.", "action": "Investigate.", "basis": "Behaviour"}, "Containers": {"tactic": "Execution", "technique": "T1610", "why": "Container item worth review.", "action": "Investigate.", "basis": "Behaviour"}, "Users": {"tactic": "Execution", "technique": "T1059", "why": "User activity worth review.", "action": "Review.", "basis": "Behaviour"}, "Posture": {"tactic": "Exposure / posture", "technique": "", "why": "A configuration weakness that makes attacks easier.", "action": "Fix during hardening.", "basis": "Configuration"}, "Exposure / posture": {"tactic": "Exposure / posture", "technique": "", "why": "A configuration weakness that makes attacks easier.", "action": "Fix during hardening.", "basis": "Configuration"}, "Application": {"tactic": "Exposure / posture", "technique": "T1190", "why": "Application server item worth review.", "action": "Review.", "basis": "Behaviour"}, "Command and control": {"tactic": "Command and control", "technique": "T1071", "why": "Possible C2 or tunnel.", "action": "Investigate.", "basis": "Behaviour"}, "Privilege escalation": {"tactic": "Privilege escalation", "technique": "T1068", "why": "Privilege escalation risk or artefact.", "action": "Investigate.", "basis": "Behaviour"}, "Credential access": {"tactic": "Credential access", "technique": "T1003", "why": "Credential theft risk or artefact.", "action": "Investigate.", "basis": "Behaviour"}, "Credentials": {"tactic": "Credential access", "technique": "T1003", "why": "Credential theft risk or artefact.", "action": "Investigate.", "basis": "Behaviour"}, "Discovery": {"tactic": "Discovery", "technique": "T1046", "why": "Network discovery activity.", "action": "Investigate.", "basis": "Behaviour"}, "Lateral movement": {"tactic": "Lateral movement", "technique": "T1021", "why": "Lateral movement activity.", "action": "Investigate.", "basis": "Behaviour"}, "Exfiltration": {"tactic": "Exfiltration", "technique": "T1041", "why": "Data leaving the host.", "action": "Investigate.", "basis": "Behaviour"}, "Initial access": {"tactic": "Initial access", "technique": "T1190", "why": "Ways an attacker could get in or did get in.", "action": "Investigate.", "basis": "Behaviour"}, "Defense evasion": {"tactic": "Defense evasion", "technique": "T1070", "why": "Anti-forensic activity.", "action": "Investigate.", "basis": "Behaviour"}, "Execution": {"tactic": "Execution", "technique": "T1059", "why": "Execution activity.", "action": "Investigate.", "basis": "Behaviour"}, "Software": {"tactic": "Context", "technique": "", "why": "Installed software listed for review.", "action": "Confirm.", "basis": "Context"}, "Vulnerability": {"tactic": "Exposure / posture", "technique": "T1190", "why": "A known weakness on this host.", "action": "Patch or mitigate.", "basis": "Configuration"}, "Reconnaissance": {"tactic": "Reconnaissance", "technique": "T1595", "why": "Scanning or probing activity.", "action": "Review the sources.", "basis": "Behaviour"}, "Collection": {"tactic": "Collection", "technique": "T1074", "why": "Staged data or loot.", "action": "Review.", "basis": "Behaviour"}, "Coverage": {"tactic": "Context", "technique": "", "why": "Collection coverage note.", "action": "Re-run with full rights.", "basis": "Context"}}, "next_steps": {"HIGH": ["Treat the host as compromised. Keep it powered on, isolate it from the network (EDR containment or switch port), and capture memory and disk images before any cleaning.", "Send this report and the evidence archive to the incident response team and agree who leads the response.", "Run this assessment on every host in the same network segments and on hosts that share credentials with this one; merge the results to see the spread.", "Plan credential resets from a clean machine for every account used on this host, plus service, database and API secrets stored on it. Do them together with eradication so the attacker cannot re-enter.", "Block the attacker addresses and domains listed in the IOC matches at the perimeter, DNS and proxy, and search firewall/NetFlow logs for other hosts contacting them.", "Where AI tools were used by the attacker, preserve agent transcripts and masked API keys, and report the accounts to the AI provider (for Claude: Anthropic's content reporting form or usersafety@anthropic.com) so they can be suspended.", "Rebuild rather than clean hosts with root-level persistence (PAM modules, rootkits, UID 0 accounts, implants in /etc), then patch the entry point before reconnecting."], "MEDIUM": ["Review each MEDIUM finding against change records with the system owner within 24 hours.", "Where a finding cannot be explained, escalate to incident response and preserve the host.", "Fix the configuration weaknesses listed to reduce exposure."], "INFO": ["No strong indicators were found. Keep the archive as a baseline and re-run after any alert.", "Address the posture findings during normal hardening."]}, "method": "The assessment ran locally, read-only, with no network connections. It reviewed accounts, logons and authentication logs, processes and their binaries, network connections and listeners, persistence locations, file system changes, package integrity, web servers and their logs, application servers (Tomcat, GeoServer, SQL Server, PostgreSQL), overlay VPNs and tunnels, AI-assisted intrusion tooling (AI agents, offensive AI frameworks, MCP servers, AI API keys, local models, agent transcripts), autonomous attack behaviour (accounts created seconds apart, spraying followed by immediate logon, machine-speed bursts, fast fan-out, cloud metadata, secret store and Kubernetes abuse, wallet hunting, LLM API calls), and security posture. All findings were also compared with a set of indicators of compromise (hashes, file names, strings, addresses, domains, URIs, task and service names) taken from confirmed intrusions. Limits: tools running on a compromised host can be deceived by kernel rootkits; findings are indicators that need analyst confirmation; a clean result does not prove the host is clean."}
'@ | ConvertFrom-Json
$TacticOrder = @('Reconnaissance', 'Initial access', 'Execution', 'Persistence', 'Privilege escalation', 'Defense evasion', 'Credential access', 'Discovery', 'Lateral movement', 'Collection', 'Command and control', 'Exfiltration', 'Impact', 'Exposure / posture', 'Context')
$SevOrder = @{ HIGH = 0; MEDIUM = 1; LOW = 2; INFO = 3 }
function Get-KB($check, $category) {
  $p = $KB.checks.PSObject.Properties[$check]
  if ($p) { return $p.Value }
  foreach ($q in $KB.checks.PSObject.Properties) { if ($q.Name.EndsWith('*') -and $check.StartsWith($q.Name.TrimEnd('*'))) { return $q.Value } }
  $c = $KB.categories.PSObject.Properties[$category]; if ($c) { return $c.Value }
  return $KB.categories._default
}
$seenF = @{}
$enriched = foreach ($f in $Findings) {
  $key = "$($f.severity)|$($f.check)|$($f.detail)"; if ($seenF.ContainsKey($key)) { continue }; $seenF[$key] = 1
  $k = Get-KB $f.check $f.category
  $basis = if ($f.check -like 'Known IOC*') { 'IOC match' } elseif ($k.basis) { $k.basis } else { 'Behaviour' }
  [pscustomobject]@{ id = ''; thread = ''; severity = $f.severity; basis = $basis; tactic = $k.tactic; technique = $k.technique; category = $f.category; check = $f.check; detail = $f.detail; evidence = $f.evidence; reasoning = $k.why; recommendation = $k.action }
}
$sp1 = @{ Expression = { $SevOrder[$_.severity] } }
$sp2 = @{ Expression = { if ($_.basis -eq 'IOC match') { 0 } else { 1 } } }
$sp3 = @{ Expression = { $ix = [array]::IndexOf($TacticOrder, $_.tactic); if ($ix -lt 0) { 99 } else { $ix } } }
$enriched = @($enriched | Sort-Object -Property @($sp1, $sp2, $sp3, 'check'))
$i = 0; foreach ($f in $enriched) { $i++; $f.id = 'F-{0:D3}' -f $i }
$cnt = @{}; foreach ($s in 'HIGH', 'MEDIUM', 'LOW', 'INFO') { $cnt[$s] = @($enriched | Where-Object severity -eq $s).Count }
$iocHits = @($enriched | Where-Object basis -eq 'IOC match')
if ($iocHits.Count) { $verdict = 'Known attacker indicators found: treat as compromised'; $vsev = 'HIGH' }
elseif ($cnt.HIGH) { $verdict = 'Compromise indicators found: treat as an active incident'; $vsev = 'HIGH' }
elseif ($cnt.MEDIUM) { $verdict = 'Suspicious activity: analyst review required'; $vsev = 'MEDIUM' }
else { $verdict = 'No strong indicators of compromise found'; $vsev = 'INFO' }
foreach ($e in $evRows) { Add-TL $e.Time $e.Log $e.Summary '' }
$tlRows = @($Timeline | Where-Object { $_.time } | Sort-Object time | Select-Object -First 400)
$tp1 = @{ Expression = 'Count'; Descending = $true }
$themes = @($enriched | Where-Object severity -eq 'HIGH' | Group-Object check | Sort-Object -Property @($tp1, 'Name'))
$byTactic = @{}; foreach ($f in ($enriched | Where-Object { $_.severity -in 'HIGH', 'MEDIUM' })) { if (-not $byTactic.ContainsKey($f.tactic)) { $byTactic[$f.tactic] = New-Object System.Collections.Generic.List[object] }; $byTactic[$f.tactic].Add($f) }
$actions = New-Object System.Collections.Generic.List[string]
foreach ($f in $enriched) { if ($f.severity -in 'HIGH', 'MEDIUM' -and $f.recommendation -and -not $actions.Contains($f.recommendation)) { $actions.Add($f.recommendation) } }
$general = @($KB.next_steps.$vsev)
$sysText = (Get-Content (Join-Path $Raw 'system.txt') -Raw)


# Correlation engine: chains weaknesses to exploitation attempts and follow-on activity
$Alias = @{
  'GeoServer vulnerable to CVE-2024-36401' = @('CVE-2024-36401', 'vuln'); 'SQL sa login enabled' = @('MSSQL-abuse', 'vuln'); 'SQL Server OS command execution currently enabled' = @('MSSQL-abuse', 'vuln')
  'SQL Server brute force or password spraying' = @('MSSQL-abuse', 'exploit'); 'SQL Server command execution feature enabled' = @('MSSQL-abuse', 'exploit')
  'Weak Tomcat Manager credentials' = @('Tomcat-Manager', 'vuln'); 'Tomcat Manager deployment requests' = @('Tomcat-Manager', 'exploit')
}
$PostTactics = @('Persistence', 'Execution', 'Privilege escalation', 'Command and control', 'Credential access', 'Lateral movement', 'Collection', 'Exfiltration', 'Impact', 'Defense evasion')
$chains = @{}
foreach ($f in $enriched) {
  $role = $null; $ids = @()
  if ($Alias.ContainsKey($f.check)) { $ids = @($Alias[$f.check][0]); $role = $Alias[$f.check][1] }
  elseif ($f.check -like 'Vulnerable software*' -or $f.check -like 'Exploitation attempts*') {
    $role = if ($f.check -like 'Vulnerable*') { 'vuln' } else { 'exploit' }
    $ids = @([regex]::Matches($f.check, 'CVE-\d{4}-\d{4,7}|Tomcat-Manager|ProxyShell-ProxyNotShell') | ForEach-Object Value)
    if (-not $ids) { $ids = @(($f.check -split '\(')[-1].TrimEnd(')')) }
  }
  foreach ($id in $ids) {
    if (-not $chains.ContainsKey($id)) { $chains[$id] = @{ id = $id; product = ''; vuln = New-Object System.Collections.Generic.List[object]; exploit = New-Object System.Collections.Generic.List[object] } }
    $chains[$id][$role].Add($f)
    if (-not $chains[$id].product) { $chains[$id].product = if ($f.check -match '^(?:Vulnerable software|Exploitation attempts): (.+?) \(') { $Matches[1] } else { $f.check } }
  }
}
$webshells = @($enriched | Where-Object { $_.severity -eq 'HIGH' -and $_.check -match 'web shell|Web shell|upload or media folder|spawned shell' })
function Test-Success($list) { foreach ($x in $list) { if ($x.detail -match '\((\d+) answered 2xx/5xx\)' -and [int]$Matches[1] -gt 0) { return $true }; if ($x.check -match 'feature enabled|artefact') { return $true } }; return $false }
$corrRows = foreach ($c in $chains.Values) {
  $ex = $c.exploit.Count -gt 0; $vu = $c.vuln.Count -gt 0; $ok = Test-Success $c.exploit
  if ($ex -and ($iocHits.Count -or $webshells.Count) -and ($vu -or $ok)) { $o = 'Exploited: attempts plus follow-on compromise evidence'; $cf = 'High' }
  elseif ($ex -and $vu -and $ok) { $o = 'Likely exploited: vulnerable and attempts received success responses'; $cf = 'Medium-High' }
  elseif ($ex -and $vu) { $o = 'Attempted against a vulnerable component'; $cf = 'Medium' }
  elseif ($ex) { $o = 'Attempted; host not detected as vulnerable (verify version)'; $cf = 'Low-Medium' }
  else { $o = 'Exposed; no attempt seen in available logs'; $cf = 'Exposure' }
  [pscustomobject]@{ id = $c.id; product = $c.product; vulnerable = $(if ($vu) { 'yes' } else { 'not detected' }); attempts = $c.exploit.Count; outcome = $o; confidence = $cf; evidence = ((@($c.vuln) + @($c.exploit) | ForEach-Object evidence | Where-Object { $_ } | Sort-Object -Unique) -join '; ') }
}
$cfOrder = @{ 'High' = 0; 'Medium-High' = 1; 'Medium' = 2; 'Low-Medium' = 3; 'Exposure' = 4 }
$cs1 = @{ Expression = { $cfOrder[$_.confidence] } }
$corrRows = @($corrRows | Sort-Object -Property @($cs1, 'id'))
$ia = New-Object System.Collections.Generic.List[object]
foreach ($c in ($corrRows | Where-Object { $_.attempts -gt 0 })) { $t = $Timeline | Where-Object { $_.event -match [regex]::Escape($c.id) } | Sort-Object time | Select-Object -First 1; $ia.Add([pscustomobject]@{ t = $(if ($t) { $t.time } else { 'zzzz' }); what = "Exploitation of $($c.product) ($($c.id))"; conf = $c.confidence }) }
foreach ($chk in 'Brute force followed by successful logon', 'Logon from public IP', 'RDP connection from public IP', 'Logins from overlay VPN (100.64.0.0/10) addresses', 'SQL Server brute force or password spraying', 'Impacket or PsExec style remote execution service', 'Machine-speed request bursts in web logs', 'Known IOC: logon activity from attacker address') {
  if ($enriched | Where-Object check -eq $chk) { $t = $Timeline | Where-Object { $_.event -match 'logon|login|burst|Remote execution|SQL login' } | Sort-Object time | Select-Object -First 1; $ia.Add([pscustomobject]@{ t = $(if ($t) { $t.time } else { 'zzzz' }); what = $chk; conf = 'Medium' }) }
}
$ia = @($ia | Sort-Object t)
$narr = foreach ($t in $TacticOrder) { $l = @($enriched | Where-Object { $_.tactic -eq $t -and $_.severity -in 'HIGH', 'MEDIUM' }); if ($l.Count) { [pscustomobject]@{ tactic = $t; n = $l.Count; names = (($l | Sort-Object { $SevOrder[$_.severity] } | ForEach-Object check | Select-Object -Unique -First 3) -join '; '); hot = (@($l | Where-Object severity -eq 'HIGH').Count -gt 0) } } }
function Get-Inv($pred) { $seenD = @{}; foreach ($f in $enriched) { if ($f.severity -in 'HIGH', 'MEDIUM' -and (& $pred $f) -and -not $seenD.ContainsKey($f.detail)) { $seenD[$f.detail] = 1; $f } } }
$invPersist = @(Get-Inv { param($f) $f.tactic -eq 'Persistence' -or $f.check -match 'backdoor|[Hh]idden|[Ww]eb shell|dropper|socket|registry' })
$invAI = @(Get-Inv { param($f) $f.check -match 'AI |ARTEX|MCP|Offensive AI|agent|Machine-speed|tool user agent|Operator proof' })
$invCreds = @(Get-Inv { param($f) $f.tactic -eq 'Credential access' -or "$($f.check) $($f.detail)" -match 'API key|credentials|Credential|WDigest|hive' })
$score = 0; if ($iocHits.Count) { $score += 50 }; $score += [Math]::Min(30, 3 * $cnt.HIGH); $score += [Math]::Min(10, $cnt.MEDIUM); $score += [Math]::Min(20, 10 * @($corrRows | Where-Object { $_.confidence -in 'High', 'Medium-High' }).Count); $score = [Math]::Min(100, $score)
$level = if ($score -ge 80) { 'Critical' } elseif ($score -ge 60) { 'High' } elseif ($score -ge 30) { 'Medium' } else { 'Low' }
$firstEvt = $tlRows | Where-Object { $_.source -notin 'filesystem', 'process' -and $_.time -match '^\d{4}-' } | Select-Object -First 1
$corrRows | Export-Csv (Join-Path $Out 'correlation.csv') -NoTypeInformation -Encoding UTF8

# CSV outputs
$enriched | Select-Object id, severity, basis, tactic, technique, category, check, detail, evidence, reasoning, recommendation | Export-Csv (Join-Path $Out 'findings.csv') -NoTypeInformation -Encoding UTF8
$tlRows | Select-Object time, source, event, detail | Export-Csv (Join-Path $Out 'timeline.csv') -NoTypeInformation -Encoding UTF8
# Text
$rep = @("HOST COMPROMISE ASSESSMENT REPORT  (HCA v$Version)", "Host: $HostName   OS: $($os.Caption)   Role: $role", "Collected (UTC): $Stamp   Window: $Days days   Admin: $IsAdmin", "VERDICT: $verdict", "Findings: HIGH $($cnt.HIGH)  MEDIUM $($cnt.MEDIUM)  LOW $($cnt.LOW)  INFO $($cnt.INFO)   (IOC matches: $($iocHits.Count))", "Risk score: $score/100 ($level)", '', 'CORRELATED ASSESSMENT')
foreach ($x in $narr) { $rep += "  $($x.tactic) ($($x.n)): $($x.names)" }
if ($ia.Count) { $rep += '  Probable initial access: ' + (($ia | Select-Object -First 3 | ForEach-Object { "$($_.what) [$($_.conf)]" }) -join ' | ') }
foreach ($c in $corrRows) { $rep += "  $($c.id) $($c.product): vulnerable=$($c.vulnerable) attempts=$($c.attempts) -> $($c.outcome)" }
$rep += ''
foreach ($f in $enriched) { $rep += "$($f.id) [$($f.severity)] $($f.check)  ($($f.basis); $($f.tactic) $($f.technique))", "   Detail:   $($f.detail)", "   Evidence: $($f.evidence)", "   Why:      $($f.reasoning)", "   Action:   $($f.recommendation)", '' }
$rep | Set-Content (Join-Path $Out 'report.txt') -Encoding UTF8

# Incident threads: findings about the same file, folder, process, campaign marker, account or address become one thread
$uf = @{}
function UF-Find($x) { if (-not $uf.ContainsKey($x)) { $uf[$x] = $x }; while ($uf[$x] -ne $x) { $uf[$x] = $uf[$uf[$x]]; $x = $uf[$x] }; return $x }
function UF-Union($a, $b) { $ra = UF-Find $a; $rb = UF-Find $b; if ($ra -ne $rb) { $uf[$rb] = $ra } }
$fkeys = @{}
foreach ($f in $enriched) {
  if ($f.severity -eq 'INFO' -or $f.tactic -eq 'Context') { continue }
  $ks = New-Object System.Collections.Generic.HashSet[string]
  $d = [string]$f.detail
  foreach ($m in [regex]::Matches($d, '[a-z][a-z0-9+.-]*://([^/\s:]+)')) { [void]$ks.Add('url:' + $m.Groups[1].Value.ToLower()) }
  $d = [regex]::Replace($d, '[a-z][a-z0-9+.-]*://\S+', ' ') -split ' contains: ' | Select-Object -First 1
  foreach ($m in [regex]::Matches($d, '[A-Za-z]:\\(?:[^\\/:*?"<>|\r\n;,]+\\)*[^\\/:*?"<>|\r\n;, ]+')) {
    $p = $m.Value.TrimEnd('.', ')')
    if ($p -match '^[A-Za-z]:\\Windows\\(System32|SysWOW64)\\[^\\]+\.(exe|dll)$' -and $f.check -notlike 'Known IOC*') { continue }
    $parts = $p.Split('\')
    if ($p -match '^[A-Za-z]:\\(Users\\[^\\]+\\AppData\\Local\\Temp|Windows\\Temp|ProgramData|PerfLogs|Users\\Public)\\' -and $parts.Count -gt 4) {
      $depth = if ($p -match '\\AppData\\Local\\Temp\\') { 7 } elseif ($p -match '^[A-Za-z]:\\Windows\\Temp\\') { 4 } else { 3 }
      $p = ($parts | Select-Object -First ([Math]::Min($depth, $parts.Count))) -join '\'
    }
    [void]$ks.Add('path:' + $p.ToLower())
  }
  foreach ($m in [regex]::Matches($d, '\b[0-9a-fA-F]{64}\b')) { [void]$ks.Add('sha:' + $m.Value.ToLower()) }
  foreach ($m in [regex]::Matches($d, '\b(?:PID|pid=?)\s*(\d{2,7})\b')) { [void]$ks.Add('pid:' + $m.Groups[1].Value) }
  foreach ($m in [regex]::Matches($d, "Campaign marker '([^']+)'")) { [void]$ks.Add('marker:' + $m.Groups[1].Value.ToLower()) }
  if ($f.category -eq 'Impact' -or $f.check -match '^Account (changed|created)|^Administrator|password changed|disabled|locked out|Administrators denied') { [void]$ks.Add('accounts') }
  $fkeys[$f.id] = $ks
  [void](UF-Find ('f:' + $f.id))
  foreach ($k in $ks) { UF-Union ('f:' + $f.id) $k }
}
$pk = @($fkeys.Values | ForEach-Object { $_ } | Where-Object { $_ -like 'path:*' } | Sort-Object -Unique)
for ($i = 0; $i -lt $pk.Count; $i++) { for ($j = $i + 1; $j -lt $pk.Count; $j++) { if ($pk[$j].StartsWith($pk[$i] + '\') -and ($pk[$i].Split('\').Count -ge 3)) { UF-Union $pk[$i] $pk[$j] } } }
$groups = @{}
foreach ($f in $enriched) { if ($fkeys.ContainsKey($f.id)) { $r = UF-Find ('f:' + $f.id); if (-not $groups.ContainsKey($r)) { $groups[$r] = New-Object System.Collections.Generic.List[object] }; $groups[$r].Add($f) } }
$threads = foreach ($g in $groups.Values) {
  $keys = @($g | ForEach-Object { $fkeys[$_.id] } | ForEach-Object { $_ } | Sort-Object -Unique)
  $paths = @($keys | Where-Object { $_ -like 'path:*' } | ForEach-Object { $_.Substring(5) })
  $markers = @($keys | Where-Object { $_ -like 'marker:*' } | ForEach-Object { $_.Substring(7) })
  $checks = @($g | Sort-Object { $SevOrder[$_.severity] } | ForEach-Object { $_.check } | Select-Object -Unique)
  $sev = ($g | Sort-Object { $SevOrder[$_.severity] } | Select-Object -First 1).severity
  $ioc = [bool]($g | Where-Object basis -eq 'IOC match')
  $conf = if (($ioc -and $checks.Count -ge 2) -or ($sev -eq 'HIGH' -and $checks.Count -ge 3)) { 'High' } elseif ($checks.Count -ge 2 -or $ioc) { 'Medium' } else { 'Low (one check only)' }
  $title = if ($markers.Count) { "Campaign marker '$($markers -join "', '")' ($($paths.Count) path(s))" } elseif ($keys -contains 'accounts') { 'Account changes and administrator lockout' } elseif ($paths.Count -eq 1) { "Artefact $($paths[0])" } elseif ($paths.Count) { "Artefacts $($paths[0]) and $($paths.Count - 1) related path(s)" } else { "Related findings: $($checks[0])" }
  $ts = @($g | ForEach-Object { [regex]::Matches([string]$_.detail, '\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z?') | ForEach-Object { $_.Value } } | Where-Object { $_ -ge $Since.ToUniversalTime().ToString('s') } | Sort-Object)
  [pscustomobject]@{ tid = ''; title = $title; severity = $sev; confidence = $conf; findings = @($g); checks = $checks; paths = $paths; first = $(if ($ts.Count) { $ts[0] } else { '' }); last = $(if ($ts.Count) { $ts[-1] } else { '' }) }
}
$threads = @($threads | Sort-Object @{ Expression = { if ($_.confidence -eq 'High') { 0 } elseif ($_.confidence -eq 'Medium') { 1 } else { 2 } } }, @{ Expression = { $SevOrder[$_.severity] } }, @{ Expression = { if ($_.first) { $_.first } else { '9999' } } })
$n = 0; foreach ($t in $threads) { $n++; $t.tid = 'T-{0:D2}' -f $n; foreach ($f in $t.findings) { $f.thread = $t.tid } }
$strongT = @($threads | Where-Object { $_.confidence -ne 'Low (one check only)' })
$weakT = @($threads | Where-Object { $_.confidence -eq 'Low (one check only)' })
function Thread-Text($t) { "$($t.findings.Count) finding(s) from $($t.checks.Count) independent check(s): $(($t.checks | Select-Object -First 6) -join '; ').$(if ($t.first) { " Observed $($t.first)$(if ($t.last -ne $t.first) { " to $($t.last)" })." })" }
$threads | ForEach-Object { [pscustomobject]@{ thread = $_.tid; title = $_.title; severity = $_.severity; confidence = $_.confidence; first = $_.first; last = $_.last; findings = (($_.findings | ForEach-Object id) -join ' '); checks = ($_.checks -join '; '); paths = (($_.paths | Select-Object -First 30) -join '; ') } } |
  Export-Csv -Path (Join-Path $Out 'threads.csv') -NoTypeInformation -Encoding UTF8
$enriched | Select-Object id, severity, basis, tactic, technique, category, check, detail, evidence, reasoning, recommendation, thread | Export-Csv (Join-Path $Out 'findings.csv') -NoTypeInformation -Encoding UTF8

# HTML
Add-Type -AssemblyName System.Web
function E($s) { [System.Web.HttpUtility]::HtmlEncode([string]$s) }
$sb = New-Object System.Text.StringBuilder
[void]$sb.Append(@"
<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>HCA report: $(E $HostName)</title><style>
:root{--hi:#b8211c;--me:#c77d05;--lo:#3366bf;--in:#6b7078;--bd:#d9dde3;--bg:#f6f7f9;--tx:#1b1f24}
*{box-sizing:border-box}body{font-family:"Segoe UI",Roboto,Arial,sans-serif;margin:0;color:var(--tx);font-size:14px;line-height:1.45}
header{background:#14213d;color:#fff;padding:22px 32px}header h1{margin:0 0 6px;font-size:22px}header .meta{opacity:.85;font-size:13px}
main{padding:20px 32px;max-width:1400px}h2{font-size:18px;margin:28px 0 10px;border-bottom:2px solid var(--bd);padding-bottom:4px}
.verdict{display:inline-block;padding:10px 16px;border-radius:6px;font-weight:700;font-size:16px;margin:4px 0 12px}.v-HIGH{background:#fde2e1;color:var(--hi)}.v-MEDIUM{background:#fff1d6;color:#8a5600}.v-INFO{background:#e9f6ec;color:#1d6b33}
.cards{display:flex;gap:12px;flex-wrap:wrap}.card{border:1px solid var(--bd);border-radius:8px;padding:10px 16px;min-width:120px;background:var(--bg)}.card b{display:block;font-size:24px}
.c-HIGH b{color:var(--hi)}.c-MEDIUM b{color:var(--me)}.c-LOW b{color:var(--lo)}.c-INFO b{color:var(--in)}
table{border-collapse:collapse;width:100%;font-size:13px}th,td{border:1px solid var(--bd);padding:6px 8px;text-align:left;vertical-align:top}th{background:var(--bg)}
.sev{font-weight:700;color:#fff;border-radius:4px;padding:1px 7px;font-size:12px;white-space:nowrap}.s-HIGH{background:var(--hi)}.s-MEDIUM{background:var(--me)}.s-LOW{background:var(--lo)}.s-INFO{background:var(--in)}
.basis{font-size:11px;border:1px solid var(--bd);border-radius:4px;padding:1px 6px;margin-left:6px}.ioc{background:#14213d;color:#fff;border-color:#14213d}
.f{border:1px solid var(--bd);border-left:6px solid var(--in);border-radius:6px;margin:10px 0;padding:10px 14px}.f.HIGH{border-left-color:var(--hi)}.f.MEDIUM{border-left-color:var(--me)}.f.LOW{border-left-color:var(--lo)}
.f h3{margin:0 0 6px;font-size:15px}.f dl{display:grid;grid-template-columns:150px 1fr;gap:4px 12px;margin:6px 0 0}.f dt{color:#555;font-weight:600}.f dd{margin:0;word-break:break-word}
.mono{font-family:Consolas,Menlo,monospace;font-size:12px}.toolbar{position:sticky;top:0;background:#fff;padding:8px 0;border-bottom:1px solid var(--bd);z-index:2}
.toolbar button{border:1px solid var(--bd);background:var(--bg);border-radius:4px;padding:4px 10px;margin-right:4px;cursor:pointer}.toolbar button.on{background:#14213d;color:#fff}.toolbar input{padding:5px 8px;border:1px solid var(--bd);border-radius:4px;width:280px}
.chain{display:flex;flex-wrap:wrap;gap:8px}.step{border:1px solid var(--bd);border-radius:6px;padding:8px 10px;min-width:170px;max-width:260px;background:var(--bg)}.step.hot{border-color:var(--hi);background:#fff5f4}.step b{display:block;font-size:13px}.step small{color:#555}
footer{color:#666;font-size:12px;padding:20px 32px}@media print{.toolbar{display:none}.f{break-inside:avoid}}</style></head><body>
<header><h1>Host Compromise Assessment Report</h1><div class='meta'>Host <b>$(E $HostName)</b> &middot; $(E $os.Caption) &middot; $(E $role) &middot; collected $Stamp UTC &middot; window $Days days &middot; admin: $IsAdmin &middot; HCA v$Version</div></header><main>
<h2>1. Verdict</h2><div class='verdict v-$vsev'>$(E $verdict)</div><div class='cards'>
"@)
foreach ($s in 'HIGH', 'MEDIUM', 'LOW', 'INFO') { [void]$sb.Append("<div class='card c-$s'><b>$($cnt[$s])</b>$($s.Substring(0,1) + $s.Substring(1).ToLower())</div>") }
[void]$sb.Append("<div class='card'><b>$($iocHits.Count)</b>IOC matches</div><div class='card'><b>$($tlRows.Count)</b>Timeline events</div></div>")
[void]$sb.Append("<h2>Incident threads (correlated findings)</h2><p>Findings about the same file, folder, process, campaign marker, account or address are joined into one thread. Confidence rises with the number of independent checks that agree.</p><table><tr><th>Thread</th><th>What</th><th>Severity</th><th>Confidence</th><th>Corroborating evidence</th><th>Findings</th></tr>")
foreach ($t in $strongT) { [void]$sb.Append("<tr><td>$($t.tid)</td><td><b>$(E $t.title)</b>$(if ($t.paths.Count) { "<br><span class='mono'>$(E (($t.paths | Select-Object -First 6) -join ', '))</span>" })</td><td><span class='sev s-$($t.severity)'>$($t.severity)</span></td><td>$(E $t.confidence)</td><td>$(E (Thread-Text $t))</td><td class='mono'>$(E (($t.findings | ForEach-Object id) -join ' '))</td></tr>") }
[void]$sb.Append("</table>")
if ($weakT.Count) { [void]$sb.Append("<h3>Unconfirmed observations ($($weakT.Count), one check each)</h3><ul>"); foreach ($t in ($weakT | Select-Object -First 80)) { $f = $t.findings[0]; [void]$sb.Append("<li><span class='sev s-$($f.severity)'>$($f.severity)</span> $($f.id) $(E $f.check): <span class='mono'>$(E ([string]$f.detail).Substring(0, [Math]::Min(200, ([string]$f.detail).Length)))</span></li>") }; [void]$sb.Append("</ul>") }
[void]$sb.Append("<h2>Correlated assessment</h2><div class='cards'><div class='card c-HIGH'><b>$score/100</b>Risk score: $level</div>$(if ($firstEvt) { "<div class='card'><b style='font-size:14px'>$(E $firstEvt.time)</b>Earliest logged attacker activity</div>" })</div>")
[void]$sb.Append("<h3>How the intrusion fits together</h3><table><tr><th>Stage (ATT&amp;CK tactic)</th><th>Findings</th><th>Main evidence</th></tr>")
foreach ($x in $narr) { [void]$sb.Append("<tr><td>$(if ($x.hot) { "<span class='sev s-HIGH'>HIGH</span> " })$(E $x.tactic)</td><td>$($x.n)</td><td>$(E $x.names)</td></tr>") }
[void]$sb.Append("</table>")
if ($ia.Count) { [void]$sb.Append("<h3>Probable initial access</h3><ol>"); foreach ($x in ($ia | Select-Object -First 4)) { [void]$sb.Append("<li>$(E $x.what) <small>(confidence: $($x.conf)$(if ($x.t -ne 'zzzz') { ", first seen $(E $x.t)" }))</small></li>") }; [void]$sb.Append("</ol>") }
if ($corrRows.Count) { [void]$sb.Append("<h3>Vulnerabilities and exploitation</h3><table><tr><th>Weakness</th><th>Component</th><th>Vulnerable</th><th>Attempts</th><th>Assessment</th><th>Confidence</th></tr>"); foreach ($c in $corrRows) { [void]$sb.Append("<tr><td class='mono'>$(E $c.id)</td><td>$(E $c.product)</td><td>$($c.vulnerable)</td><td>$($c.attempts)</td><td>$(E $c.outcome)</td><td>$($c.confidence)</td></tr>") }; [void]$sb.Append("</table>") }
foreach ($pair in @(@('Persistence and backdoor inventory', $invPersist), @('AI-assisted attack indicators', $invAI), @('Credentials and secrets at risk', $invCreds))) {
  if ($pair[1].Count) { [void]$sb.Append("<h3>$($pair[0]) ($($pair[1].Count))</h3><ul>"); foreach ($f in ($pair[1] | Select-Object -First 40)) { [void]$sb.Append("<li><span class='sev s-$($f.severity)'>$($f.severity)</span> $(E $f.check): <span class='mono'>$(E ($f.detail.Substring(0, [Math]::Min(220, $f.detail.Length))))</span></li>") }; [void]$sb.Append("</ul>") }
}

if ($themes.Count) {
  [void]$sb.Append("<h2>2. Key findings</h2><table><tr><th>Finding</th><th>Count</th><th>ATT&amp;CK</th><th>Why it matters</th></tr>")
  foreach ($t in ($themes | Select-Object -First 25)) { $f = $t.Group[0]; [void]$sb.Append("<tr><td><span class='sev s-HIGH'>HIGH</span> $(E $t.Name)</td><td>$($t.Count)</td><td>$(E $f.tactic)<br><span class='mono'>$(E $f.technique)</span></td><td>$(E $f.reasoning)</td></tr>") }
  [void]$sb.Append("</table>")
}
[void]$sb.Append("<h2>3. Attack chain view (HIGH and MEDIUM findings by ATT&amp;CK tactic)</h2><div class='chain'>")
foreach ($t in $TacticOrder) { if (-not $byTactic.ContainsKey($t)) { continue }; $l = $byTactic[$t]; $hot = @($l | Where-Object severity -eq 'HIGH').Count -gt 0; $names = $l.check | Sort-Object -Unique | Select-Object -First 6
  [void]$sb.Append("<div class='step $(if ($hot) { 'hot' })'><b>$(E $t)</b><small>$($l.Count) finding(s)</small><br>$(($names | ForEach-Object { '&bull; ' + (E $_) }) -join '<br>')</div>") }
[void]$sb.Append("</div>")
if ($iocHits.Count) {
  [void]$sb.Append("<h2>4. Indicator (IOC) matches</h2><table><tr><th>ID</th><th>Match type</th><th>Detail</th><th>Evidence</th></tr>")
  foreach ($f in $iocHits) { [void]$sb.Append("<tr><td>$($f.id)</td><td>$(E ($f.check -replace '^Known IOC: ', ''))</td><td class='mono'>$(E $f.detail)</td><td class='mono'>$(E $f.evidence)</td></tr>") }
  [void]$sb.Append("</table>")
}
[void]$sb.Append("<h2>5. Detailed findings</h2><div class='toolbar'><button data-s='ALL' class='on'>All</button><button data-s='HIGH'>High</button><button data-s='MEDIUM'>Medium</button><button data-s='LOW'>Low</button><button data-s='INFO'>Info</button><input id='q' placeholder='Search findings (path, IP, technique...)'></div><div id='fl'>")
foreach ($f in $enriched) {
  [void]$sb.Append("<div class='f $($f.severity)' data-s='$($f.severity)'><h3><span class='sev s-$($f.severity)'>$($f.severity)</span> $($f.id) &nbsp;$(E $f.check)<span class='basis $(if ($f.basis -eq 'IOC match') { 'ioc' })'>$(E $f.basis)</span></h3><dl>")
  [void]$sb.Append("<dt>ATT&amp;CK</dt><dd>$(E $f.tactic) &middot; <span class='mono'>$(E $f.technique)</span></dd><dt>What was found</dt><dd class='mono'>$(E $f.detail)</dd><dt>Evidence</dt><dd class='mono'>$(E $f.evidence)</dd><dt>Why it matters</dt><dd>$(E $f.reasoning)</dd><dt>Recommended action</dt><dd>$(E $f.recommendation)</dd></dl></div>")
}
[void]$sb.Append("</div>")
if ($tlRows.Count) {
  [void]$sb.Append("<h2>6. Timeline of notable events</h2><table><tr><th>Time</th><th>Source</th><th>Event</th><th>Detail</th></tr>")
  foreach ($t in $tlRows) { [void]$sb.Append("<tr><td class='mono'>$(E $t.time)</td><td class='mono'>$(E $t.source)</td><td>$(E $t.event)</td><td class='mono'>$(E $t.detail)</td></tr>") }
  [void]$sb.Append("</table>")
}
[void]$sb.Append("<h2>7. Recommended next steps</h2><ol>")
foreach ($a in (@($general) + @($actions | Select-Object -First 30))) { [void]$sb.Append("<li>$(E $a)</li>") }
[void]$sb.Append("</ol><h2>8. Scope, method and limits</h2><p>$(E $KB.method)</p><pre class='mono' style='white-space:pre-wrap;background:#f6f7f9;padding:10px;border:1px solid #d9dde3'>$(E $sysText)</pre></main>")
[void]$sb.Append("<footer>Generated by Host Compromise Assessment v$Version. A finding is an indicator for review; a clean result cannot rule out kernel or firmware-level implants.</footer>")
[void]$sb.Append(@'
<script>var bs=document.querySelectorAll('.toolbar button'),q=document.getElementById('q'),cur='ALL';
function ap(){var t=q.value.toLowerCase();document.querySelectorAll('#fl .f').forEach(function(e){var ok=(cur=='ALL'||e.dataset.s==cur)&&(!t||e.textContent.toLowerCase().indexOf(t)>=0);e.style.display=ok?'':'none';});}
bs.forEach(function(b){b.onclick=function(){bs.forEach(function(x){x.classList.remove('on')});b.classList.add('on');cur=b.dataset.s;ap();};});q.oninput=ap;</script></body></html>
'@)
[IO.File]::WriteAllText((Join-Path $Out 'report.html'), $sb.ToString(), (New-Object Text.UTF8Encoding $false))

# PDF: minimal writer with base-14 fonts, no external dependencies
$HW = @(278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556, 333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556, 556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584)
$SevRGB = @{ HIGH = '0.750 0.130 0.110'; MEDIUM = '0.820 0.500 0.020'; LOW = '0.200 0.400 0.750'; INFO = '0.450 0.480 0.520' }
function PdfSafe([string]$s) {
  if (-not $s) { return '' }
  $s = $s -replace '[\u2018\u2019]', "'" -replace '[\u201C\u201D]', '"' -replace '[\u2013\u2014]', '-' -replace "`t", '    ' -replace "[\r\n]+", ' '
  $c = $s.ToCharArray(); for ($k = 0; $k -lt $c.Length; $k++) { $o = [int]$c[$k]; if ($o -lt 32 -or $o -gt 255) { $c[$k] = '?' } }
  return -join $c
}
function TW([string]$s, $font, $size) {
  if ($font -eq 'F3') { return $s.Length * 0.6 * $size }
  $t = 0; foreach ($ch in $s.ToCharArray()) { $o = [int]$ch; if ($o -ge 32 -and $o -le 126) { $t += $HW[$o - 32] } else { $t += 556 } }
  $k = if ($font -eq 'F2') { 1.06 } else { 1.0 }; return $t * $size / 1000.0 * $k
}
function Wrap([string]$s, $font, $size, $width) {
  $out = New-Object System.Collections.Generic.List[string]; $line = ''
  foreach ($w0 in ((PdfSafe $s) -split ' ')) {
    $w = $w0; $cand = if ($line) { "$line $w" } else { $w }
    if ((TW $cand $font $size) -le $width) { $line = $cand; continue }
    if ($line) { $out.Add($line) }
    while ((TW $w $font $size) -gt $width -and $w.Length -gt 1) {
      $cut = [Math]::Max(1, [int]($w.Length * $width / [Math]::Max((TW $w $font $size), 1)))
      while ($cut -gt 1 -and (TW $w.Substring(0, $cut) $font $size) -gt $width) { $cut-- }
      $out.Add($w.Substring(0, $cut)); $w = $w.Substring($cut)
    }
    $line = $w
  }
  $out.Add($line); return , $out
}
$PW = 595.0; $PH = 842.0; $PM = 42.0
$script:pages = New-Object System.Collections.Generic.List[object]; $script:cur = $null; $script:py = 0
function PEsc([string]$s) { (PdfSafe $s).Replace('\', '\\').Replace('(', '\(').Replace(')', '\)') }
function NewPage { $script:cur = New-Object System.Collections.Generic.List[string]; $script:pages.Add($script:cur); $script:py = $PH - $PM }
function Need($h) { if ($null -eq $script:cur -or ($script:py - $h) -lt ($PM + 20)) { NewPage } }
function F2s($v) { $v.ToString('0.##', [Globalization.CultureInfo]::InvariantCulture) }
function PRect($x, $y, $w, $h, $rgb) { $script:cur.Add("$rgb rg $(F2s $x) $(F2s $y) $(F2s $w) $(F2s $h) re f") }
function PLine($x1, $y1, $x2, $y2, $rgb = '0.08 0.13 0.24', $w = 1) { $script:cur.Add("$rgb RG $(F2s $w) w $(F2s $x1) $(F2s $y1) m $(F2s $x2) $(F2s $y2) l S") }
function PText($x, $y, $s, $font = 'F1', $size = 10, $rgb = '0.1 0.12 0.14') { $script:cur.Add("BT $rgb rg /$font $(F2s $size) Tf $(F2s $x) $(F2s $y) Td ($(PEsc $s)) Tj ET") }
function PPara($s, $font = 'F1', $size = 9.5, $indent = 0, $rgb = '0.1 0.12 0.14') {
  foreach ($ln in (Wrap $s $font $size ($PW - 2 * $PM - $indent))) { Need ($size + 2); $script:py -= ($size + 2); PText ($PM + $indent) $script:py $ln $font $size $rgb }
}
function PHeading($s) { Need 36; $script:py -= 26; PText $PM $script:py $s 'F2' 14 '0.08 0.13 0.24'; $script:py -= 5; PLine $PM $script:py ($PW - $PM) $script:py; $script:py -= 4 }
function PField($label, $value, [switch]$Mono) {
  $font = if ($Mono) { 'F3' } else { 'F1' }; $size = if ($Mono) { 8.2 } else { 9 }; $first = $true
  if (-not $value) { $value = '-' }
  foreach ($ln in (Wrap $value $font $size ($PW - 2 * $PM - 100))) {
    Need ($size + 3); $script:py -= ($size + 3)
    if ($first) { PText ($PM + 8) $script:py $label 'F2' 8.5 '0.3 0.32 0.35'; $first = $false }
    PText ($PM + 100) $script:py $ln $font $size
  }
}
NewPage
PRect 0 ($PH - 110) $PW 110 '0.08 0.13 0.24'
PText $PM ($PH - 52) 'Host Compromise Assessment Report' 'F2' 20 '1 1 1'
PText $PM ($PH - 74) "$HostName   |   $($os.Caption)   |   $role" 'F1' 10.5 '0.9 0.92 0.95'
PText $PM ($PH - 92) "Collected $Stamp UTC  |  look-back $Days days  |  admin: $IsAdmin  |  HCA v$Version" 'F1' 9 '0.85 0.87 0.9'
$script:py = $PH - 130
$vbg = @{ HIGH = '0.99 0.89 0.88'; MEDIUM = '1 0.95 0.84'; INFO = '0.91 0.96 0.92' }[$vsev]
PRect $PM ($script:py - 34) ($PW - 2 * $PM) 34 $vbg
PText ($PM + 12) ($script:py - 22) "VERDICT: $verdict" 'F2' 12.5 $(if ($vsev -eq 'INFO') { '0.11 0.42 0.2' } else { $SevRGB[$vsev] })
$script:py -= 50; $x = $PM
foreach ($s in 'HIGH', 'MEDIUM', 'LOW', 'INFO') { PRect $x ($script:py - 40) 96 40 $SevRGB[$s]; PText ($x + 10) ($script:py - 22) "$($cnt[$s])" 'F2' 16 '1 1 1'; PText ($x + 10) ($script:py - 34) ($s.Substring(0, 1) + $s.Substring(1).ToLower()) 'F1' 8.5 '1 1 1'; $x += 104 }
PRect $x ($script:py - 40) 96 40 '0.08 0.13 0.24'; PText ($x + 10) ($script:py - 22) "$($iocHits.Count)" 'F2' 16 '1 1 1'; PText ($x + 10) ($script:py - 34) 'IOC matches' 'F1' 8.5 '1 1 1'
$script:py -= 52
PHeading '1. Summary'
$summ = "This report covers $($enriched.Count) findings from a read-only assessment of $HostName. "
if ($iocHits.Count) { $summ += "$($iocHits.Count) findings match known attacker indicators (file hashes, names, strings, addresses, task or service names), which is strong evidence that this host is part of a known intrusion. " }
if ($cnt.HIGH) { $summ += "$($cnt.HIGH) HIGH findings describe behaviour that is rarely legitimate. " }
if ($cnt.MEDIUM) { $summ += "$($cnt.MEDIUM) MEDIUM findings need checking against change records. " }
$summ += 'Each finding states what was found, the evidence file, why it matters and what to do.'
PPara $summ

PHeading 'Incident threads (correlated findings)'
PPara 'Findings about the same file, folder, process, campaign marker, account or address are joined into one thread; confidence rises with the number of independent checks that agree.' 'F1' 8.8 0 '0.3 0.32 0.35'
foreach ($t in $strongT) { PPara "$($t.tid)  [$($t.severity), confidence $($t.confidence)]  $($t.title)" 'F2' 9.3 0 $(if ($t.severity -eq 'HIGH') { $SevRGB.HIGH } else { $SevRGB.MEDIUM }); if ($t.paths.Count) { PPara (($t.paths | Select-Object -First 6) -join ', ') 'F3' 7.8 12 }; PPara ((Thread-Text $t) + ' Findings: ' + (($t.findings | ForEach-Object id) -join ' ')) 'F1' 8.6 12 }
if ($weakT.Count) { PPara "Unconfirmed observations ($($weakT.Count), one check each; review, but not proof):" 'F2' 9.3; foreach ($t in ($weakT | Select-Object -First 60)) { $f = $t.findings[0]; PPara "- $($f.id) [$($f.severity)] $($f.check): $(([string]$f.detail).Substring(0, [Math]::Min(180, ([string]$f.detail).Length)))" 'F1' 8.4 10 } }

PHeading 'Correlated assessment'
PPara ("Risk score: $score/100 ($level)" + $(if ($firstEvt) { ".  Earliest logged attacker activity: $($firstEvt.time)" } else { '' })) 'F2' 10.5 0 $(if ($score -ge 60) { $SevRGB.HIGH } else { $SevRGB.MEDIUM })
PPara 'How the intrusion fits together, by ATT&CK stage:' 'F2' 9.5
foreach ($x in $narr) { PPara "$($x.tactic) ($($x.n)): $($x.names)" 'F1' 8.8 10 $(if ($x.hot) { $SevRGB.HIGH } else { '0.2 0.22 0.25' }) }
if ($ia.Count) { PPara 'Probable initial access:' 'F2' 9.5; foreach ($x in ($ia | Select-Object -First 4)) { PPara "- $($x.what) (confidence $($x.conf)$(if ($x.t -ne 'zzzz') { ", first seen $($x.t)" }))" 'F1' 8.8 10 } }
if ($corrRows.Count) { PPara 'Vulnerabilities and exploitation:' 'F2' 9.5; foreach ($c in $corrRows) { PPara "- $($c.id)  $($c.product): vulnerable $($c.vulnerable), attempts $($c.attempts) -> $($c.outcome) [$($c.confidence)]" 'F1' 8.6 10 } }
foreach ($pair in @(@('Persistence and backdoor inventory', $invPersist), @('AI-assisted attack indicators', $invAI), @('Credentials and secrets at risk', $invCreds))) {
  if ($pair[1].Count) { PPara "$($pair[0]) ($($pair[1].Count)):" 'F2' 9.5; foreach ($f in ($pair[1] | Select-Object -First 25)) { PPara "- [$($f.severity)] $($f.check): $($f.detail.Substring(0, [Math]::Min(200, $f.detail.Length)))" 'F1' 8.4 10 } }
}
if ($themes.Count) { PHeading '2. Key findings'; foreach ($t in ($themes | Select-Object -First 20)) { $f = $t.Group[0]; PPara "- $($t.Name) ($($t.Count))  [$($f.tactic), $($f.technique)]" 'F2' 9; PPara $f.reasoning 'F1' 8.6 12 '0.25 0.27 0.3' } }
PHeading '3. Attack chain view'
foreach ($t in $TacticOrder) { if (-not $byTactic.ContainsKey($t)) { continue }; $l = $byTactic[$t]; $hot = @($l | Where-Object severity -eq 'HIGH').Count -gt 0
  PPara "$t  ($($l.Count))" 'F2' 9.5 0 $(if ($hot) { $SevRGB.HIGH } else { $SevRGB.MEDIUM }); PPara (($l.check | Sort-Object -Unique | Select-Object -First 8) -join '; ') 'F1' 8.6 12 }
if ($iocHits.Count) { PHeading '4. Indicator (IOC) matches'; foreach ($f in ($iocHits | Select-Object -First 120)) { PPara "$($f.id)  $($f.check -replace '^Known IOC: ', '')" 'F2' 8.8; PPara $f.detail 'F3' 7.8 12 } }
PHeading '5. Detailed findings'
foreach ($f in $enriched) {
  Need 60; $script:py -= 6
  PRect $PM ($script:py - 16) ($PW - 2 * $PM) 16 '0.95 0.96 0.97'; PRect $PM ($script:py - 16) 4 16 $SevRGB[$f.severity]
  $tl1 = (Wrap "$($f.id)  [$($f.severity)]  $($f.check)" 'F2' 9.5 ($PW - 2 * $PM - 20))[0]
  PText ($PM + 10) ($script:py - 12) $tl1 'F2' 9.5 $(if ($f.severity -eq 'INFO') { '0.2 0.2 0.2' } else { $SevRGB[$f.severity] })
  $script:py -= 18
  PField 'Basis' $f.basis; PField 'ATT&CK' "$($f.tactic)  $($f.technique)"; PField 'What was found' $f.detail -Mono; PField 'Evidence' $f.evidence -Mono; PField 'Why it matters' $f.reasoning; PField 'Action' $f.recommendation
}
if ($tlRows.Count) { PHeading '6. Timeline of notable events'; foreach ($t in ($tlRows | Select-Object -First 250)) { PPara "$($t.time)  $($t.event)  $($t.detail)" 'F3' 7.6 } }
PHeading '7. Recommended next steps'
$n = 0; foreach ($a in (@($general) + @($actions | Select-Object -First 25))) { $n++; PPara "$n. $a" 'F1' 9 }
PHeading '8. Scope, method and limits'
PPara $KB.method 'F1' 9
foreach ($ln in (($sysText -split "`r?`n") | Select-Object -First 40)) { PPara $ln 'F3' 7.6 }
# Assemble PDF bytes
$lat = [Text.Encoding]::GetEncoding(28591)
$ms = New-Object IO.MemoryStream
function WB([string]$s) { $b = $lat.GetBytes($s); $ms.Write($b, 0, $b.Length) }
$np = $script:pages.Count
$objs = New-Object System.Collections.Generic.List[object]
$objs.Add('<< /Type /Catalog /Pages 2 0 R >>')
$objs.Add("<< /Type /Pages /Kids [$((0..($np-1) | ForEach-Object { "$(6 + 2*$_) 0 R" }) -join ' ')] /Count $np >>")
$objs.Add('<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>')
$objs.Add('<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>')
$objs.Add('<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>')
for ($pi = 0; $pi -lt $np; $pi++) {
  $foot = "BT 0.45 0.45 0.45 rg /F1 7.5 Tf $(F2s $PM) 22 Td ($(PEsc "HCA v$Version  |  $HostName  |  page $($pi+1) of $np  |  CONFIDENTIAL: incident response use only")) Tj ET"
  $stream = ((@($script:pages[$pi]) + @($foot)) -join "`n")
  $objs.Add("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents $(7 + 2*$pi) 0 R >>")
  $objs.Add(@{ s = $stream })
}
WB "%PDF-1.4`n"; $ms.Write([byte[]](0x25, 0xE2, 0xE3, 0xCF, 0xD3, 0x0A), 0, 6)
$offs = @()
for ($oi = 0; $oi -lt $objs.Count; $oi++) {
  $offs += $ms.Position; WB "$($oi+1) 0 obj`n"
  $o = $objs[$oi]
  if ($o -is [hashtable]) { $data = $lat.GetBytes($o.s); WB "<< /Length $($data.Length) >>`nstream`n"; $ms.Write($data, 0, $data.Length); WB "`nendstream" } else { WB $o }
  WB "`nendobj`n"
}
$xref = $ms.Position
WB "xref`n0 $($objs.Count + 1)`n0000000000 65535 f `n"
foreach ($o in $offs) { WB ("{0:D10} 00000 n `n" -f $o) }
WB "trailer`n<< /Size $($objs.Count + 1) /Root 1 0 R >>`nstartxref`n$xref`n%%EOF`n"
[IO.File]::WriteAllBytes((Join-Path $Out 'report.pdf'), $ms.ToArray())

Get-ChildItem $Out -Recurse -File | ForEach-Object { "{0}  {1}" -f (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower(), $_.FullName.Substring($Out.Length + 1) } | Set-Content (Join-Path $Out 'SHA256SUMS') -Encoding ASCII
$zip = "$Out.zip"
Compress-Archive -Path $Out -DestinationPath $zip -Force
Say "Done. Verdict: $verdict (HIGH $($cnt.HIGH), MEDIUM $($cnt.MEDIUM), LOW $($cnt.LOW), IOC matches $($iocHits.Count))"
Say "Report: $(Join-Path $Out 'report.pdf') and report.html"
Say "Send to your incident handler: $zip  (sha256 $((Get-FileHash $zip -Algorithm SHA256).Hash.ToLower()))"
if ($UploadUrl) {
  Say "Uploading $(Split-Path $zip -Leaf) to HCAT Hub"
  try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    if ($UploadInsecure) { [Net.ServicePointManager]::ServerCertificateValidationCallback = { $true } }
    $u = $UploadUrl + '?name=' + [uri]::EscapeDataString((Split-Path $zip -Leaf))
    Invoke-WebRequest -Uri $u -Method Post -InFile $zip -ContentType 'application/octet-stream' -Headers @{ Authorization = "Bearer $UploadToken" } -UseBasicParsing | Out-Null
    Say '   uploaded'
  } catch { Say "   upload failed ($($_.Exception.Message)): copy the zip to the hub by hand" }
}
