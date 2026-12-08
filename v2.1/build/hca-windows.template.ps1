<#
=============================================================================
 Host Compromise Assessment (HCA) for Windows                     version 2.1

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
$Version = '2.1'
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
@@IOC_LOADER@@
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
@@TTP@@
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
@@ACCESS@@
@@HUB@@
@@REPORT@@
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
