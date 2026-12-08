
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
