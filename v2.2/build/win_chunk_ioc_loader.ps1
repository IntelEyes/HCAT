
# ---------------------------------------------------------------------------
# Indicator set: embedded defaults plus optional file (-IocFile)
$IocCsv = @'
@@IOCS@@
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
