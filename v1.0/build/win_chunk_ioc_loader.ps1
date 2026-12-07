
# ---------------------------------------------------------------------------
# Indicator set: embedded defaults plus optional file (-IocFile)
$IocCsv = @'
@@IOCS@@
'@
$iocRows = @($IocCsv -split "`r?`n" | Where-Object { $_ -and $_ -notmatch '^type,' })
if ($IocFile) { if (Test-Path $IocFile) { $iocRows += @(Get-Content $IocFile | Select-Object -Skip 1 | Where-Object { $_ }) } else { Say "IOC file $IocFile not found" } }
$IOC = @{ ip = @{}; cidr = @(); domain = @{}; sha256 = @{}; name = @(); string = @(); uri = @(); task = @(); service = @() }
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
