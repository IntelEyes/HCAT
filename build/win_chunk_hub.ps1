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
@@WINRULES@@
)
$FaPurposes = @{
@@WINPURPOSES@@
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
