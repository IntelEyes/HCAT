
# ---------------------------------------------------------------------------
Say '16/16 Reports (PDF, HTML, CSV)'
$KB = @'
@@KB@@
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
