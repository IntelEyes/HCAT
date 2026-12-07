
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
function Test-Self([string]$f) {
  if ($f -eq $SelfPath -or ($IocFile -and $f -eq (Resolve-Path $IocFile -ErrorAction SilentlyContinue).Path) -or $f -like "$Out*") { return $true }
  if ($f -match '\\HCA_[^\\]+_\d{8}T\d{6}Z(\\|\.zip$)|\\hcat_hub\\[a-z_]+\.py$|\\samples\\[0-9a-f]{64}\.bin$') { return $true }
  try { $h = [IO.File]::ReadAllText($f).Substring(0, [Math]::Min(4096, ([IO.FileInfo]$f).Length)) } catch { return $false }
  return ($h -match 'Host Compromise Assessment \(HCA\)|(?m)^type,value,severity,description|HCAT Hub|Static file analysis for HCAT')
}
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
