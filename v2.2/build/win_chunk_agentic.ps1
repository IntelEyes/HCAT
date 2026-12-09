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
