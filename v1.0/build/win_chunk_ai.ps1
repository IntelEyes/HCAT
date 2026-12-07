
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
