<#
=============================================================================
 Deploy-HCA.ps1  (HCAT v2.2)  Run the Windows host assessment on many hosts
 from one Windows admin machine, bring the results back and send them to
 HCAT Hub. Uses only what Windows already has: WinRM (PowerShell remoting),
 or SMB admin shares plus a one-time scheduled task when WinRM is off.

 Run from an elevated PowerShell, as an account with local administrator
 rights on the targets (or pass -Credential):

   .\Deploy-HCA.ps1 -ComputerName (Get-Content .\hosts.txt)
   .\Deploy-HCA.ps1 -TargetFile .\targets.csv -ThrottleLimit 20 -Days 60 -CollectSamples
   .\Deploy-HCA.ps1 -ComputerName SRV01,SRV02 -Method SMB -Credential (Get-Credential)

 Hub settings come from -HubUrl/-HubToken, then HCA_HUB_URL/HCA_UPLOAD_TOKEN,
 then hcat-hub.conf next to this script (the hub's collection bundle has one).
 Without a hub, archives are only collected into -FetchTo.

 What it changes on a target: a temporary folder C:\Windows\Temp\HCAT-<id>
 with the script and the results. The SMB method also creates a one-time
 scheduled task HCAT-<id> that runs as SYSTEM and is deleted when the run
 ends (Security events 4698/4699 record this; tell the SOC). The script copy
 is always removed; the results folder stays on the host unless -Cleanup.
=============================================================================
#>
[CmdletBinding()]
param(
  [string[]]$ComputerName = @(),
  [string]$TargetFile = '',
  [System.Management.Automation.PSCredential]$Credential,
  [ValidateSet('Auto', 'WinRM', 'SMB')][string]$Method = 'Auto',
  [int]$ThrottleLimit = 10,
  [int]$Days = 30,
  [switch]$Quick,
  [switch]$CollectSamples,
  [string]$HubUrl = '',
  [string]$HubToken = '',
  [switch]$HubInsecure,
  [string]$FetchTo = '',
  [int]$TimeoutMinutes = 90,
  [switch]$Cleanup
)
$ErrorActionPreference = 'Stop'
$Here = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
function Say($m, $c = 'Gray') { Write-Host ("[{0}] {1}" -f (Get-Date -Format HH:mm:ss), $m) -ForegroundColor $c }

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  Say 'Run this from an elevated PowerShell (Run as administrator).' Red; exit 1
}
$Script = Join-Path $Here 'hca-windows.ps1'
if (-not (Test-Path -LiteralPath $Script)) { Say 'hca-windows.ps1 must be next to Deploy-HCA.ps1. Extract the whole bundle.' Red; exit 1 }
Get-ChildItem -LiteralPath $Here -File | Unblock-File -ErrorAction SilentlyContinue

# Hub settings
$conf = @{}
$cf = Join-Path $Here 'hcat-hub.conf'
if (Test-Path -LiteralPath $cf) { foreach ($l in Get-Content -LiteralPath $cf) { if ($l -match '^\s*([A-Z_]+)\s*=\s*"?([^"]*)"?\s*$') { $conf[$Matches[1]] = $Matches[2] } } }
if (-not $HubUrl) { $HubUrl = $(if ($env:HCA_HUB_URL) { $env:HCA_HUB_URL } else { [string]$conf['HUB_URL'] }) }
if (-not $HubToken) { $HubToken = $(if ($env:HCA_UPLOAD_TOKEN) { $env:HCA_UPLOAD_TOKEN } else { [string]$conf['HUB_TOKEN'] }) }
if (-not $HubInsecure -and $conf['HUB_INSECURE'] -eq '1') { $HubInsecure = [switch]$true }
if (-not $CollectSamples -and $conf['COLLECT_SAMPLES'] -eq '1') { $CollectSamples = [switch]$true }
$IocPath = ''
if ($conf['IOC_FILE'] -and (Test-Path -LiteralPath (Join-Path $Here $conf['IOC_FILE']))) { $IocPath = Join-Path $Here $conf['IOC_FILE'] }
if ($HubUrl -and -not $HubUrl.TrimEnd('/').EndsWith('/api/upload')) { $HubUrl = $HubUrl.TrimEnd('/') + '/api/upload' }
if (-not $FetchTo) { $FetchTo = Join-Path $Here 'collected' }
New-Item -ItemType Directory -Force -Path $FetchTo | Out-Null
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
if ($HubInsecure) { [Net.ServicePointManager]::ServerCertificateValidationCallback = { $true } }

# Targets
$targets = New-Object System.Collections.Generic.List[string]
foreach ($c in $ComputerName) { foreach ($x in ($c -split '[,;\s]+')) { if ($x) { $targets.Add($x) } } }
if ($TargetFile) {
  $lines = Get-Content -LiteralPath $TargetFile
  if ($lines.Count -and $lines[0] -match '(?i)^\s*name\s*,') {
    foreach ($r in (Import-Csv -LiteralPath $TargetFile)) { if ($r.name -and (-not $r.os -or $r.os -match '(?i)^(win|auto)')) { $targets.Add($(if ($r.address) { $r.address } else { $r.name })) } }
  } else { foreach ($l in $lines) { $l = ($l -split '#')[0].Trim(); if ($l) { $targets.Add($l) } } }
}
$targets = @($targets | Where-Object { $_ -match '^[A-Za-z0-9._\-:]+$' } | Select-Object -Unique)
if (-not $targets.Count) { Say 'No targets. Use -ComputerName or -TargetFile.' Red; exit 1 }

$code = [IO.File]::ReadAllText($Script)
$iocText = if ($IocPath) { [IO.File]::ReadAllText($IocPath) } else { '' }
$tag = [guid]::NewGuid().ToString('N').Substring(0, 8)
$RemoteDir = "C:\Windows\Temp\HCAT-$tag"
$Status = New-Object System.Collections.Generic.List[object]
$credArgs = @{}; if ($Credential) { $credArgs['Credential'] = $Credential }

function Send-Status($target, $method, $state, $message, $archive) {
  $Status.Add([pscustomobject]@{ target = $target; method = $method; state = $state; message = $message; archive = $archive; time = (Get-Date).ToUniversalTime().ToString('s') + 'Z' })
  if ($HubUrl -and $HubToken) {
    try {
      $body = @{ target = $target; method = $method; state = $state; message = $message; archive = $archive } | ConvertTo-Json -Compress
      Invoke-WebRequest -UseBasicParsing -Method Post -Uri ($HubUrl -replace '/api/upload$', '/api/deploy-status') -Headers @{ Authorization = "Bearer $HubToken" } -Body $body -ContentType 'application/json' | Out-Null
    } catch {}
  }
}
function Send-Archive($target, $file) {
  if (-not $HubUrl) { return 'kept locally (no hub configured)' }
  if (-not $HubToken) { return 'kept locally (no hub token: set HCA_UPLOAD_TOKEN or HUB_TOKEN in hcat-hub.conf)' }
  try {
    $u = $HubUrl + '?name=' + [uri]::EscapeDataString("$($target)_$(Split-Path $file -Leaf)")
    Invoke-WebRequest -UseBasicParsing -Method Post -Uri $u -InFile $file -ContentType 'application/octet-stream' -Headers @{ Authorization = "Bearer $HubToken" } | Out-Null
    return 'uploaded to hub'
  } catch { return "upload failed ($($_.Exception.Message)); archive kept in $FetchTo" }
}
$runArgs = "-Days $Days -OutDir '$RemoteDir'" + $(if ($Quick) { ' -Quick' } else { '' }) + $(if ($CollectSamples) { ' -CollectSamples' } else { '' })

Say "HCAT deployment $tag : $($targets.Count) target(s), method $Method, $ThrottleLimit at a time. Results: $FetchTo" Cyan
if ($HubUrl) { Say "Hub: $HubUrl" Cyan }

# ---------------------------------------------------------------- choose method per host
$winrm = @(); $smb = @()
foreach ($t in $targets) {
  if ($Method -ne 'SMB') {
    try { Test-WSMan -ComputerName $t -ErrorAction Stop @credArgs | Out-Null; $winrm += $t; continue } catch {}
    if ($Method -eq 'WinRM') { Send-Status $t 'winrm' 'failed' 'WinRM not reachable' ''; Say "$t : WinRM not reachable" Yellow; continue }
  }
  if (Test-Path -LiteralPath "\\$t\ADMIN$" -ErrorAction SilentlyContinue) { $smb += $t }
  elseif ($Credential) { $smb += $t }   # share access is tested again with the credential below
  else { Send-Status $t 'none' 'failed' 'neither WinRM nor the ADMIN$ share is reachable' ''; Say "$t : neither WinRM nor ADMIN`$ reachable" Yellow }
}
Say "WinRM: $($winrm.Count) host(s); SMB with one-time task: $($smb.Count) host(s)"

# ---------------------------------------------------------------- WinRM
if ($winrm.Count) {
  $sessions = @()
  foreach ($t in $winrm) { try { $sessions += New-PSSession -ComputerName $t @credArgs -ErrorAction Stop } catch { Send-Status $t 'winrm' 'failed' $_.Exception.Message ''; Say "$t : $($_.Exception.Message)" Yellow } }
  if ($sessions.Count) {
    $remote = {
      param($code, $iocText, $dir, $runArgs)
      New-Item -ItemType Directory -Force -Path $dir | Out-Null
      if ($iocText) { [IO.File]::WriteAllText((Join-Path $dir 'case-iocs.csv'), $iocText); $runArgs += " -IocFile '$dir\case-iocs.csv'" }
      $sb = [scriptblock]::Create('& {' + [Environment]::NewLine + $code + [Environment]::NewLine + '} ' + $runArgs)
      & $sb *> (Join-Path $dir 'hca-console.log')
      Remove-Item -Force (Join-Path $dir 'case-iocs.csv') -ErrorAction SilentlyContinue
      (Get-ChildItem (Join-Path $dir 'HCA_*.zip') | Sort-Object LastWriteTime -Descending | Select-Object -First 1).FullName
    }
    Say "Starting the assessment on $($sessions.Count) host(s) over WinRM" Cyan
    $job = Invoke-Command -Session $sessions -ScriptBlock $remote -ArgumentList $code, $iocText, $RemoteDir, $runArgs -AsJob -ThrottleLimit $ThrottleLimit
    $null = Wait-Job $job -Timeout ($TimeoutMinutes * 60)
    foreach ($cj in $job.ChildJobs) {
      $t = $cj.Location; $s = $sessions | Where-Object ComputerName -eq $t | Select-Object -First 1
      if ($cj.State -ne 'Completed') { Send-Status $t 'winrm' 'failed' "job $($cj.State): $($cj.JobStateInfo.Reason)" ''; Say "$t : $($cj.State)" Yellow; continue }
      $zip = @(Receive-Job $cj -ErrorAction SilentlyContinue | Where-Object { $_ -is [string] -and $_ -like '*.zip' }) | Select-Object -Last 1
      if (-not $zip) { Send-Status $t 'winrm' 'failed' 'no archive produced (see hca-console.log on the host)' ''; Say "$t : no archive" Yellow; continue }
      $local = Join-Path $FetchTo "$($t)_$(Split-Path $zip -Leaf)"
      try { Copy-Item -FromSession $s -Path $zip -Destination $local -ErrorAction Stop } catch { Send-Status $t 'winrm' 'failed' "copy back failed: $($_.Exception.Message)" ''; continue }
      if ($Cleanup) { Invoke-Command -Session $s -ScriptBlock { param($d) Remove-Item -Recurse -Force $d } -ArgumentList $RemoteDir }
      $up = Send-Archive $t $local
      Send-Status $t 'winrm' 'done' "$up$(if (-not $Cleanup) { "; host copy kept in $RemoteDir" })" (Split-Path $zip -Leaf)
      Say "$t : done, $up" Green
    }
    Remove-Job $job -Force
    $sessions | Remove-PSSession
  }
}

# ---------------------------------------------------------------- SMB + one-time scheduled task
$pending = @{}
foreach ($t in $smb) {
  $drive = $null
  try {
    $share = "\\$t\ADMIN$"
    if ($Credential) { $drive = New-PSDrive -Name ("HCAT" + [guid]::NewGuid().ToString('N').Substring(0, 6)) -PSProvider FileSystem -Root $share -Credential $Credential -ErrorAction Stop; $root = $drive.Root } else { $root = $share }
    $rd = Join-Path $root "Temp\HCAT-$tag"
    New-Item -ItemType Directory -Force -Path $rd | Out-Null
    Copy-Item -LiteralPath $Script -Destination (Join-Path $rd 'hca-windows.ps1') -Force
    $a = $runArgs
    if ($iocText) { [IO.File]::WriteAllText((Join-Path $rd 'case-iocs.csv'), $iocText); $a += " -IocFile '$RemoteDir\case-iocs.csv'" }
    $cmd = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File $RemoteDir\hca-windows.ps1 $a"
    if ($cmd.Length -gt 260) { $cmd = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File $RemoteDir\hca-windows.ps1 -Days $Days -OutDir $RemoteDir" }
    $u = @(); if ($Credential) { $u = @('/U', $Credential.UserName, '/P', $Credential.GetNetworkCredential().Password) }
    $out = & schtasks.exe /Create /S $t @u /RU SYSTEM /SC ONCE /ST 00:00 /TN "HCAT-$tag" /TR $cmd /RL HIGHEST /F 2>&1
    if ($LASTEXITCODE) { throw "task creation failed: $out" }
    $out = & schtasks.exe /Run /S $t @u /TN "HCAT-$tag" 2>&1
    if ($LASTEXITCODE) { throw "task start failed: $out" }
    $pending[$t] = @{ dir = $rd; drive = $drive; u = $u; start = Get-Date }
    Send-Status $t 'smb' 'running' 'started by one-time scheduled task' ''
    Say "$t : started (SMB + task HCAT-$tag)"
  } catch {
    Send-Status $t 'smb' 'failed' $_.Exception.Message ''; Say "$t : $($_.Exception.Message)" Yellow
    if ($drive) { Remove-PSDrive $drive.Name -ErrorAction SilentlyContinue }
  }
}
while ($pending.Count) {
  Start-Sleep -Seconds 20
  foreach ($t in @($pending.Keys)) {
    $p = $pending[$t]
    $zip = Get-ChildItem -LiteralPath $p.dir -Filter 'HCA_*.zip' -ErrorAction SilentlyContinue | Select-Object -First 1
    $ready = $false
    if ($zip) { try { $fs = [IO.File]::Open($zip.FullName, 'Open', 'Read', 'None'); $fs.Close(); Start-Sleep -Seconds 5; $ready = ((Get-Item -LiteralPath $zip.FullName).Length -eq $zip.Length) } catch {} }
    $timedOut = ((Get-Date) - $p.start).TotalMinutes -gt $TimeoutMinutes
    if (-not $ready -and -not $timedOut) { continue }
    if ($ready) {
      $local = Join-Path $FetchTo "$($t)_$($zip.Name)"
      Copy-Item -LiteralPath $zip.FullName -Destination $local -Force
      $up = Send-Archive $t $local
      Send-Status $t 'smb' 'done' "$up$(if (-not $Cleanup) { "; host copy kept in $RemoteDir" })" $zip.Name
      Say "$t : done, $up" Green
    } else { Send-Status $t 'smb' 'failed' "no archive after $TimeoutMinutes minutes" ''; Say "$t : timed out" Yellow }
    & schtasks.exe /Delete /S $t @($p.u) /TN "HCAT-$tag" /F 2>&1 | Out-Null
    Remove-Item -LiteralPath (Join-Path $p.dir 'hca-windows.ps1'), (Join-Path $p.dir 'case-iocs.csv') -Force -ErrorAction SilentlyContinue
    if ($Cleanup -and $ready) { Remove-Item -LiteralPath $p.dir -Recurse -Force -ErrorAction SilentlyContinue }
    if ($p.drive) { Remove-PSDrive $p.drive.Name -ErrorAction SilentlyContinue }
    $pending.Remove($t)
  }
}

$csv = Join-Path $FetchTo "deploy-status-$tag.csv"
$Status | Export-Csv -LiteralPath $csv -NoTypeInformation -Encoding UTF8
$done = @($Status | Where-Object state -eq 'done').Count
Say "Finished: $done of $($targets.Count) host(s) collected. Status: $csv" Cyan
