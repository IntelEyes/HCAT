# HCAT-SOURCE: part of the Host Compromise Assessment Toolkit (not an indicator)
# ---------------------------------------------------------------------------
Say "Account access removal and lockout (ATT&CK T1531)"
$admins = @()
try { $admins = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | ForEach-Object { ($_.Name -split '\\')[-1] }) } catch {
  $admins = @((net localgroup administrators 2>$null) | Select-Object -Skip 6 | Where-Object { $_ -and $_ -notmatch 'command completed' } | ForEach-Object { ($_ -split '\\')[-1].Trim() })
}
$acctEv = @{ 4720 = 'created'; 4722 = 'enabled'; 4723 = 'changed own password'; 4724 = 'password reset by another account'; 4725 = 'disabled'; 4726 = 'deleted';
  4738 = 'changed'; 4740 = 'locked out'; 4781 = 'renamed'; 4729 = 'removed from global group'; 4733 = 'removed from local group'; 4757 = 'removed from universal group' }
$rows = New-Object System.Collections.Generic.List[object]
foreach ($e in (Get-Events 'Security' @($acctEv.Keys) 20000)) {
  $d = EvData $e
  $tgt = $d['TargetUserName']; if ($e.Id -in 4729, 4733, 4757) { $tgt = ($d['MemberName'] -replace '^CN=([^,]+).*', '$1'); if (-not $tgt) { $tgt = $d['MemberSid'] } }
  $rows.Add([pscustomobject]@{ Time = $e.TimeCreated.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); Event = $e.Id; Action = $acctEv[$e.Id]; Account = $tgt
      By = "$($d['SubjectDomainName'])\$($d['SubjectUserName'])"; Group = $d['TargetUserName']; Caller = $d['CallerComputerName'] })
}
Save-Raw 'account-changes-by-account.csv' $rows
foreach ($g in ($rows | Group-Object Account | Sort-Object Count -Descending | Select-Object -First 25)) {
  $s = $g.Group | Sort-Object Time
  $acts = ($s | Group-Object Action | ForEach-Object { "$($_.Name) x$($_.Count)" }) -join ', '
  $by = ($s | Group-Object By | ForEach-Object { $_.Name }) -join ', '
  $isAdmin = $admins -contains $g.Name -or $g.Name -match '^(Administrator|admin)'
  $sev = if ($isAdmin -or ($s.Event -contains 4724) -or ($s.Event -contains 4725)) { 'HIGH' } else { 'MEDIUM' }
  Add-Finding $sev 'Impact' 'Account changed during the window' "'$($g.Name)'$(if ($isAdmin) { ' (administrator)' }): $acts between $($s[0].Time) and $($s[-1].Time), by $by. Password resets, disables and lockouts by another account are how an intruder keeps the real administrators out." 'raw\account-changes-by-account.csv'
  foreach ($x in ($s | Select-Object -Last 20)) { Add-TL $x.Time 'security log' "Account $($x.Action): $($g.Name)" "EID $($x.Event) by $($x.By) $($x.Caller)" }
}
foreach ($u in (Get-LocalUser)) {
  if ($admins -contains $u.Name -and -not $u.Enabled -and $u.SID.Value -notmatch '-500$') {
    Add-Finding 'HIGH' 'Impact' 'Administrator account disabled' "Local administrator '$($u.Name)' is disabled (last logon $($u.LastLogon))." 'Get-LocalUser'
  }
  if ($admins -contains $u.Name -and $u.PasswordLastSet -and $u.PasswordLastSet -ge $Since) {
    Add-Finding 'HIGH' 'Impact' 'Administrator password changed during the incident window' "Password for local administrator '$($u.Name)' set $($u.PasswordLastSet.ToUniversalTime().ToString('s'))Z. If the owner did not change it, the attacker has taken the account and locked its owner out." 'Get-LocalUser'
  }
}
$sec = Join-Path $Raw 'secpol-rights.inf'
& secedit.exe /export /areas USER_RIGHTS /cfg $sec /quiet 2>$null | Out-Null
if (Test-Path $sec) {
  foreach ($l in (Get-Content $sec | Where-Object { $_ -match '^(SeDenyInteractiveLogonRight|SeDenyRemoteInteractiveLogonRight|SeDenyNetworkLogonRight)\s*=' })) {
    if ($l -match 'S-1-5-32-544|Administrators|Domain Admins|-512\b') { Add-Finding 'HIGH' 'Impact' 'Administrators denied logon by user rights' "$l. This blocks console or RDP logon for administrators." 'raw\secpol-rights.inf' }
    else { Add-Finding 'LOW' 'Impact' 'Deny-logon user right configured' $l 'raw\secpol-rights.inf' }
  }
}
# Hyper-V host: guest disks mounted on the host give direct access to guest credentials (SAM, NTDS.dit)
if (Get-Command Get-VM -ErrorAction SilentlyContinue) {
  $vms = @(Get-VM -ErrorAction SilentlyContinue)
  if ($vms.Count) {
    Add-Finding 'INFO' 'Context' 'Host is a Hyper-V hypervisor' "$($vms.Count) guest(s): $((($vms | Select-Object -First 15).Name) -join ', '). Administrator rights on this host give full access to these guests' disks and memory." 'Get-VM'
    foreach ($dk in (Get-Disk -ErrorAction SilentlyContinue | Where-Object { $_.Location -match '\.(a?vhdx?)$' -or $_.BusType -eq 'File Backed Virtual' })) {
      Add-Finding 'HIGH' 'Credential access' 'Guest virtual disk mounted on the host' "$($dk.Location) is attached as disk $($dk.Number). Attackers mount guest disks to copy SAM/SYSTEM hives or NTDS.dit (T1006, T1003)." 'Get-Disk'
    }
  }
}
