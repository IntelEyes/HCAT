<#
 Signs hca-windows.ps1 with a code-signing certificate so it runs where
 Group Policy enforces AllSigned/RemoteSigned or AppLocker/WDAC require signed
 scripts. Run on a machine that holds your organisation's code-signing
 certificate (with private key) in the CurrentUser or LocalMachine store.

   .\Sign-HCA.ps1                      # picks the first valid code-signing certificate
   .\Sign-HCA.ps1 -Thumbprint <thumb>  # picks a specific certificate

 After signing, copy the signed hca-windows.ps1 to the target hosts and use
 Run-HCA.cmd as normal. Do not edit the file after signing.
#>
param([string]$Thumbprint = '', [string]$Script = (Join-Path $PSScriptRoot 'hca-windows.ps1'), [string]$TimestampServer = 'http://timestamp.digicert.com')
$certs = @(Get-ChildItem Cert:\CurrentUser\My, Cert:\LocalMachine\My -CodeSigningCert -ErrorAction SilentlyContinue | Where-Object { $_.HasPrivateKey -and $_.NotAfter -gt (Get-Date) })
if ($Thumbprint) { $certs = @($certs | Where-Object Thumbprint -eq $Thumbprint) }
if (-not $certs.Count) { Write-Host 'No valid code-signing certificate with a private key was found. Request one from your PKI team (template: Code Signing).' -ForegroundColor Red; exit 1 }
$cert = $certs[0]
Write-Host "Signing $Script with: $($cert.Subject) (expires $($cert.NotAfter))"
$r = Set-AuthenticodeSignature -FilePath $Script -Certificate $cert -TimestampServer $TimestampServer -HashAlgorithm SHA256 -ErrorAction SilentlyContinue
if (-not $r -or $r.Status -ne 'Valid') { $r = Set-AuthenticodeSignature -FilePath $Script -Certificate $cert -HashAlgorithm SHA256 }
Write-Host "Result: $($r.Status) $($r.StatusMessage)"
if ($r.Status -eq 'Valid') { Write-Host 'Done. Target hosts must trust this certificate (Trusted Publishers / root CA via Group Policy).' -ForegroundColor Green }
