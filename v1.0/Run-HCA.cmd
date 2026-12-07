@echo off
REM ==========================================================================
REM  Host Compromise Assessment (HCA) - Windows launcher
REM  Double-click this file, or run it from any command prompt:
REM      Run-HCA.cmd                     (defaults: 30 days, output next to this file)
REM      Run-HCA.cmd -Days 60 -OutDir E:\HCA
REM  What it does, in order:
REM   1. Asks for administrator rights (UAC) if it does not have them.
REM   2. Removes the "downloaded from the internet" block from the HCA files.
REM   3. Runs hca-windows.ps1 with execution policy Bypass for this one process
REM      only. Nothing on the system is changed permanently.
REM   4. If Group Policy forces signed scripts, offers to load the script in
REM      memory instead (asks first), or tells you how to sign it.
REM ==========================================================================
setlocal EnableExtensions
cd /d "%~dp0"
set "HCA=%~dp0hca-windows.ps1"
set "ARGS=%*"
if "%ARGS%"=="" set "ARGS=-Days 30 -OutDir "%~dp0.""

if not exist "%HCA%" (
  echo [HCA] hca-windows.ps1 was not found next to this launcher. Extract the whole ZIP first.
  pause & exit /b 1
)

REM --- 1. Elevation
net session >nul 2>&1
if %errorlevel% neq 0 (
  echo [HCA] Requesting administrator rights...
  if "%~1"=="" (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs" 2>nul
  ) else (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -ArgumentList '%*' -Verb RunAs" 2>nul
  )
  if errorlevel 1 (
    echo [HCA] Elevation was refused. Right-click Run-HCA.cmd and choose "Run as administrator".
    pause
  )
  exit /b
)

REM --- 2. Remove Mark-of-the-Web from the extracted files
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Get-ChildItem -LiteralPath '%~dp0' -Recurse -File | Unblock-File" >nul 2>&1

REM --- 3. Check for Group Policy enforced execution policy and language mode
set "GPOPOL=Undefined"
for /f "delims=" %%P in ('powershell.exe -NoProfile -Command "Get-ExecutionPolicy -Scope UserPolicy"') do if /i not "%%P"=="Undefined" set "GPOPOL=%%P"
for /f "delims=" %%P in ('powershell.exe -NoProfile -Command "Get-ExecutionPolicy -Scope MachinePolicy"') do if /i not "%%P"=="Undefined" set "GPOPOL=%%P"
set "LMODE=FullLanguage"
for /f "delims=" %%L in ('powershell.exe -NoProfile -Command "$ExecutionContext.SessionState.LanguageMode"') do set "LMODE=%%L"

if /i not "%LMODE%"=="FullLanguage" (
  echo [HCA] PowerShell is restricted to %LMODE% by AppLocker or WDAC on this machine.
  echo [HCA] HCA cannot run until the script is allowed. Ask the platform team to either:
  echo        - sign hca-windows.ps1 with your organisation's code-signing certificate ^(see Sign-HCA.ps1^), or
  echo        - add an allow rule for the file hash shown in SHA256SUMS.txt.
  pause & exit /b 3
)

REM RemoteSigned set by Group Policy is fine: the files were unblocked above, so they count as local.
if /i "%GPOPOL%"=="AllSigned" goto :gpo
if /i "%GPOPOL%"=="Restricted" goto :gpo

echo [HCA] Starting assessment. This usually takes 5 to 30 minutes. Do not close this window.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%HCA%" %ARGS%
set "RC=%errorlevel%"
goto :done

:gpo
echo.
echo [HCA] Group Policy enforces the "%GPOPOL%" execution policy, so the script file cannot be run directly.
echo [HCA] Options:
echo        Y = load the script into memory and run it now (needs your organisation's approval for incident response)
echo        N = stop; sign the script first with Sign-HCA.ps1 and run Run-HCA.cmd again
choice /C YN /M "[HCA] Run in memory now"
if errorlevel 2 ( echo [HCA] Stopped. See the run guide, section "Group Policy requires signed scripts". & pause & exit /b 5 )
set "HCA_ARGS=%ARGS%"
powershell.exe -NoProfile -Command "$t = [IO.File]::ReadAllText($env:HCA); & ([scriptblock]::Create('& {' + [Environment]::NewLine + $t + [Environment]::NewLine + '} ' + $env:HCA_ARGS))"
set "RC=%errorlevel%"

:done
echo.
if "%RC%"=="0" (
  echo [HCA] Finished. Send the HCA_*.zip file to your incident handler. Open report.pdf or report.html to read the results.
) else (
  echo [HCA] The assessment stopped with code %RC%. See the run guide troubleshooting table.
)
pause
exit /b %RC%
