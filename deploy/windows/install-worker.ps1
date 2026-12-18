<#
.SYNOPSIS
  Install mb-worker (pure outbound E2EE mailbox worker — ZERO inbound ports or SSH needed!)
  as a Windows Scheduled Task.
#>
param(
  [string]$BinSource = (Join-Path $PSScriptRoot "..\..\dist\mb-worker-windows-amd64.exe"),
  [string]$TargetDir = "$env:LOCALAPPDATA\mb",
  [string]$ConfigPath = (Join-Path $env:USERPROFILE ".secrets\mb-worker.json"),
  [string]$TaskName = "mb-worker"
)

$ErrorActionPreference = "Stop"
if (-not (Test-Path $BinSource)) { throw "Missing worker binary: $BinSource (run build.ps1 first)" }
if (-not (Test-Path $ConfigPath)) { throw "Missing worker config: $ConfigPath (see mailbox/README.md)" }

New-Item -ItemType Directory -Force -Path $TargetDir | Out-Null
$BinDst = Join-Path $TargetDir "mb-worker.exe"
Get-Process -Name "mb-worker" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 300
Copy-Item -Force $BinSource $BinDst

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if ($isAdmin) {
  $Action = New-ScheduledTaskAction -Execute $BinDst -Argument "-config `"$ConfigPath`""
  $Trigger = New-ScheduledTaskTrigger -AtStartup
  $Settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit (New-TimeSpan -Seconds 0) `
    -RestartCount 999 `
    -RestartInterval (New-TimeSpan -Minutes 1) `
    -MultipleInstances IgnoreNew
  $CurrentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
  $Principal = New-ScheduledTaskPrincipal -UserId $CurrentUser -LogonType S4U -RunLevel Highest
  Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
  Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Settings $Settings -Principal $Principal -Force | Out-Null
  Start-ScheduledTask -TaskName $TaskName
  Get-ScheduledTask -TaskName $TaskName | Select-Object TaskName, State
} else {
  # Non-elevated user mode: HKCU Run autostart (windowless -H=windowsgui binary, zero console window, no UAC)
  $RunKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
  $LogPath = Join-Path $TargetDir "mb-worker.log"
  $cmdLine = "`"$BinDst`" -config `"$ConfigPath`" -log `"$LogPath`""
  try {
    Set-ItemProperty -Path $RunKey -Name $TaskName -Value $cmdLine
    Write-Host "Registered HKCU Run autostart: $TaskName"
  } catch {
    Write-Warning "Could not write HKCU Run key ($_); starting process for current session only."
  }
  $res = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = $cmdLine }
  if ($res.ReturnValue -ne 0) {
    Start-Process -FilePath $BinDst -ArgumentList "-config","`"$ConfigPath`"","-log","`"$LogPath`"" -WindowStyle Hidden
  }
  Start-Sleep -Milliseconds 600
  Get-Process -Name "mb-worker" -ErrorAction SilentlyContinue | Select-Object Name, Id
}
