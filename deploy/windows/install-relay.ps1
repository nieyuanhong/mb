<#
.SYNOPSIS
  Install Primary mb-relay (+ optional companion cloudflared Quick Tunnel) as Windows
  Scheduled Tasks (S4U when elevated) or HKCU Run entries, and open LAN/Tailnet-only firewall rule.
.EXAMPLE
  .\install-relay.ps1 -EnvFile "$HOME\.secrets\mb-relay.env" -CloudflaredExe "C:\Program Files\cloudflared\cloudflared.exe"
#>
param(
  [string]$BinSource = (Join-Path $PSScriptRoot "..\..\dist\mb-relay-windows-amd64.exe"),
  [string]$TargetDir = "$env:LOCALAPPDATA\mb",
  [string]$EnvFile = (Join-Path $env:USERPROFILE ".secrets\mb-relay.env"),
  [string]$RelayTaskName = "mb-relay",
  [string]$CloudflaredExe = "",
  [string]$TunnelTaskName = "mb-cloudflared",
  [string]$CfProtocol = "auto",
  [int]$Port = 18792,
  [int]$MetricsPort = 20241
)

$ErrorActionPreference = "Stop"
if (-not (Test-Path $BinSource)) { throw "Missing relay binary: $BinSource (run build.ps1 first)" }
if (-not (Test-Path $EnvFile)) { throw "Missing relay env file: $EnvFile (copy relay.env.example first)" }

New-Item -ItemType Directory -Force -Path $TargetDir | Out-Null
$BinDst = Join-Path $TargetDir "mb-relay.exe"
$RelayLog = Join-Path $TargetDir "mb-relay.log"

Get-Process -Name "mb-relay" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 300
Copy-Item -Force $BinSource $BinDst

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

# Auto-detect cloudflared if not explicitly passed
if (-not $CloudflaredExe) {
  $cmd = Get-Command cloudflared -ErrorAction SilentlyContinue
  if ($cmd) { $CloudflaredExe = $cmd.Source }
}

if ($isAdmin) {
  # Restrict inbound port 18792 to private LAN + Tailnet CGNAT ranges only (NEVER public WAN)
  $ruleName = "mb-relay-internal-$Port"
  Remove-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue
  New-NetFirewallRule `
    -DisplayName $ruleName `
    -Direction Inbound `
    -Action Allow `
    -Protocol TCP `
    -LocalPort $Port `
    -RemoteAddress @("127.0.0.1", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10") | Out-Null
  Write-Host "Configured LAN/Tailnet-only firewall rule: $ruleName"

  $CurrentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
  $Principal = New-ScheduledTaskPrincipal -UserId $CurrentUser -LogonType S4U -RunLevel Highest
  $Settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit (New-TimeSpan -Seconds 0) `
    -RestartCount 999 `
    -RestartInterval (New-TimeSpan -Minutes 1) `
    -MultipleInstances IgnoreNew
  $Trigger = New-ScheduledTaskTrigger -AtStartup

  $Action = New-ScheduledTaskAction -Execute $BinDst -Argument "-env `"$EnvFile`" -log `"$RelayLog`""
  Stop-ScheduledTask -TaskName $RelayTaskName -ErrorAction SilentlyContinue
  Register-ScheduledTask -TaskName $RelayTaskName -Action $Action -Trigger $Trigger -Settings $Settings -Principal $Principal -Force | Out-Null
  Start-ScheduledTask -TaskName $RelayTaskName
  Get-ScheduledTask -TaskName $RelayTaskName | Select-Object TaskName, State

  if ($CloudflaredExe -and (Test-Path $CloudflaredExe)) {
    $cfArgs = "tunnel --no-autoupdate --protocol $CfProtocol --metrics 127.0.0.1:$MetricsPort --url http://127.0.0.1:$Port"
    $cfAction = New-ScheduledTaskAction -Execute $CloudflaredExe -Argument $cfArgs
    Stop-ScheduledTask -TaskName $TunnelTaskName -ErrorAction SilentlyContinue
    Register-ScheduledTask -TaskName $TunnelTaskName -Action $cfAction -Trigger $Trigger -Settings $Settings -Principal $Principal -Force | Out-Null
    Start-ScheduledTask -TaskName $TunnelTaskName
    Get-ScheduledTask -TaskName $TunnelTaskName | Select-Object TaskName, State
  } else {
    Write-Warning "cloudflared.exe not found; skipped $TunnelTaskName task (install cloudflared and re-run with -CloudflaredExe)."
  }
} else {
  $RunKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
  $cmdLine = "`"$BinDst`" -env `"$EnvFile`" -log `"$RelayLog`""
  Set-ItemProperty -Path $RunKey -Name $RelayTaskName -Value $cmdLine
  Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = $cmdLine } | Out-Null
  Write-Host "Started mb-relay in user session (non-admin). Note: run elevated once to add LAN/Tailnet firewall rule for port $Port."
}

Start-Sleep -Seconds 1
try {
  $health = Invoke-RestMethod -Uri "http://127.0.0.1:$Port/health" -TimeoutSec 3
  Write-Host "mb-relay health: $($health | ConvertTo-Json -Compress)"
} catch {
  Write-Warning "mb-relay health check failed (check $RelayLog): $_"
}
