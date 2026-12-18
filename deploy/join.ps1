<#
.SYNOPSIS
  One-step join script for any new Windows node (silent, windowless, auto-start).
.EXAMPLE
  .\join.ps1 -Invite "mbjoin_..."
#>
param(
  [Parameter(Mandatory = $true)]
  [string]$Invite,
  [string]$WorkerBin = "",
  [string]$TargetDir = "$env:LOCALAPPDATA\mb"
)

$ErrorActionPreference = "Stop"
if (-not $Invite.StartsWith("mbjoin_")) {
  throw "Invalid invite token (must start with mbjoin_)"
}

$b64 = $Invite.Substring(7).Replace("-", "+").Replace("_", "/")
switch ($b64.Length % 4) {
  2 { $b64 += "==" }
  3 { $b64 += "=" }
}
$jsonText = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($b64))

$secDir = Join-Path $HOME ".secrets"
New-Item -ItemType Directory -Force -Path $secDir, $TargetDir | Out-Null
$cfgPath = Join-Path $secDir "mb-worker.json"
[System.IO.File]::WriteAllText($cfgPath, $jsonText + "`n", (New-Object System.Text.UTF8Encoding($false)))

$binDst = Join-Path $TargetDir "mb-worker.exe"
Get-Process -Name "mb-worker" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 300

if ($WorkerBin -and (Test-Path $WorkerBin)) {
  Copy-Item -Force $WorkerBin $binDst
} elseif (Test-Path (Join-Path $PSScriptRoot "..\dist\mb-worker-windows-amd64.exe")) {
  Copy-Item -Force (Join-Path $PSScriptRoot "..\dist\mb-worker-windows-amd64.exe") $binDst
} elseif (Get-Command gh -ErrorAction SilentlyContinue) {
  & gh release download latest -R nieyuanhong/mb -p "mb-worker-windows-amd64.exe" -O $binDst --clobber
} else {
  throw "Provide -WorkerBin path to mb-worker-windows-amd64.exe (or install/auth gh CLI)."
}

$installer = Join-Path $PSScriptRoot "windows\install-worker.ps1"
if (Test-Path $installer) {
  & $installer -BinSource $binDst -TargetDir $TargetDir -ConfigPath $cfgPath -TaskName "mb-worker"
} else {
  $logPath = Join-Path $TargetDir "mb-worker.log"
  $cmdLine = "`"$binDst`" -config `"$cfgPath`" -log `"$logPath`""
  Set-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -Name "mb-worker" -Value $cmdLine
  Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = $cmdLine } | Out-Null
}
Write-Host "Joined mailbox group successfully!"
