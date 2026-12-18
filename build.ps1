<#
.SYNOPSIS
  Cross-compile zero-dependency static binaries for mb-relay, mb-worker, and mb CLI.
#>
param(
  [string]$GoExe = ""
)
$ErrorActionPreference = "Stop"

if (-not $GoExe -or -not (Test-Path $GoExe)) {
  $candidates = @(
    
    
    
    "C:\Program Files\Go\bin\go.exe"
  )
  foreach ($c in $candidates) {
    if (Test-Path $c) { $GoExe = $c; break }
  }
}
if (-not $GoExe) { $GoExe = "go" }

$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$Dist = Join-Path $Root "dist"
New-Item -ItemType Directory -Force -Path $Dist | Out-Null

$targets = @(
  @{ GOOS = "linux";   GOARCH = "amd64"; Bin = "mb-relay";  Pkg = "./cmd/mb-relay";  Out = "mb-relay-linux-amd64" },
  @{ GOOS = "linux";   GOARCH = "amd64"; Bin = "mb-tproxy"; Pkg = "./cmd/mb-tproxy"; Out = "mb-tproxy-linux-amd64" },
  @{ GOOS = "linux";   GOARCH = "amd64"; Bin = "mb-worker"; Pkg = "./cmd/mb-worker"; Out = "mb-worker-linux-amd64" },
  @{ GOOS = "linux";   GOARCH = "amd64"; Bin = "mb";        Pkg = "./cmd/mb";        Out = "mb-linux-amd64" },
  @{ GOOS = "windows"; GOARCH = "amd64"; Bin = "mb-relay";  Pkg = "./cmd/mb-relay";  Out = "mb-relay-windows-amd64.exe" },
  @{ GOOS = "windows"; GOARCH = "amd64"; Bin = "mb-worker"; Pkg = "./cmd/mb-worker"; Out = "mb-worker-windows-amd64.exe" },
  @{ GOOS = "windows"; GOARCH = "amd64"; Bin = "mb";        Pkg = "./cmd/mb";        Out = "mb-windows-amd64.exe" }
)

Push-Location $Root
try {
  foreach ($t in $targets) {
    $env:CGO_ENABLED = "0"
    $env:GOOS = $t.GOOS
    $env:GOARCH = $t.GOARCH
    $outPath = Join-Path $Dist $t.Out
    $gitVer = (git describe --tags --exact-match 2>$null); if (-not $gitVer) { $gitVer = "dev" }
    $gitSha = (git rev-parse --short HEAD 2>$null); if (-not $gitSha) { $gitSha = "none" }
    $verFlags = "-X github.com/nieyuanhong/mb/internal/version.Version=$gitVer -X github.com/nieyuanhong/mb/internal/version.Commit=$gitSha"
    $ldflags = "-s -w $verFlags"
    if ($t.GOOS -eq "windows" -and ($t.Bin -eq "mb-worker" -or $t.Bin -eq "mb-relay")) {
      $ldflags = "-s -w -H=windowsgui $verFlags"
    }
    Write-Host "Building $($t.Out)..."
    & $GoExe build -trimpath -ldflags $ldflags -o $outPath $t.Pkg
    if ($LASTEXITCODE -ne 0) { throw "Build failed for $($t.Out)" }
  }
  Get-ChildItem $Dist | Select-Object Name, @{n='SizeMB';e={[math]::Round($_.Length/1MB, 2)}}
} finally {
  Pop-Location
}
