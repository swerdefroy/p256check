# Builds a portable Windows binary: dist/p256check.exe (+ .sha256).
# Usage (from the repository root): powershell -File scripts/build_windows.ps1 [-Arch amd64|arm64]
param(
    [ValidateSet('amd64', 'arm64')]
    [string]$Arch = 'amd64'
)
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path -Parent $PSScriptRoot)

$version = (git describe --tags --always --dirty 2>$null)
if (-not $version) { $version = 'dev' }

New-Item -ItemType Directory -Force dist | Out-Null
$suffix = if ($Arch -eq 'amd64') { '' } else { "-$Arch" }
$out = "dist/p256check$suffix.exe"

$env:GOOS = 'windows'
$env:GOARCH = $Arch
$env:CGO_ENABLED = '0'
try {
    go build -trimpath -ldflags "-s -w -X main.version=$version" -o $out ./cmd/p256check
    if ($LASTEXITCODE -ne 0) { throw "go build a échoué ($LASTEXITCODE)" }
} finally {
    Remove-Item Env:GOOS, Env:GOARCH, Env:CGO_ENABLED -ErrorAction SilentlyContinue
}

$hash = (Get-FileHash -Algorithm SHA256 $out).Hash.ToLower()
$name = Split-Path -Leaf $out
[IO.File]::WriteAllText((Join-Path (Get-Location) "$out.sha256"), "$hash  $name`n")
$size = [math]::Round((Get-Item $out).Length / 1MB, 1)
Write-Host "$out ($size Mio, version $version)"
Write-Host "SHA-256 : $hash"
