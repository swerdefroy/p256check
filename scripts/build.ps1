# Builds portable p256check binaries into dist/, each with a .sha256 file.
#
# Usage (from any folder; Windows PowerShell 5.1 or PowerShell 7 on any OS):
#   powershell -File scripts/build.ps1                          # the 5 release targets
#   powershell -File scripts/build.ps1 -Targets windows/amd64   # some targets only
#
# Release names: p256check.exe (windows/amd64), p256check-windows-arm64.exe,
# p256check-<os>-<arch> otherwise. Static binaries (CGO_ENABLED=0), no local
# paths (-trimpath), version taken from `git describe` (tag v… when building a
# tagged commit, "-dirty" if the working tree has changes).
param(
    [string[]]$Targets = @('windows/amd64', 'linux/amd64', 'linux/arm64', 'darwin/amd64', 'darwin/arm64')
)
$ErrorActionPreference = 'Stop'
# With -File, "a,b" arrives as one string: split it.
$Targets = @($Targets | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
Set-Location (Split-Path -Parent $PSScriptRoot)

$version = (git describe --tags --always --dirty 2>$null)
if (-not $version) { $version = 'dev' }
if ($version -like '*-dirty') {
    Write-Warning "arbre de travail modifié : la version sera $version"
}

New-Item -ItemType Directory -Force dist | Out-Null
$saved = @{ GOOS = $env:GOOS; GOARCH = $env:GOARCH; CGO_ENABLED = $env:CGO_ENABLED }
try {
    foreach ($t in $Targets) {
        $os, $arch = $t -split '/', 2
        if (-not $arch) { throw "cible invalide « $t » (attendu : système/architecture, ex. linux/amd64)" }
        $name = switch ("$os/$arch") {
            'windows/amd64' { 'p256check.exe'; break }
            { $os -eq 'windows' } { "p256check-$os-$arch.exe"; break }
            default { "p256check-$os-$arch" }
        }
        $out = Join-Path 'dist' $name

        $env:GOOS = $os
        $env:GOARCH = $arch
        $env:CGO_ENABLED = '0'
        go build -trimpath -ldflags "-s -w -X main.version=$version" -o $out ./cmd/p256check
        if ($LASTEXITCODE -ne 0) { throw "go build a échoué pour $t ($LASTEXITCODE)" }

        # Same format as sha256sum: "<hash>  <name>", LF, no BOM.
        $hash = (Get-FileHash -Algorithm SHA256 $out).Hash.ToLower()
        [IO.File]::WriteAllText((Join-Path (Get-Location) "$out.sha256"), "$hash  $name`n")
        $size = [math]::Round((Get-Item $out).Length / 1MB, 1)
        Write-Host ("{0,-28} {1,5} Mio  {2}" -f $out, $size, $hash)
    }
} finally {
    foreach ($k in $saved.Keys) {
        if ($null -eq $saved[$k]) { Remove-Item "Env:$k" -ErrorAction SilentlyContinue }
        else { Set-Item "Env:$k" $saved[$k] }
    }
}
Write-Host "Version $version"
