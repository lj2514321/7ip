<#
.SYNOPSIS
  Build release binaries and assemble the portable `dist/` package.
#>
param(
    [string]$SevenZipDll = "C:\Program Files\NVIDIA Corporation\NVIDIA App\7z.dll"
)

$ErrorActionPreference = "Stop"
$root = Resolve-Path (Join-Path $PSScriptRoot "..")
$dist = Join-Path $root "dist"

Push-Location $root
try {
    cargo build --release --workspace
    New-Item -ItemType Directory -Force -Path (Join-Path $dist "lib") | Out-Null
    New-Item -ItemType Directory -Force -Path (Join-Path $dist "Assets") | Out-Null

    Copy-Item (Join-Path $root "target\release\zipp-app.exe") (Join-Path $dist "zipp-app.exe") -Force
    Copy-Item (Join-Path $root "target\release\zipp-cli.exe") (Join-Path $dist "zipp-cli.exe") -Force
    Copy-Item (Join-Path $root "target\release\zipp_shell_ext.dll") (Join-Path $dist "zipp_shell_ext.dll") -Force
    if (Test-Path $SevenZipDll) {
        Copy-Item $SevenZipDll (Join-Path $dist "lib\7z.dll") -Force
    } else {
        Write-Warning "7z.dll not found at $SevenZipDll — copy official 7z.dll to dist\lib\7z.dll manually."
    }
    Copy-Item (Join-Path $root "packaging\win11-context-menu\AppxManifest.xml") (Join-Path $dist "AppxManifest.xml") -Force
    Copy-Item (Join-Path $root "packaging\win11-context-menu\Assets\*.png") (Join-Path $dist "Assets") -Force
    Copy-Item (Join-Path $root "docs\THIRD_PARTY_NOTICES.md") (Join-Path $dist "THIRD_PARTY_NOTICES.md") -Force

    Write-Host "Assembled portable distribution in $dist"
    Get-ChildItem $dist -Recurse -File | ForEach-Object {
        "  $($_.FullName.Substring($dist.Length + 1)) | $([math]::Round($_.Length / 1KB, 1)) KB"
    }
} finally {
    Pop-Location
}
