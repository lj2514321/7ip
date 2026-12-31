<#
.SYNOPSIS
  Register zipp Win11 top-level Explorer Context Menu (Sparse Package) using Developer Mode.
#>
param(
    [string]$DistDir = (Resolve-Path (Join-Path $PSScriptRoot "..\dist")).Path
)

$ErrorActionPreference = "Stop"
$manifestSrc = Join-Path $PSScriptRoot "..\packaging\win11-context-menu\AppxManifest.xml"
$dllPath = Join-Path $DistDir "zipp_shell_ext.dll"

if (-not (Test-Path $dllPath)) {
    throw "Missing $dllPath. Run 'cargo build --release -p zipp-shell-ext' and copy to dist/ first."
}

$devMode = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock" -ErrorAction SilentlyContinue).AllowDevelopmentWithoutDevLicense
if ($devMode -ne 1) {
    Write-Warning "Developer Mode is not enabled. Loose registration requires Developer Mode or a signed Sparse Package (.msix)."
}

$manifestDst = Join-Path $DistDir "AppxManifest.xml"
Copy-Item $manifestSrc $manifestDst -Force

# Ensure minimal placeholder logo assets exist if not yet customized.
$assetsDir = Join-Path $DistDir "Assets"
New-Item -ItemType Directory -Force -Path $assetsDir | Out-Null
python -c "
import struct, zlib
from pathlib import Path
def make_png(path, size):
    raw = b''.join(b'\x00' + b'\x25\x63\xeb\xff' * size for _ in range(size))
    def chunk(tag, data):
        return struct.pack('>I', len(data)) + tag + data + struct.pack('>I', zlib.crc32(tag + data) & 0xffffffff)
    ihdr = struct.pack('>IIBBBBB', size, size, 8, 6, 0, 0, 0)
    png = b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', ihdr) + chunk(b'IDAT', zlib.compress(raw)) + chunk(b'IEND', b'')
    path.write_bytes(png)
d = Path(r'$assetsDir')
for name, sz in [('StoreLogo.png', 50), ('Square44x44Logo.png', 44), ('Square150x150Logo.png', 150)]:
    p = d / name
    if not p.exists():
        make_png(p, sz)
"

Add-AppxPackage -Register $manifestDst -ExternalLocation $DistDir
Write-Host "Registered zipp Win11 top-level context menu from $DistDir"
Write-Host "To uninstall, run: .\scripts\unregister_win11_menu.ps1"
