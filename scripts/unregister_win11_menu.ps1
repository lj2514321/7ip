$ErrorActionPreference = "Stop"
$pkg = Get-AppxPackage -Name "7ip.win11.contextmenu" -ErrorAction SilentlyContinue
if ($pkg) {
    Remove-AppxPackage -Package $pkg.PackageFullName
    Write-Host "Removed $($pkg.PackageFullName)"
} else {
    Write-Host "7ip.win11.contextmenu is not registered."
}
