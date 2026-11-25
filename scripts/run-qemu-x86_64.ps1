param(
    [switch]$Release
)

$ErrorActionPreference = "Stop"

& "$PSScriptRoot\build-x86_64.ps1" -Release:$Release

$profileDir = if ($Release) { "release" } else { "debug" }
$kernelBin = "target\x86_64-unknown-none\$profileDir\nitrogen-kernel"

Write-Host "[NitrogenOS] Launching QEMU x86_64 (serial console - tekan Ctrl+C untuk keluar)..." -ForegroundColor Cyan
qemu-system-x86_64 `
    -machine q35 `
    -m 128M `
    -nographic `
    -serial stdio `
    -monitor none `
    -no-reboot `
    -kernel $kernelBin
