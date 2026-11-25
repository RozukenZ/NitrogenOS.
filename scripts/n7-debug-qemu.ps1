<#
.SYNOPSIS
    N7 Kit QEMU ARM64 GDB Remote Debugger Launcher (`n7-debug-qemu.ps1`).
    Boots NitrogenOS (Orange Pi 5 RK3588S profile) paused at CPU reset with GDB stub on localhost:1234!
#>
param(
    [int]$GdbPort = 1234,
    [switch]$NoWait
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $RepoRoot

Write-Host "[N7 Debugger] Building ARM64 NitrogenOS kernel (with DWARF debug info)..." -ForegroundColor Cyan
cargo build --release --target aarch64-unknown-none -p nitrogen-kernel
if ($LASTEXITCODE -ne 0) { Pop-Location; exit $LASTEXITCODE }

$KernelElf = Join-Path $RepoRoot "target\aarch64-unknown-none\release\nitrogen-kernel"
$QemuExe = (Get-Command "qemu-system-aarch64.exe" -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty Source)
if (-not $QemuExe) {
    $QemuExe = "C:\Program Files\qemu\qemu-system-aarch64.exe"
}

Write-Host ""
Write-Host "=== N7 KIT GDB REMOTE DEBUGGER READY ===" -ForegroundColor Green
Write-Host "  GDB Stub Port : tcp::${GdbPort}" -ForegroundColor Yellow
Write-Host "  Kernel ELF    : $KernelElf" -ForegroundColor Yellow
Write-Host "  Attach via    : gdb-multiarch `"$KernelElf`" -ex `"target remote localhost:$GdbPort`" -ex `"hb nitrogen_kernel_main`" -ex `"c`"" -ForegroundColor White
Write-Host "  App Symbols   : add-symbol-file target/aarch64-unknown-none/release/calculator-el0 0x00400000" -ForegroundColor White
Write-Host ""

$argsList = @(
    "-M", "virt",
    "-cpu", "cortex-a76",
    "-smp", "8",
    "-m", "8192M",
    "-nographic",
    "-kernel", $KernelElf,
    "-gdb", "tcp::${GdbPort}"
)
if (-not $NoWait) {
    $argsList += "-S"
}

& $QemuExe @argsList
Pop-Location
