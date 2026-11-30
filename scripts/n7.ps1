<#
.SYNOPSIS
  NitrogenOS Stage-71 Unified Developer CLI (`scripts/n7.ps1`) — Open Ecosystem SDK Tool!
.DESCRIPTION
  Engine-agnostic developer CLI for NitrogenOS & N7 Kit (supports Aura UI, Vulkan 1.2, OpenGL ES 3.2,
  Direct Surface, & any custom C/C++/Rust renderer!):
    .\scripts\n7.ps1 doctor                      - Verify Rust targets, QEMU, & Kernel ELF headroom
    .\scripts\n7.ps1 build                       - Compile Kernel + N7 SDK + all native .app bundles
    .\scripts\n7.ps1 pack                        - Package native ARM64 .app bundles (n7-pack.ps1 -All)
    .\scripts\n7.ps1 test [suite]                - Run workspace integration tests
    .\scripts\n7.ps1 stress [stage_test_name]    - Run --release stress benchmark with --nocapture
    .\scripts\n7.ps1 run                         - Launch Orange Pi 5 RK3588S QEMU simulator
    .\scripts\n7.ps1 new <Name> [vulkan|gles|aura] - Scaffold a new open-backend .app project
#>

param(
    [Parameter(Position = 0)]
    [ValidateSet("doctor", "build", "pack", "test", "stress", "run", "new", "bridge", "sim", "sign", "help")]
    [string]$Command = "help",

    [Parameter(Position = 1)]
    [string]$Arg1 = "",

    [Parameter(Position = 2)]
    [string]$Arg2 = "aura"
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $RepoRoot

try {
    switch ($Command) {
        "doctor" {
            Write-Host "=== N7 Kit Developer Doctor (NitrogenOS Open Ecosystem) ===" -ForegroundColor Cyan
            $rustcVer = (rustc --version)
            $cargoVer = (cargo --version)
            $targets = (rustup target list --installed)
            $hasAarch64 = ($targets -contains "aarch64-unknown-none")
            $hasX86 = ($targets -contains "x86_64-unknown-none")
            $qemuCmd = Get-Command qemu-system-aarch64 -ErrorAction SilentlyContinue
            $elfPath = Join-Path $RepoRoot "target\aarch64-unknown-none\release\nitrogen-kernel"

            Write-Host "  rustc  : $rustcVer" -ForegroundColor Green
            Write-Host "  cargo  : $cargoVer" -ForegroundColor Green
            Write-Host ("  aarch64: {0}" -f ($(if ($hasAarch64) { "OK (aarch64-unknown-none)" } else { "MISSING - run: rustup target add aarch64-unknown-none" }))) -ForegroundColor $(if ($hasAarch64) { "Green" } else { "Red" })
            Write-Host ("  x86_64 : {0}" -f ($(if ($hasX86) { "OK (x86_64-unknown-none)" } else { "OPTIONAL" }))) -ForegroundColor $(if ($hasX86) { "Green" } else { "Yellow" })
            Write-Host ("  QEMU   : {0}" -f ($(if ($qemuCmd) { $qemuCmd.Source } else { "Check scripts/run-qemu-aarch64.ps1 path" }))) -ForegroundColor $(if ($qemuCmd) { "Green" } else { "Yellow" })
            if (Test-Path $elfPath) {
                $sz = (Get-Item $elfPath).Length
                $mib = [Math]::Round($sz / 1048576.0, 2)
                # KODE LAMA STAGE-61..88: $headroom = [Math]::Round((8388608 - $sz) / 1048576.0, 2) # 8.00 MiB
                # STAGE-89: Jendela Kernel EL1 diperluas 4x ke 32.00 MiB (0x4000_0000..0x41FF_FFFF)!
                $headroom = [Math]::Round((33554432 - $sz) / 1048576.0, 2)
                Write-Host "  Kernel : $sz bytes ($mib MiB / 32.00 MiB | $headroom MiB free)" -ForegroundColor Cyan
            } else {
                Write-Host "  Kernel : Not built yet (run: .\scripts\n7.ps1 build)" -ForegroundColor Yellow
            }
            Write-Host "  Gfx ABI: Open Engine-Agnostic (Aura 2D | Vulkan 1.2 | OpenGL ES 3.2 | DirectSurface | Compute)" -ForegroundColor Cyan
        }
        "build" {
            Write-Host "[n7] Building NitrogenOS Kernel + N7 Kit SDK + Native Apps (aarch64-unknown-none --release)..." -ForegroundColor Cyan
            cargo build --release --target aarch64-unknown-none -p nitrogen-kernel -p n7-abi -p n-core -p aura-ui -p calculator-app -p nitrogen-suite
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
            Write-Host "[n7] Build complete!" -ForegroundColor Green
        }
        "pack" {
            Write-Host "[n7] Packaging all native .app bundles..." -ForegroundColor Cyan
            & (Join-Path $PSScriptRoot "n7-pack.ps1") -All
        }
        "test" {
            if ($Arg1) {
                cargo test --test $Arg1
            } else {
                cargo test -j 4
            }
        }
        "stress" {
            $suite = if ($Arg1) { $Arg1 } else { "stage71_napp_v2_nfs3_open_gfx_cli" }
            Write-Host "[n7] Running --release stress benchmark: $suite" -ForegroundColor Cyan
            cargo test --release --test $suite -- --nocapture
        }
        "run" {
            & (Join-Path $PSScriptRoot "run-qemu-aarch64.ps1")
        }
        "bridge" {
            Write-Host "=== N7 Bridge CLI (Stage-88 adb-equivalent: push | pull | logcat | forward | profile) ===" -ForegroundColor Cyan
            cargo test --test stage88_host_simulator_bridge_store_and_chat -- --nocapture
        }
        "sim" {
            Write-Host "[n7] Running Desktop Host Simulator & Aura UI 2.0 Profiler..." -ForegroundColor Cyan
            cargo test --release --test stage88_host_simulator_bridge_store_and_chat -- --nocapture
        }
        "sign" {
            Write-Host "[n7] Verifying RFC 8032 Ed25519 NAPP v2 Package Signing Pipeline..." -ForegroundColor Cyan
            cargo test --release --test stage81_industry_crypto_x509_and_sha256_cert -- --nocapture
        }
        "new" {
            if (-not $Arg1) {
                Write-Host "Usage: .\scripts\n7.ps1 new <AppName> [vulkan|gles|aura]" -ForegroundColor Yellow
                exit 1
            }
            $safeName = ($Arg1 -replace '[^a-zA-Z0-9_-]', '').ToLower()
            $appDir = Join-Path $RepoRoot "apps\$safeName"
            if (Test-Path $appDir) {
                Write-Host "[n7] Error: Directory already exists: $appDir" -ForegroundColor Red
                exit 1
            }
            New-Item -ItemType Directory -Path (Join-Path $appDir "src") -Force | Out-Null
            $backendEnum = switch ($Arg2.ToLower()) {
                "vulkan" { "N7GfxBackend::Vulkan12" }
                "gles"   { "N7GfxBackend::OpenGles32" }
                "direct" { "N7GfxBackend::DirectFramebuffer" }
                default  { "N7GfxBackend::AuraUi2D" }
            }
            @"
[package]
name = "$safeName"
version = "0.1.0"
edition = "2021"

[dependencies]
n7-abi = { path = "../../sdk/n7-abi" }
n-core = { path = "../../sdk/n-core" }
aura-ui = { path = "../../sdk/aura-ui" }
"@ | Set-Content (Join-Path $appDir "Cargo.toml") -Encoding UTF8
            @"
#![no_std]

use n7_abi::{N7GfxBackend, N7GfxCommandPacket};
use n_core::gfx::NGfx;

pub fn init_open_renderer() -> i64 {
    let caps = NGfx::query_caps();
    let _ = caps;
    let ctx_id = NGfx::create_context($backendEnum, 32);
    if ctx_id > 0 {
        let pkt = N7GfxCommandPacket::new(ctx_id as u32, $backendEnum, 1, 64);
        return NGfx::submit(&pkt);
    }
    ctx_id
}
"@ | Set-Content (Join-Path $appDir "src\lib.rs") -Encoding UTF8
            Write-Host "[n7] Created open-backend .app scaffold at $appDir (backend=$backendEnum)!" -ForegroundColor Green
        }
        default {
            Write-Host "NitrogenOS N7 Kit CLI (`scripts/n7.ps1`):" -ForegroundColor Cyan
            Write-Host "  .\scripts\n7.ps1 doctor                       Check toolchain, targets & ELF size"
            Write-Host "  .\scripts\n7.ps1 build                        Build Kernel + SDK + Apps (ARM64 release)"
            Write-Host "  .\scripts\n7.ps1 pack                         Package all .app bundles"
            Write-Host "  .\scripts\n7.ps1 test [suite]                 Run integration test suite(s)"
            Write-Host "  .\scripts\n7.ps1 stress [suite]               Run --release stress benchmark"
            Write-Host "  .\scripts\n7.ps1 run                          Boot NitrogenOS in QEMU Orange Pi 5"
            Write-Host "  .\scripts\n7.ps1 new <Name> [vulkan|gles|aura] Scaffold a new open-backend .app"
        }
    }
} finally {
    Pop-Location
}
