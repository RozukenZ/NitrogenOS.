# NitrogenOS Stage-32 QEMU Windows Launcher — Orange Pi 5 (Rockchip RK3588S) Hardware Simulation!
# Target Hardware Fixed:
# - Mainboard : Orange Pi 5 (8GB LPDDR4/4X, PCB 62x100mm, 46g)
# - SoC       : Rockchip RK3588S (8nm LP)
# - CPU       : 8-Core 64-bit big.LITTLE (4x Cortex-A76 @ 2.4GHz + 4x Cortex-A55 @ 1.8GHz) -> QEMU `-cpu cortex-a76 -smp 8`
# - GPU & AI  : ARM Mali-G610 MP4 (Vulkan 1.2 / GLES 3.2) + NPU 6 TOPS (INT4/INT8/INT16)
# - Build     : Default `-Release` (`opt-level = 3` + LTO) supaya FHD 1080x1920 jauh lebih mulus!

param(
    [switch]$Debug,
    [switch]$Headless,
    [switch]$Sdl,
    [switch]$Dsound,
    [int]$RamMb = 8192
)

$ErrorActionPreference = "Stop"

# KODE LAMA STAGE-26..31 (DIKOMEN BUAT BELAJAR — JANGAN DIHAPUS!):
# -cpu cortex-a57 -smp 4 -m 512M (dan default build debug opt-level=1)
# KENAPA DIGANTI DI STAGE-32:
# 1. Target hardware permanen adalah Orange Pi 5 (Rockchip RK3588S): 8-Core Cortex-A76 + 8GB RAM (8192M).
# 2. Default build dinaikkan ke Release (`opt-level = 3`) supaya loop piksel FHD 1080x1920 5x-7x lebih cepat!
$useRelease = -not $Debug
& "$PSScriptRoot\build-aarch64.ps1" -Release:$useRelease

$profileDir = if ($useRelease) { "release" } else { "debug" }
$kernelElf = "target\aarch64-unknown-none\$profileDir\nitrogen-kernel"
$kernelImage = "target\aarch64-unknown-none\$profileDir\nitrogen-kernel.bin"
$diskImage = "target\nitrogen-storage.img"

# Create a 4 MiB persistent virtual smartphone storage disk if not yet present
if (-not (Test-Path $diskImage)) {
    Write-Host "[NitrogenOS RK3588S] Creating 4 MiB persistent storage disk ($diskImage)..." -ForegroundColor Green
    $fs = [System.IO.File]::Create((Join-Path (Get-Location) $diskImage))
    $fs.SetLength(4 * 1024 * 1024)
    $fs.Close()
}

# Convert ELF to raw ARM64 Smartphone `Image` (`"ARM\x64"` header) when llvm-objcopy is present
$bootTarget = $kernelElf
$sysroot = (rustc --print sysroot).Trim()
$objcopy = Get-ChildItem -Path "$sysroot\lib\rustlib" -Filter "llvm-objcopy.exe" -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty FullName

if ($objcopy) {
    Write-Host "[NitrogenOS RK3588S] Packing raw ARM64 Image ($profileDir, opt-level=3) -> live 8GB FDT in x0..." -ForegroundColor Green
    & $objcopy -O binary $kernelElf $kernelImage
    $bootTarget = $kernelImage
} else {
    Write-Host "[NitrogenOS RK3588S] llvm-objcopy not found; booting ELF fallback..." -ForegroundColor Yellow
}

$qemuCmd = Get-Command qemu-system-aarch64 -ErrorAction SilentlyContinue
if ($qemuCmd) {
    $qemuExe = $qemuCmd.Source
} elseif (Test-Path "C:\Program Files\qemu\qemu-system-aarch64.exe") {
    $qemuExe = "C:\Program Files\qemu\qemu-system-aarch64.exe"
} elseif (Test-Path "C:\Program Files (x86)\qemu\qemu-system-aarch64.exe") {
    $qemuExe = "C:\Program Files (x86)\qemu\qemu-system-aarch64.exe"
} else {
    throw "qemu-system-aarch64 tidak ditemukan di PATH maupun 'C:\Program Files\qemu'. Install QEMU atau tambahkan foldernya ke PATH."
}

$ramArg = "${RamMb}M"

# Stage-49: Pre-load real packed user video (`assets/packed/video_douyin2026.nvid`) directly into
# Orange Pi 5 Media RAM @ 0x4900_0000 via QEMU generic loader (0 bytes added to kernel ELF!).
$videoPack = "assets\packed\video_douyin2026.nvid"
$mediaLoaderArgs = @()
if (Test-Path $videoPack) {
    $packMb = [math]::Round((Get-Item $videoPack).Length / 1MB, 2)
    Write-Host "[Orange Pi 5 / RK3588S Sim] Real User Video NVID loaded @ 0x4900_0000 ($videoPack, $packMb MiB)" -ForegroundColor Green
    $mediaLoaderArgs = @("-device", "loader,file=$videoPack,addr=0x49000000,force-raw=on")
}

if ($Headless) {
    Write-Host "[Orange Pi 5 / RK3588S Sim] Headless Mode: 8x Cortex-A76 SMP, $ramArg RAM, GICv2, VirtIO-Blk/Net (Ctrl+C keluar)..." -ForegroundColor Cyan
    & $qemuExe `
        -machine virt,gic-version=2 `
        -cpu cortex-a76 `
        -smp 8,sockets=1,cores=8,threads=1 `
        -m $ramArg `
        -global virtio-mmio.force-legacy=false `
        @mediaLoaderArgs `
        -drive "file=$diskImage,if=none,format=raw,id=hd0" `
        -device virtio-blk-device,drive=hd0 `
        -netdev user,id=net0 `
        -device virtio-net-device,netdev=net0,mac=52:54:00:4e:4f:53 `
        -nographic `
        -serial stdio `
        -monitor none `
        -no-reboot `
        -kernel $bootTarget
} else {
    Write-Host "[Orange Pi 5 / RK3588S Sim] FHD 1080x1920 | 8-Core Cortex-A76 SMP | $ramArg LPDDR4X | VirtIO-Sound Audio | Release opt=3 (Ctrl+C keluar)..." -ForegroundColor Cyan
    # KODE LAMA STAGE-32 (tanpa VirtIO-Sound — disimpan buat belajar!):
    # -device virtio-net-device,netdev=net0,mac=52:54:00:4e:4f:53
    # KODE LAMA STAGE-38..50 (DirectSound — disimpan buat belajar!):
    # -audiodev dsound,id=snd0
    # KENAPA DIGANTI KE SDL2 (WASAPI):
    # DirectSound (`dsound`) mengunci perangkat audio default saat QEMU pertama kali boot, sehingga jika
    # user pindah output Windows dari Headset -> Speaker di tengah jalan, suara hilang sampai restart.
    # Dengan `-audiodev sdl,id=snd0`, SDL2 di Windows memakai WASAPI yang mendukung hot-swap perangkat audio!
    $displayArg = if ($Sdl) { "sdl" } else { "gtk,zoom-to-fit=on" }
    $audioArg = if ($Dsound) { "dsound,id=snd0" } else { "sdl,id=snd0" }
    & $qemuExe `
        -machine virt,gic-version=2 `
        -cpu cortex-a76 `
        -smp 8,sockets=1,cores=8,threads=1 `
        -m $ramArg `
        -global virtio-mmio.force-legacy=false `
        -display $displayArg `
        -device ramfb `
        -device virtio-tablet-device `
        -audiodev $audioArg `
        -device virtio-sound-device,audiodev=snd0,streams=2 `
        @mediaLoaderArgs `
        -drive "file=$diskImage,if=none,format=raw,id=hd0" `
        -device virtio-blk-device,drive=hd0 `
        -netdev user,id=net0 `
        -device virtio-net-device,netdev=net0,mac=52:54:00:4e:4f:53 `
        -serial stdio `
        -monitor none `
        -no-reboot `
        -kernel $bootTarget
}
