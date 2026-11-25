$ErrorActionPreference = "Stop"

Write-Host "[NitrogenOS Mobile ARM64] Building RELEASE kernel image for Smartphone ARM64..." -ForegroundColor Cyan
& "$PSScriptRoot\build-aarch64.ps1" -Release

$kernelElf = "target\aarch64-unknown-none\release\nitrogen-kernel"
$outImage = "target\aarch64-unknown-none\release\nitrogen-kernel.bin"

$sysroot = (rustc --print sysroot).Trim()
$objcopy = Get-ChildItem -Path "$sysroot\lib\rustlib" -Filter "llvm-objcopy.exe" -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty FullName
if (-not $objcopy) {
    throw "llvm-objcopy.exe tidak ditemukan di sysroot Rust (pasang komponen llvm-tools-preview)."
}

& $objcopy -O binary $kernelElf $outImage
if ($LASTEXITCODE -ne 0) {
    throw "llvm-objcopy gagal dengan exit code $LASTEXITCODE"
}

# Verify official 64-byte ARM64 Linux/Android Image magic `"ARM\x64"` at offset 0x38!
$bytes = [System.IO.File]::ReadAllBytes((Join-Path (Get-Location) $outImage))
if ($bytes.Length -lt 64) {
    throw "Image terlalu kecil (< 64 byte)!"
}
$magic = [System.BitConverter]::ToUInt32($bytes, 0x38)
if ($magic -ne 0x644D5241) {
    throw ("Magic ARM64 header salah di offset 0x38: 0x{0:X8} (expected 0x644D5241)" -f $magic)
}

$hash = (Get-FileHash -Algorithm SHA256 $outImage).Hash
Write-Host ""
Write-Host "====================================================" -ForegroundColor Green
Write-Host "  NitrogenOS ARM64 Smartphone Image READY!" -ForegroundColor Green
Write-Host "====================================================" -ForegroundColor Green
Write-Host ("  Output Path : {0}" -f $outImage)
Write-Host ("  Binary Size : {0} bytes ({1:N1} KiB)" -f $bytes.Length, ($bytes.Length / 1024))
Write-Host ("  ARM64 Magic : 0x{0:X8} (ARM\x64 VALID)" -f $magic)
Write-Host ("  Load Offset : 0x40080000 (text_offset=0x80000)")
Write-Host ("  SHA-256     : {0}" -f $hash)
