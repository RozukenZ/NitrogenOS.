param(
    [switch]$Release
)

$ErrorActionPreference = "Stop"

Write-Host "[NitrogenOS] Building nitrogen-kernel for aarch64-unknown-none..." -ForegroundColor Cyan

if ($Release) {
    cargo build -p nitrogen-kernel --bin nitrogen-kernel --target aarch64-unknown-none --release
} else {
    cargo build -p nitrogen-kernel --bin nitrogen-kernel --target aarch64-unknown-none
}
if ($LASTEXITCODE -ne 0) {
    throw "Build nitrogen-kernel (aarch64) gagal dengan exit code $LASTEXITCODE"
}
