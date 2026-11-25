param(
    [switch]$Release
)

$ErrorActionPreference = "Stop"

Write-Host "[NitrogenOS] Building nitrogen-kernel for x86_64-unknown-none..." -ForegroundColor Cyan

if ($Release) {
    cargo build -p nitrogen-kernel --bin nitrogen-kernel --target x86_64-unknown-none --release
} else {
    cargo build -p nitrogen-kernel --bin nitrogen-kernel --target x86_64-unknown-none
}
if ($LASTEXITCODE -ne 0) {
    throw "Build nitrogen-kernel (x86_64) gagal dengan exit code $LASTEXITCODE"
}
