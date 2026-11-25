# N7 Kit Official Native ARM64 AOT `.app` Bundler (`scripts/n7-pack.ps1`)
# Stage-64/72 Upgrade: supports single-app, `-All` batch bundling, AND `-Format v2` Multi-Asset `NAPP v2`!

param(
    [string]$Package = "calculator-app",
    [string]$BinName = "calculator-el0",
    [string]$AppName = "Calculator.app",
    [string]$BundleId = "com.nitrogen.calculator",
    [string]$OutFile = "assets\apps\Calculator.app",
    [ValidateSet("v1", "v2")]
    [string]$Format = "v1",
    [uint32]$GfxMask = 1,
    [string]$AssetsDir = "",
    [switch]$All
)

$ErrorActionPreference = "Stop"

Add-Type -TypeDefinition @"
public static class N7Hash {
    public static uint Fnv1a(byte[] hdr, int hdrLen, byte[] payload) {
        unchecked {
            uint h = 0x811C9DC5u;
            for (int i = 0; i < hdrLen; i++) { h ^= hdr[i]; h *= 0x01000193u; }
            for (int i = 0; i < payload.Length; i++) { h ^= payload[i]; h *= 0x01000193u; }
            return h;
        }
    }
}
"@ -ErrorAction SilentlyContinue

function Invoke-N7PackOne {
    param([string]$Pkg, [string]$Bin, [string]$Name, [string]$Bid, [string]$Out)

    $linkerScript = (Resolve-Path "sdk\n7-toolchain\n7-app-aarch64.ld").Path
    Write-Host "[N7 Kit] Compiling Native ARM64 AOT ELF64 ($Pkg / $Bin) with strict W^X linker..." -ForegroundColor Cyan

    $prevRustFlags = $env:RUSTFLAGS
    try {
        $env:RUSTFLAGS = "-C link-arg=-T$linkerScript"
        cargo build --release --target aarch64-unknown-none -p $Pkg --bin $Bin
        if ($LASTEXITCODE -ne 0) {
            throw "Cargo ARM64 build gagal untuk $Pkg ($Bin)!"
        }
    } finally {
        $env:RUSTFLAGS = $prevRustFlags
    }

    $elfPath = "target\aarch64-unknown-none\release\$Bin"
    if (-not (Test-Path $elfPath)) {
        throw "ELF64 binary tidak ditemukan di $elfPath!"
    }
    $elfBytes = [System.IO.File]::ReadAllBytes((Resolve-Path $elfPath).Path)

    if ($elfBytes.Length -lt 64 -or $elfBytes[0] -ne 0x7F -or $elfBytes[1] -ne 0x45 -or $elfBytes[2] -ne 0x4C -or $elfBytes[3] -ne 0x46) {
        throw "Output bukan biner ELF64 valid!"
    }

    $hdr = New-Object byte[] 80
    [System.Text.Encoding]::ASCII.GetBytes("NAPP").CopyTo($hdr, 0)
    [System.BitConverter]::GetBytes([uint32]1).CopyTo($hdr, 4)

    $nameBytes = [System.Text.Encoding]::UTF8.GetBytes($Name)
    [System.Array]::Copy($nameBytes, 0, $hdr, 8, [math]::Min(24, $nameBytes.Length))

    $idBytes = [System.Text.Encoding]::UTF8.GetBytes($Bid)
    [System.Array]::Copy($idBytes, 0, $hdr, 32, [math]::Min(32, $idBytes.Length))

    [System.BitConverter]::GetBytes([uint32]0x00010000).CopyTo($hdr, 64)
    [System.BitConverter]::GetBytes([uint32]7).CopyTo($hdr, 68)
    [System.BitConverter]::GetBytes([uint32]$elfBytes.Length).CopyTo($hdr, 72)

    [uint32]$hash32 = [N7Hash]::Fnv1a($hdr, 76, $elfBytes)
    [System.BitConverter]::GetBytes($hash32).CopyTo($hdr, 76)

    $outDir = Split-Path -Parent $Out
    if ($outDir -and -not (Test-Path $outDir)) {
        New-Item -ItemType Directory -Path $outDir -Force | Out-Null
    }

    if ($Format -eq "v2") {
        # Stage-72 NAPP v2 Multi-Asset Container (`96B header + ELF64 + 32B*N asset table + asset blobs`)
        $assetFiles = @()
        if ($AssetsDir -and (Test-Path $AssetsDir)) {
            $assetFiles = Get-ChildItem -Path $AssetsDir -File | Select-Object -First 16
        }
        $assetCount = $assetFiles.Count
        $tableOff = 96 + $elfBytes.Length
        $tableLen = $assetCount * 32
        $totalBytes = $tableOff + $tableLen
        foreach ($af in $assetFiles) { $totalBytes += [int]$af.Length }

        $bundle = New-Object byte[] $totalBytes
        [System.Text.Encoding]::ASCII.GetBytes("NAPP").CopyTo($bundle, 0)
        [System.BitConverter]::GetBytes([uint32]2).CopyTo($bundle, 4)
        [System.Array]::Copy($nameBytes, 0, $bundle, 8, [math]::Min(24, $nameBytes.Length))
        [System.Array]::Copy($idBytes, 0, $bundle, 32, [math]::Min(32, $idBytes.Length))
        [System.BitConverter]::GetBytes([uint32]0x00010000).CopyTo($bundle, 64)
        [System.BitConverter]::GetBytes([uint32]7).CopyTo($bundle, 68)
        [System.BitConverter]::GetBytes([uint32]$elfBytes.Length).CopyTo($bundle, 72)
        [System.BitConverter]::GetBytes([uint32]$GfxMask).CopyTo($bundle, 80)
        [System.BitConverter]::GetBytes([uint32]$assetCount).CopyTo($bundle, 84)
        [System.BitConverter]::GetBytes([uint32]$tableOff).CopyTo($bundle, 88)
        [System.BitConverter]::GetBytes([uint32]$totalBytes).CopyTo($bundle, 92)
        [System.Array]::Copy($elfBytes, 0, $bundle, 96, $elfBytes.Length)

        $blobOff = $tableOff + $tableLen
        for ($i = 0; $i -lt $assetCount; $i++) {
            $af = $assetFiles[$i]
            $ab = [System.IO.File]::ReadAllBytes($af.FullName)
            $entryOff = $tableOff + ($i * 32)
            $an = [System.Text.Encoding]::UTF8.GetBytes($af.Name)
            [System.Array]::Copy($an, 0, $bundle, $entryOff, [math]::Min(20, $an.Length))
            $kind = switch ($af.Extension.ToLower()) {
                ".bgra" { [byte]1 }
                ".spv"  { [byte]2 }
                ".glsl" { [byte]3 }
                ".pcm"  { [byte]4 }
                ".ttf"  { [byte]5 }
                default { [byte]0 }
            }
            $bundle[$entryOff + 20] = $kind
            [System.BitConverter]::GetBytes([uint32]$blobOff).CopyTo($bundle, $entryOff + 24)
            [System.BitConverter]::GetBytes([uint32]$ab.Length).CopyTo($bundle, $entryOff + 28)
            [System.Array]::Copy($ab, 0, $bundle, $blobOff, $ab.Length)
            $blobOff += $ab.Length
        }

        $tailLen = $totalBytes - 80
        $tailBuf = New-Object byte[] $tailLen
        [System.Array]::Copy($bundle, 80, $tailBuf, 0, $tailLen)
        [uint32]$hash32 = [N7Hash]::Fnv1a($bundle, 76, $tailBuf)
        [System.BitConverter]::GetBytes($hash32).CopyTo($bundle, 76)
        [System.IO.File]::WriteAllBytes((Join-Path (Get-Location) $Out), $bundle)
        Write-Host ("[N7 Kit] PACKED NAPP v2 {0} ({1}) -> {2} | ELF64={3} B | Assets={4} | Total={5} B | Checksum=0x{6:X8}" -f $Name, $Bid, $Out, $elfBytes.Length, $assetCount, $bundle.Length, $hash32) -ForegroundColor Green
    } else {
        $bundle = New-Object byte[] (80 + $elfBytes.Length)
        [System.Array]::Copy($hdr, 0, $bundle, 0, 80)
        [System.Array]::Copy($elfBytes, 0, $bundle, 80, $elfBytes.Length)
        [System.IO.File]::WriteAllBytes((Join-Path (Get-Location) $Out), $bundle)
        Write-Host ("[N7 Kit] PACKED {0} ({1}) -> {2} | ELF64={3} B | Total={4} B | Checksum=0x{5:X8}" -f $Name, $Bid, $Out, $elfBytes.Length, $bundle.Length, $hash32) -ForegroundColor Green
    }
}

if ($All) {
    Invoke-N7PackOne -Pkg "calculator-app" -Bin "calculator-el0" -Name "Calculator.app" -Bid "com.nitrogen.calculator" -Out "assets\apps\Calculator.app"
    Invoke-N7PackOne -Pkg "nitrogen-suite" -Bin "nitrogen-suite-el0" -Name "NitrogenSuite.app" -Bid "com.nitrogen.suite" -Out "assets\apps\NitrogenSuite.app"
} else {
    Invoke-N7PackOne -Pkg $Package -Bin $BinName -Name $AppName -Bid $BundleId -Out $OutFile
}
