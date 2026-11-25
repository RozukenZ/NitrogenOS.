# NitrogenOS Stage-30 Build-Time FHD Asset & TrueType 8-Bit AA Font Atlas Packer
# Memakai .NET System.Drawing bawaan Windows (0 instalasi luar):
# - Wallpaper BubbleGalaxy.png -> 360x640 RGB888 (24-bit True Color, ZERO banding!)
# - Boot Emblem NitrogenOS.png -> 144x144 BGRA8888 (tajam di FHD 1080x1920!)
# - BatteryIcon + BatteryFillIcon -> 84x72 AlphaMask (3x FHD crisp!)
# - 10 App Icons -> 96x96 BGRA8888 (3x FHD crisp dengan bilinear scaling!)
# - 4 TrueType 8-Bit Anti-Aliased Font Atlases (Segoe UI: 26px, 44px, 68px, & 200px Light Clock!)

$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.Drawing

$repoRoot = Split-Path -Parent $PSScriptRoot
$packedDir = Join-Path $repoRoot "assets\packed"
$genAssetsPath = Join-Path $repoRoot "kernel\src\ui\assets_generated.rs"
$genFontPath = Join-Path $repoRoot "kernel\src\drivers\font_atlas_generated.rs"

if (-not (Test-Path $packedDir)) {
    New-Item -ItemType Directory -Path $packedDir -Force | Out-Null
}

function Find-FirstExisting {
    param([string[]]$RelPaths)
    foreach ($rel in $RelPaths) {
        $full = Join-Path $repoRoot $rel
        if (Test-Path $full) { return $full }
    }
    return $null
}

# Fast C# helper compiled in-memory so packing 360x640 RGB888 + 4 TrueType AA font atlases takes < 1 second!
$csharpHelper = @"
using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.Drawing.Text;
using System.IO;
using System.Runtime.InteropServices;

public static class NitrogenPacker {
    public static byte[] ConvertToRgb888(string srcPath, int w, int h) {
        using (var src = new Bitmap(srcPath))
        using (var bmp = new Bitmap(w, h, PixelFormat.Format32bppArgb)) {
            using (var g = Graphics.FromImage(bmp)) {
                g.InterpolationMode = InterpolationMode.HighQualityBicubic;
                g.SmoothingMode = SmoothingMode.HighQuality;
                g.PixelOffsetMode = PixelOffsetMode.HighQuality;
                g.DrawImage(src, 0, 0, w, h);
            }
            var rect = new Rectangle(0, 0, w, h);
            var data = bmp.LockBits(rect, ImageLockMode.ReadOnly, PixelFormat.Format32bppArgb);
            byte[] bgra = new byte[w * h * 4];
            Marshal.Copy(data.Scan0, bgra, 0, bgra.Length);
            bmp.UnlockBits(data);

            byte[] rgb = new byte[w * h * 3];
            for (int i = 0, j = 0; i < bgra.Length; i += 4, j += 3) {
                rgb[j]     = bgra[i + 2]; // R
                rgb[j + 1] = bgra[i + 1]; // G
                rgb[j + 2] = bgra[i];     // B
            }
            return rgb;
        }
    }

    public static byte[] ConvertToBgra(string srcPath, int w, int h) {
        using (var src = new Bitmap(srcPath))
        using (var bmp = new Bitmap(w, h, PixelFormat.Format32bppArgb)) {
            using (var g = Graphics.FromImage(bmp)) {
                g.InterpolationMode = InterpolationMode.HighQualityBicubic;
                g.SmoothingMode = SmoothingMode.HighQuality;
                g.PixelOffsetMode = PixelOffsetMode.HighQuality;
                g.Clear(Color.Transparent);
                g.DrawImage(src, 0, 0, w, h);
            }
            var rect = new Rectangle(0, 0, w, h);
            var data = bmp.LockBits(rect, ImageLockMode.ReadOnly, PixelFormat.Format32bppArgb);
            byte[] bgra = new byte[w * h * 4];
            Marshal.Copy(data.Scan0, bgra, 0, bgra.Length);
            bmp.UnlockBits(data);
            return bgra;
        }
    }

    public static byte[] ConvertToAlphaMask(string srcPath, int w, int h) {
        byte[] bgra = ConvertToBgra(srcPath, w, h);
        byte[] alpha = new byte[w * h];
        for (int i = 0; i < w * h; i++) {
            alpha[i] = bgra[i * 4 + 3];
        }
        return alpha;
    }

    public struct GlyphMetric {
        public byte Ch;
        public uint Offset;
        public ushort W;
        public ushort H;
        public ushort Advance;
        public short XOff;
        public short YOff;
    }

    public static GlyphMetric[] PackTrueTypeFont(
        string fontFamily,
        string customTtfPath,
        float pxSize,
        FontStyle style,
        string chars,
        string outAlphaPath,
        out int lineHeight
    ) {
        int cellW = (int)Math.Ceiling(pxSize * 1.45f) + 16;
        int cellH = (int)Math.Ceiling(pxSize * 1.55f) + 16;
        lineHeight = (int)Math.Ceiling(pxSize * 1.22f);

        var metrics = new List<GlyphMetric>();
        var alphaStream = new List<byte>();

        PrivateFontCollection pfc = null;
        Font font = null;
        try {
            if (!string.IsNullOrEmpty(customTtfPath) && File.Exists(customTtfPath)) {
                pfc = new PrivateFontCollection();
                pfc.AddFontFile(customTtfPath);
                font = new Font(pfc.Families[0], pxSize, style, GraphicsUnit.Pixel);
            } else {
                font = new Font(fontFamily, pxSize, style, GraphicsUnit.Pixel);
            }
        } catch {
            font = new Font("Segoe UI", pxSize, style, GraphicsUnit.Pixel);
        }

        using (font)
        using (var bmp = new Bitmap(cellW, cellH, PixelFormat.Format32bppArgb))
        using (var g = Graphics.FromImage(bmp)) {
            /*
             KODE LAMA STAGE-30..69 (DIKOMEN BUAT BELAJAR — JANGAN DIHAPUS!):
             // g.TextRenderingHint = TextRenderingHint.AntiAliasGridFit;
             // KENAPA DIGANTI DI STAGE-70:
             // AntiAliasGridFit memaksa glyph menempel grid piksel ala Windows 7 sehingga terlihat
             // jadul/kaku. TextRenderingHint.AntiAlias + Segoe UI Variable memberi kurva optik modern ala iOS!
             */
            g.TextRenderingHint = TextRenderingHint.AntiAlias;
            g.SmoothingMode = SmoothingMode.HighQuality;
            g.PixelOffsetMode = PixelOffsetMode.HighQuality;
            g.CompositingQuality = CompositingQuality.HighQuality;
            var fmt = StringFormat.GenericTypographic;
            fmt.FormatFlags |= StringFormatFlags.MeasureTrailingSpaces;

            foreach (char ch in chars) {
                g.Clear(Color.Transparent);
                string s = ch.ToString();
                SizeF sz = g.MeasureString(s, font, 1000, fmt);
                int adv = Math.Max(2, (int)Math.Round(sz.Width));
                if (ch == ' ') {
                    metrics.Add(new GlyphMetric {
                        Ch = (byte)ch,
                        Offset = (uint)alphaStream.Count,
                        W = 0,
                        H = 0,
                        Advance = (ushort)Math.Max((int)(pxSize * 0.28f), adv),
                        XOff = 0,
                        YOff = 0
                    });
                    continue;
                }

                int drawX = 8;
                int drawY = 4;
                using (var brush = new SolidBrush(Color.White)) {
                    g.DrawString(s, font, brush, drawX, drawY, fmt);
                }

                var rect = new Rectangle(0, 0, cellW, cellH);
                var data = bmp.LockBits(rect, ImageLockMode.ReadOnly, PixelFormat.Format32bppArgb);
                byte[] bgra = new byte[cellW * cellH * 4];
                Marshal.Copy(data.Scan0, bgra, 0, bgra.Length);
                bmp.UnlockBits(data);

                int minX = cellW, minY = cellH, maxX = -1, maxY = -1;
                for (int y = 0; y < cellH; y++) {
                    for (int x = 0; x < cellW; x++) {
                        byte a = bgra[(y * cellW + x) * 4 + 3];
                        if (a > 3) {
                            if (x < minX) minX = x;
                            if (x > maxX) maxX = x;
                            if (y < minY) minY = y;
                            if (y > maxY) maxY = y;
                        }
                    }
                }

                if (maxX < minX || maxY < minY) {
                    metrics.Add(new GlyphMetric {
                        Ch = (byte)ch,
                        Offset = (uint)alphaStream.Count,
                        W = 0,
                        H = 0,
                        Advance = (ushort)adv,
                        XOff = 0,
                        YOff = 0
                    });
                    continue;
                }

                int gw = maxX - minX + 1;
                int gh = maxY - minY + 1;
                uint off = (uint)alphaStream.Count;
                for (int y = minY; y <= maxY; y++) {
                    for (int x = minX; x <= maxX; x++) {
                        alphaStream.Add(bgra[(y * cellW + x) * 4 + 3]);
                    }
                }

                int effAdv = Math.Max(adv, gw + Math.Max(1, (int)(pxSize * 0.06f)));
                metrics.Add(new GlyphMetric {
                    Ch = (byte)ch,
                    Offset = off,
                    W = (ushort)gw,
                    H = (ushort)gh,
                    Advance = (ushort)effAdv,
                    XOff = (short)(minX - drawX),
                    YOff = (short)(minY - drawY)
                });
            }
        }

        File.WriteAllBytes(outAlphaPath, alphaStream.ToArray());
        if (pfc != null) { pfc.Dispose(); }
        return metrics.ToArray();
    }
}
"@

if (-not ("NitrogenPacker" -as [type])) {
    Add-Type -TypeDefinition $csharpHelper -ReferencedAssemblies System.Drawing
}

Write-Host "[NitrogenOS Stage-30 FHD Packer] Mengemas aset FHD 3x + TrueType 8-Bit AA Font Atlases..." -ForegroundColor Cyan

# 1. Wallpaper (`360x640` RGB888 = 675 KiB, 24-bit full color -> smooth 3x upscale ONCE at boot into 1080x1920 VRAM!)
$wpSrc = Find-FirstExisting @("assets\wallpapers\BubbleGalaxy.png", "assets\wallpapers\nitrogen_aurora_glass.png")
$wpDst = Join-Path $packedDir "wallpaper_360x640.rgb888"
if ($wpSrc) {
    $wpBytes = [NitrogenPacker]::ConvertToRgb888($wpSrc, 360, 640)
    [System.IO.File]::WriteAllBytes($wpDst, $wpBytes)
    $wpExpr = 'Some(WallpaperRgb888 { width: 360, height: 640, data: include_bytes!("../../../assets/packed/wallpaper_360x640.rgb888") })'
    Write-Host ("  [OK] Wallpaper : {0} -> 360x640 RGB888 ({1:N0} KiB, 24-bit zero banding!)" -f (Split-Path -Leaf $wpSrc), ($wpBytes.Length / 1024)) -ForegroundColor Green
} else {
    $wpExpr = "None"
}

# 2. Boot Emblem (`144x144` BGRA8888 = 81 KiB)
$emSrc = Find-FirstExisting @("assets\boot\NitrogenOS.png", "assets\boot\nitrogen_emblem.png")
$emDst = Join-Path $packedDir "boot_emblem_144x144.bgra"
if ($emSrc) {
    $emBytes = [NitrogenPacker]::ConvertToBgra($emSrc, 144, 144)
    [System.IO.File]::WriteAllBytes($emDst, $emBytes)
    $emExpr = 'Some(RgbaSprite { width: 144, height: 144, data: include_bytes!("../../../assets/packed/boot_emblem_144x144.bgra") })'
    Write-Host ("  [OK] Boot Logo : {0} -> 144x144 BGRA ({1:N0} KiB)" -f (Split-Path -Leaf $emSrc), ($emBytes.Length / 1024)) -ForegroundColor Green
} else {
    $emExpr = "None"
}

# 3. Battery Outline & Fill Alpha Masks (`84x72` = 6 KiB each, razor-sharp at FHD 3x!)
$batSrc = Find-FirstExisting @("assets\icons\BatteryIcon.png")
$batDst = Join-Path $packedDir "battery_outline_84x72.alpha"
if ($batSrc) {
    $bBytes = [NitrogenPacker]::ConvertToAlphaMask($batSrc, 84, 72)
    [System.IO.File]::WriteAllBytes($batDst, $bBytes)
    $batExpr = 'Some(AlphaMaskSprite { width: 84, height: 72, data: include_bytes!("../../../assets/packed/battery_outline_84x72.alpha") })'
    Write-Host ("  [OK] Battery   : BatteryIcon.png -> 84x72 AlphaMask ({0:N1} KiB)" -f ($bBytes.Length / 1024)) -ForegroundColor Green
} else {
    $batExpr = "None"
}

$batFillSrc = Find-FirstExisting @("assets\icons\BatteryFillIcon.png")
$batFillDst = Join-Path $packedDir "battery_fill_84x72.alpha"
if ($batFillSrc) {
    $bfBytes = [NitrogenPacker]::ConvertToAlphaMask($batFillSrc, 84, 72)
    [System.IO.File]::WriteAllBytes($batFillDst, $bfBytes)
    $batFillExpr = 'Some(AlphaMaskSprite { width: 84, height: 72, data: include_bytes!("../../../assets/packed/battery_fill_84x72.alpha") })'
    Write-Host ("  [OK] Bat Fill  : BatteryFillIcon.png -> 84x72 AlphaMask ({0:N1} KiB, Blue/Green/Orange/Red)" -f ($bfBytes.Length / 1024)) -ForegroundColor Green
} else {
    $batFillExpr = "None"
}

# 4. 14 App Icon Slots (`96x96` BGRA8888 = 36 KiB each -> razor sharp at FHD 3x!)
$iconSpecs = @(
    @{ key = "camera";   candidates = @("assets\icons\CameraIcon.png",   "assets\icons\app_camera.png") },
    @{ key = "notes";    candidates = @("assets\icons\NotesIcon.png",    "assets\icons\app_notes.png") },
    @{ key = "files";    candidates = @("assets\icons\FilesIcon.png",    "assets\icons\app_files.png") },
    @{ key = "shield";   candidates = @("assets\icons\ShieldIcon.png",   "assets\icons\app_shield.png") },
    @{ key = "guard";    candidates = @("assets\icons\GuardIcon.png",    "assets\icons\app_guard.png") },
    @{ key = "vault";    candidates = @("assets\icons\VaultIcon.png",    "assets\icons\app_vault.png") },
    @{ key = "tasks";    candidates = @("assets\icons\TasksIcon.png",    "assets\icons\app_tasks.png") },
    @{ key = "settings"; candidates = @("assets\icons\SettingIcon.png",  "assets\icons\app_settings.png") },
    @{ key = "call";     candidates = @("assets\icons\CallIcon.png",     "assets\icons\app_call.png") },
    @{ key = "message";  candidates = @("assets\icons\MessageIcon.png",  "assets\icons\app_message.png") },
    @{ key = "photos";   candidates = @("assets\icons\PhotosIcon.png",   "assets\icons\app_photos.png") },
    @{ key = "music";    candidates = @("assets\icons\MusicIcon.png",    "assets\icons\app_music.png") },
    @{ key = "calendar"; candidates = @("assets\icons\CalendarIcon.png", "assets\icons\app_calendar.png") },
    @{ key = "clock";    candidates = @("assets\icons\ClockIcon.png",    "assets\icons\app_clock.png") }
)

$iconExprs = @()
$iconCount = 0
foreach ($spec in $iconSpecs) {
    $src = Find-FirstExisting $spec.candidates
    $key = $spec.key
    $dst = Join-Path $packedDir "icon_${key}_96x96.bgra"
    if ($src) {
        $iBytes = [NitrogenPacker]::ConvertToBgra($src, 96, 96)
        [System.IO.File]::WriteAllBytes($dst, $iBytes)
        $iconExprs += "    Some(RgbaSprite { width: 96, height: 96, data: include_bytes!(`"../../../assets/packed/icon_${key}_96x96.bgra`") }),"
        $iconCount += 1
        Write-Host "  [OK] App Icon  : $(Split-Path -Leaf $src) -> 96x96 BGRA (36 KiB)" -ForegroundColor Green
    } else {
        $iconExprs += "    None,"
    }
}

$assetRustLines = @(
    "//! AUTO-GENERATED by scripts/pack-assets.ps1 (Stage-30 FHD 3x Assets) — DO NOT EDIT MANUALLY.",
    "",
    "use crate::ui::assets::{AlphaMaskSprite, RgbaSprite, WallpaperRgb888, APP_ICON_COUNT};",
    "",
    "pub const CUSTOM_WALLPAPER: Option<WallpaperRgb888> = $wpExpr;",
    "pub const CUSTOM_BOOT_EMBLEM: Option<RgbaSprite> = $emExpr;",
    "pub const CUSTOM_BATTERY_OUTLINE: Option<AlphaMaskSprite> = $batExpr;",
    "pub const CUSTOM_BATTERY_FILL: Option<AlphaMaskSprite> = $batFillExpr;",
    "pub const CUSTOM_APP_ICONS: [Option<RgbaSprite>; APP_ICON_COUNT] = ["
) + $iconExprs + @("];")

[System.IO.File]::WriteAllText($genAssetsPath, ($assetRustLines -join "`r`n") + "`r`n")

# 5. Stage-70 Modern Optical-Size TrueType 8-Bit AA Font Atlases!
# Otomatis mendeteksi custom font modern di `assets\fonts\*.ttf` (SF Pro / Inter / Plus Jakarta Sans),
# dan jika kosong langsung memakai Windows 11 Modern Variable Font (`Segoe UI Variable`) tanpa GridFit!
$customFontRegular = Find-FirstExisting @(
    "assets\fonts\SF-Pro-Display-Medium.ttf",
    "assets\fonts\Inter-Medium.ttf",
    "assets\fonts\PlusJakartaSans-Medium.ttf"
)
$customFontLight = Find-FirstExisting @(
    "assets\fonts\SF-Pro-Display-Light.ttf",
    "assets\fonts\Inter-Light.ttf",
    "assets\fonts\PlusJakartaSans-Light.ttf"
)
$installedFamilies = (New-Object System.Drawing.Text.InstalledFontCollection).Families | Select-Object -ExpandProperty Name
function Pick-ModernFont {
    param([string[]]$Candidates)
    foreach ($c in $Candidates) {
        if ($installedFamilies -contains $c) { return $c }
    }
    return "Segoe UI"
}

$famSm    = Pick-ModernFont @("Segoe UI Variable Text Semibold", "Segoe UI Variable Text", "Segoe UI Semibold", "Segoe UI")
$famMd    = Pick-ModernFont @("Segoe UI Variable Display Semib", "Segoe UI Variable Display", "Segoe UI Semibold", "Segoe UI")
$famLg    = Pick-ModernFont @("Segoe UI Variable Display", "Segoe UI Semilight", "Segoe UI")
$famClock = Pick-ModernFont @("Segoe UI Variable Display Light", "Segoe UI Variable Display", "Segoe UI Light", "Segoe UI")

$asciiAll = -join (32..126 | ForEach-Object { [char]$_ })
$clockChars = "0123456789:"
$lgChars = " 0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz:./-+"

$fontSpecs = @(
    @{ constName = "FONT_SM_28";     file = "font_sm_28.alpha";     family = $famSm;    ttf = $customFontRegular; size = 28.0; style = [System.Drawing.FontStyle]::Regular; chars = $asciiAll },
    @{ constName = "FONT_MD_46";     file = "font_md_46.alpha";     family = $famMd;    ttf = $customFontRegular; size = 46.0; style = [System.Drawing.FontStyle]::Regular; chars = $asciiAll },
    @{ constName = "FONT_LG_68";     file = "font_lg_68.alpha";     family = $famLg;    ttf = $customFontRegular; size = 68.0; style = [System.Drawing.FontStyle]::Regular; chars = $lgChars },
    @{ constName = "FONT_CLOCK_200"; file = "font_clock_200.alpha"; family = $famClock; ttf = $customFontLight;   size = 200.0; style = [System.Drawing.FontStyle]::Regular; chars = $clockChars }
)

$fontRustLines = @(
    "//! AUTO-GENERATED by scripts/pack-assets.ps1 (Stage-70 Modern Optical-AA Variable Font Atlases).",
    "",
    "use crate::drivers::font_atlas::{AtlasFont, AtlasGlyph};",
    ""
)

$totalFontBytes = 0
foreach ($fs in $fontSpecs) {
    $outPath = Join-Path $packedDir $fs.file
    $lh = 0
    $ttfPath = if ($fs.ttf) { $fs.ttf } else { "" }
    $metrics = [NitrogenPacker]::PackTrueTypeFont($fs.family, $ttfPath, [float]$fs.size, $fs.style, $fs.chars, $outPath, [ref]$lh)
    $szBytes = (Get-Item $outPath).Length
    $totalFontBytes += $szBytes
    $dispFam = if ($ttfPath) { Split-Path -Leaf $ttfPath } else { $fs.family }
    Write-Host ("  [OK] Modern AA : {0} ({1} {2}px) -> {3} glyphs ({4:N1} KiB)" -f $fs.constName, $dispFam, $fs.size, $metrics.Length, ($szBytes / 1024)) -ForegroundColor Green

    $glyphName = "$($fs.constName)_GLYPHS"
    $fontRustLines += "const ${glyphName}: &[AtlasGlyph] = &["
    foreach ($m in $metrics) {
        $fontRustLines += "    AtlasGlyph { ch: $($m.Ch), offset: $($m.Offset), w: $($m.W), h: $($m.H), advance: $($m.Advance), x_off: $($m.XOff), y_off: $($m.YOff) },"
    }
    $fontRustLines += "];"
    $fontRustLines += "pub const $($fs.constName): AtlasFont = AtlasFont {"
    $fontRustLines += "    line_height: $lh,"
    $fontRustLines += "    glyphs: ${glyphName},"
    $fontRustLines += "    alpha_data: include_bytes!(`"../../../assets/packed/$($fs.file)`"),"
    $fontRustLines += "};"
    $fontRustLines += ""
}

[System.IO.File]::WriteAllText($genFontPath, ($fontRustLines -join "`r`n") + "`r`n")
Write-Host ("[NitrogenOS Stage-30] Total 4 TrueType AA Fonts = {0:N1} KiB! Selesai." -f ($totalFontBytes / 1024)) -ForegroundColor Cyan
