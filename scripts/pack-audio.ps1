# NitrogenOS Stage-39/67/79 Build-Time Real Audio Decoder, MP3 ID3v2 Metadata & APIC Cover Art Packer!
# Memakai Windows Media Foundation bawaan OS (mfplat.dll + mfreadwrite.dll) + System.Drawing untuk:
# 1. Membaca metadata ID3v2.3/v2.4 ASLI dari file MP3 user (`TIT2` Judul, `TPE1` Penyanyi, `APIC` Cover Art!)
# 2. Men-decode gambar sampul album PNG/JPEG tertanam (`APIC`) menjadi thumbnail `128x128` RGB565 tajam
#    + mengekstrak palet warna dominan asli sampulnya!
# 3. Men-decode audio asli menjadi aliran IMA-ADPCM 4-bit 22.05 kHz berkualitas tinggi untuk VirtIO-Sound!

$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$packedDir = Join-Path $repoRoot "assets\packed"
$genRustPath = Join-Path $repoRoot "kernel\src\audio\assets_audio.rs"

if (-not (Test-Path $packedDir)) {
    New-Item -ItemType Directory -Path $packedDir -Force | Out-Null
}

Add-Type -AssemblyName System.Drawing

$csharpCode = @"
using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

public class Mp3Id3Result {
    public string Title;
    public string Artist;
    public bool HasCover;
    public int CoverW;
    public int CoverH;
    public int PrimaryR, PrimaryG, PrimaryB;
    public int SecondaryR, SecondaryG, SecondaryB;
}

public static class NitrogenAudioPacker {
    private static readonly Guid MF_MT_MAJOR_TYPE = new Guid("48eba18e-f8c9-4687-bf11-0a74c9f96a8f");
    private static readonly Guid MF_MT_SUBTYPE = new Guid("f7e34c9a-42e8-4714-b74b-cb29d72c35e5");
    private static readonly Guid MF_MT_AUDIO_NUM_CHANNELS = new Guid("37e48bf5-645e-4c5b-89de-ada9e29b696a");
    private static readonly Guid MF_MT_AUDIO_SAMPLES_PER_SECOND = new Guid("5faeeae7-0290-4c31-9e8a-c534f68d9dba");
    private static readonly Guid MF_MT_AUDIO_BITS_PER_SAMPLE = new Guid("f2deb57f-40fa-4764-aa33-ed4f2d1ff669");
    private static readonly Guid MFMediaType_Audio = new Guid("73647561-0000-0010-8000-00aa00389b71");
    private static readonly Guid MFAudioFormat_PCM = new Guid("00000001-0000-0010-8000-00aa00389b71");

    private const uint MF_VERSION = 0x00020070;
    private const uint MF_SOURCE_READER_FIRST_AUDIO_STREAM = 0xFFFFFFFD;
    private const uint MF_SOURCE_READERF_ENDOFSTREAM = 0x00000002;

    [DllImport("mfplat.dll", ExactSpelling = true)]
    private static extern int MFStartup(uint version, uint dwFlags);

    [DllImport("mfplat.dll", ExactSpelling = true)]
    private static extern int MFShutdown();

    [DllImport("mfplat.dll", ExactSpelling = true)]
    private static extern int MFCreateMediaType(out IMFMediaType ppMFType);

    [DllImport("mfreadwrite.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    private static extern int MFCreateSourceReaderFromURL(string pwszURL, IntPtr pAttributes, out IMFSourceReader ppSourceReader);

    [ComImport, InterfaceType(ComInterfaceType.InterfaceIsIUnknown), Guid("2cd2d921-c447-44a7-a13c-4adabfc247e3")]
    private interface IMFAttributes {
        void _GetItem(); void _GetItemType(); void _CompareItem(); void _Compare();
        void _GetUINT32(); void _GetUINT64(); void _GetDouble(); void _GetGUID();
        void _GetStringLength(); void _GetString(); void _GetAllocatedString(); void _GetBlobSize();
        void _GetBlob(); void _GetAllocatedBlob(); void _GetUnknown(); void _SetItem();
        void _DeleteItem(); void _DeleteAllItems();
        [PreserveSig] int SetUINT32(ref Guid guidKey, uint unValue);
        void _SetUINT64(); void _SetDouble();
        [PreserveSig] int SetGUID(ref Guid guidKey, ref Guid guidValue);
    }

    [ComImport, InterfaceType(ComInterfaceType.InterfaceIsIUnknown), Guid("44ae0fa8-ea31-4109-8d2e-4cae4997c555")]
    private interface IMFMediaType {
        void _GetItem(); void _GetItemType(); void _CompareItem(); void _Compare();
        void _GetUINT32(); void _GetUINT64(); void _GetDouble(); void _GetGUID();
        void _GetStringLength(); void _GetString(); void _GetAllocatedString(); void _GetBlobSize();
        void _GetBlob(); void _GetAllocatedBlob(); void _GetUnknown(); void _SetItem();
        void _DeleteItem(); void _DeleteAllItems();
        [PreserveSig] int SetUINT32(ref Guid guidKey, uint unValue);
        void _SetUINT64(); void _SetDouble();
        [PreserveSig] int SetGUID(ref Guid guidKey, ref Guid guidValue);
    }

    [ComImport, InterfaceType(ComInterfaceType.InterfaceIsIUnknown), Guid("045fa593-8799-42b8-bc8d-8968c6453507")]
    private interface IMFMediaBuffer {
        [PreserveSig] int Lock(out IntPtr ppbBuffer, out uint pcbMaxLength, out uint pcbCurrentLength);
        [PreserveSig] int Unlock();
    }

    [ComImport, InterfaceType(ComInterfaceType.InterfaceIsIUnknown), Guid("c40a00f2-b93a-4d80-ae8c-5a1c634f58e4")]
    private interface IMFSample {
        void _GetItem(); void _GetItemType(); void _CompareItem(); void _Compare();
        void _GetUINT32(); void _GetUINT64(); void _GetDouble(); void _GetGUID();
        void _GetStringLength(); void _GetString(); void _GetAllocatedString(); void _GetBlobSize();
        void _GetBlob(); void _GetAllocatedBlob(); void _GetUnknown(); void _SetItem();
        void _DeleteItem(); void _DeleteAllItems(); void _SetUINT32(); void _SetUINT64();
        void _SetDouble(); void _SetGUID(); void _SetString(); void _SetBlob(); void _SetUnknown();
        void _LockStore(); void _UnlockStore(); void _GetCount(); void _GetItemByIndex(); void _CopyAllItems();
        void _GetSampleFlags(); void _SetSampleFlags(); void _GetSampleTime(); void _SetSampleTime();
        void _GetSampleDuration(); void _SetSampleDuration(); void _GetBufferCount(); void _GetBufferByIndex();
        [PreserveSig] int ConvertToContiguousBuffer(out IMFMediaBuffer ppBuffer);
    }

    [ComImport, InterfaceType(ComInterfaceType.InterfaceIsIUnknown), Guid("70ae66f2-c809-4e4f-8915-bdcb406b7993")]
    private interface IMFSourceReader {
        void _GetStreamSelection();
        [PreserveSig] int SetStreamSelection(uint dwStreamIndex, [MarshalAs(UnmanagedType.Bool)] bool fSelected);
        void _GetNativeMediaType();
        void _GetCurrentMediaType();
        [PreserveSig] int SetCurrentMediaType(uint dwStreamIndex, IntPtr pdwReserved, IMFMediaType pMediaType);
        void _SetCurrentPosition();
        [PreserveSig] int ReadSample(uint dwStreamIndex, uint dwControlFlags, out uint pdwActualStreamIndex, out uint pdwStreamFlags, out long pllTimestamp, out IMFSample ppSample);
    }

    private static string DecodeId3Text(byte[] b, int offset, int len) {
        if (len <= 1) return "";
        byte enc = b[offset];
        int p = offset + 1;
        int n = len - 1;
        string s = "";
        if (enc == 0) {
            s = Encoding.GetEncoding(28591).GetString(b, p, n);
        } else if (enc == 1) {
            if (n >= 2 && b[p] == 0xFE && b[p + 1] == 0xFF)
                s = Encoding.BigEndianUnicode.GetString(b, p + 2, n - 2);
            else if (n >= 2 && b[p] == 0xFF && b[p + 1] == 0xFE)
                s = Encoding.Unicode.GetString(b, p + 2, n - 2);
            else
                s = Encoding.Unicode.GetString(b, p, n);
        } else if (enc == 2) {
            s = Encoding.BigEndianUnicode.GetString(b, p, n);
        } else {
            s = Encoding.UTF8.GetString(b, p, n);
        }
        // Keep clean printable ASCII for `#![no_std]` font atlas rendering
        var sb = new StringBuilder();
        foreach (char c in s.Trim('\0', ' ', '\t', '\r', '\n')) {
            if (c >= 0x20 && c <= 0x7E) sb.Append(c);
            else if (c == '\u201C' || c == '\u201D') sb.Append('"');
            else if (c == '\u2018' || c == '\u2019') sb.Append('\'');
            else if (c == '\u2013' || c == '\u2014') sb.Append('-');
        }
        return sb.ToString().Trim();
    }

    public static Mp3Id3Result ExtractId3AndCover(string mp3Path, string coverOutPath, int targetSize) {
        var res = new Mp3Id3Result {
            Title = "",
            Artist = "",
            HasCover = false,
            CoverW = 0,
            CoverH = 0,
            PrimaryR = 237, PrimaryG = 110, PrimaryB = 77,
            SecondaryR = 206, SecondaryG = 44, SecondaryB = 68,
        };
        byte[] b = File.ReadAllBytes(mp3Path);
        if (b.Length < 10 || b[0] != (byte)'I' || b[1] != (byte)'D' || b[2] != (byte)'3') {
            return res;
        }
        int ver = b[3];
        int tagSize = ((b[6] & 0x7F) << 21) | ((b[7] & 0x7F) << 14) | ((b[8] & 0x7F) << 7) | (b[9] & 0x7F);
        int pos = 10;
        if ((b[5] & 0x40) != 0 && pos + 4 <= b.Length) {
            // Skip ID3v2 extended header
            int extSz = (ver == 4)
                ? (((b[pos] & 0x7F) << 21) | ((b[pos + 1] & 0x7F) << 14) | ((b[pos + 2] & 0x7F) << 7) | (b[pos + 3] & 0x7F))
                : ((b[pos] << 24) | (b[pos + 1] << 16) | (b[pos + 2] << 8) | b[pos + 3]);
            pos += (ver == 4) ? extSz : (4 + extSz);
        }
        int end = Math.Min(b.Length, 10 + tagSize);

        while (pos + 10 <= end) {
            if (b[pos] == 0) break;
            string fid = Encoding.ASCII.GetString(b, pos, 4);
            int fsz = (ver == 4)
                ? (((b[pos + 4] & 0x7F) << 21) | ((b[pos + 5] & 0x7F) << 14) | ((b[pos + 6] & 0x7F) << 7) | (b[pos + 7] & 0x7F))
                : ((b[pos + 4] << 24) | (b[pos + 5] << 16) | (b[pos + 6] << 8) | b[pos + 7]);
            if (fsz <= 0 || pos + 10 + fsz > end) break;
            int body = pos + 10;

            if (fid == "TIT2" && string.IsNullOrEmpty(res.Title)) {
                res.Title = DecodeId3Text(b, body, fsz);
            } else if (fid == "TPE1" && string.IsNullOrEmpty(res.Artist)) {
                res.Artist = DecodeId3Text(b, body, fsz);
            } else if (fid == "APIC" && !res.HasCover && fsz > 16) {
                byte textEnc = b[body];
                int p = body + 1;
                int fEnd = body + fsz;
                // Skip null-terminated MIME string
                while (p < fEnd && b[p] != 0) p++;
                p++; // skip 0x00
                if (p < fEnd) p++; // skip picture type byte
                // Skip null-terminated description (1 zero byte for ISO/UTF8, 2 zero bytes for UTF16)
                if (textEnc == 1 || textEnc == 2) {
                    while (p + 1 < fEnd && !(b[p] == 0 && b[p + 1] == 0)) p += 2;
                    p += 2;
                } else {
                    while (p < fEnd && b[p] != 0) p++;
                    p++;
                }
                // Robust magic scan in case description had extra padding
                while (p + 4 < fEnd) {
                    bool isPng = (b[p] == 0x89 && b[p + 1] == 0x50 && b[p + 2] == 0x4E && b[p + 3] == 0x47);
                    bool isJpg = (b[p] == 0xFF && b[p + 1] == 0xD8 && b[p + 2] == 0xFF);
                    if (isPng || isJpg) break;
                    p++;
                }
                int imgLen = fEnd - p;
                if (imgLen > 64) {
                    try {
                        using (var ms = new MemoryStream(b, p, imgLen))
                        using (var img = Image.FromStream(ms))
                        using (var bmp = new Bitmap(targetSize, targetSize, PixelFormat.Format32bppArgb)) {
                            // Center-crop square so album art never stretches!
                            int side = Math.Min(img.Width, img.Height);
                            int sx = (img.Width - side) / 2;
                            int sy = (img.Height - side) / 2;
                            using (var g = Graphics.FromImage(bmp)) {
                                g.InterpolationMode = InterpolationMode.HighQualityBicubic;
                                g.SmoothingMode = SmoothingMode.HighQuality;
                                g.PixelOffsetMode = PixelOffsetMode.HighQuality;
                                g.DrawImage(img, new Rectangle(0, 0, targetSize, targetSize), new Rectangle(sx, sy, side, side), GraphicsUnit.Pixel);
                            }
                            byte[] rgb565 = new byte[targetSize * targetSize * 2];
                            long rTop = 0, gTop = 0, bTop = 0, cTop = 0;
                            long rBot = 0, gBot = 0, bBot = 0, cBot = 0;
                            int di = 0;
                            for (int y = 0; y < targetSize; y++) {
                                for (int x = 0; x < targetSize; x++) {
                                    Color c = bmp.GetPixel(x, y);
                                    ushort p565 = (ushort)(((c.R & 0xF8) << 8) | ((c.G & 0xFC) << 3) | (c.B >> 3));
                                    rgb565[di++] = (byte)(p565 & 0xFF);
                                    rgb565[di++] = (byte)(p565 >> 8);
                                    if (y < targetSize / 2) { rTop += c.R; gTop += c.G; bTop += c.B; cTop++; }
                                    else { rBot += c.R; gBot += c.G; bBot += c.B; cBot++; }
                                }
                            }
                            File.WriteAllBytes(coverOutPath, rgb565);
                            res.HasCover = true;
                            res.CoverW = targetSize;
                            res.CoverH = targetSize;
                            if (cTop > 0) {
                                res.PrimaryR = (int)(rTop / cTop);
                                res.PrimaryG = (int)(gTop / cTop);
                                res.PrimaryB = (int)(bTop / cTop);
                            }
                            if (cBot > 0) {
                                res.SecondaryR = (int)(rBot / cBot);
                                res.SecondaryG = (int)(gBot / cBot);
                                res.SecondaryB = (int)(bBot / cBot);
                            }
                        }
                    } catch {
                        // Gracefully fall back if APIC image is corrupt
                    }
                }
            }
            pos += 10 + fsz;
        }
        return res;
    }

    private static readonly int[] IndexTable = { -1, -1, -1, -1, 2, 4, 6, 8, -1, -1, -1, -1, 2, 4, 6, 8 };
    private static readonly int[] StepTable = {
        7, 8, 9, 10, 11, 12, 13, 14, 16, 17,
        19, 21, 23, 25, 28, 31, 34, 37, 41, 45,
        50, 55, 60, 66, 73, 80, 88, 97, 107, 118,
        130, 143, 157, 173, 190, 209, 230, 253, 279, 307,
        337, 371, 408, 449, 494, 544, 598, 658, 724, 796,
        876, 963, 1060, 1166, 1282, 1411, 1552, 1707, 1878, 2066,
        2272, 2499, 2749, 3024, 3327, 3660, 4026, 4428, 4871, 5358,
        5894, 6484, 7132, 7845, 8630, 9493, 10442, 11487, 12635, 13899,
        15289, 16818, 18500, 20350, 22385, 24623, 27086, 29794, 32767
    };

    public static int DecodeToImaAdpcm(string inputPath, string outputPath, int targetRate, int maxSeconds) {
        int hr = MFStartup(MF_VERSION, 0);
        if (hr < 0) throw new Exception("MFStartup failed: 0x" + hr.ToString("X"));
        try {
            IMFSourceReader reader;
            hr = MFCreateSourceReaderFromURL(inputPath, IntPtr.Zero, out reader);
            if (hr < 0) throw new Exception("MFCreateSourceReaderFromURL failed for " + inputPath + ": 0x" + hr.ToString("X"));

            reader.SetStreamSelection(0xFFFFFFFE, false);
            reader.SetStreamSelection(MF_SOURCE_READER_FIRST_AUDIO_STREAM, true);

            IMFMediaType mt;
            MFCreateMediaType(out mt);
            Guid gMajor = MF_MT_MAJOR_TYPE, gAudio = MFMediaType_Audio;
            Guid gSub = MF_MT_SUBTYPE, gPcm = MFAudioFormat_PCM;
            Guid gCh = MF_MT_AUDIO_NUM_CHANNELS, gRate = MF_MT_AUDIO_SAMPLES_PER_SECOND, gBits = MF_MT_AUDIO_BITS_PER_SAMPLE;
            mt.SetGUID(ref gMajor, ref gAudio);
            mt.SetGUID(ref gSub, ref gPcm);
            mt.SetUINT32(ref gCh, 1);
            mt.SetUINT32(ref gRate, (uint)targetRate);
            mt.SetUINT32(ref gBits, 16);

            hr = reader.SetCurrentMediaType(MF_SOURCE_READER_FIRST_AUDIO_STREAM, IntPtr.Zero, mt);
            if (hr < 0) throw new Exception("SetCurrentMediaType failed: 0x" + hr.ToString("X"));

            var samples = new List<short>();
            int maxSamples = targetRate * maxSeconds;
            while (samples.Count < maxSamples) {
                uint actualIdx, flags;
                long ts;
                IMFSample sample;
                hr = reader.ReadSample(MF_SOURCE_READER_FIRST_AUDIO_STREAM, 0, out actualIdx, out flags, out ts, out sample);
                if (hr < 0 || (flags & MF_SOURCE_READERF_ENDOFSTREAM) != 0) break;
                if (sample == null) continue;

                IMFMediaBuffer buf;
                sample.ConvertToContiguousBuffer(out buf);
                IntPtr ptr;
                uint maxLen, curLen;
                buf.Lock(out ptr, out maxLen, out curLen);
                byte[] raw = new byte[curLen];
                Marshal.Copy(ptr, raw, 0, (int)curLen);
                buf.Unlock();
                Marshal.ReleaseComObject(buf);
                Marshal.ReleaseComObject(sample);

                for (int i = 0; i + 1 < raw.Length && samples.Count < maxSamples; i += 2) {
                    short s = (short)(raw[i] | (raw[i + 1] << 8));
                    samples.Add(s);
                }
            }
            Marshal.ReleaseComObject(mt);
            Marshal.ReleaseComObject(reader);

            int startIdx = 0;
            while (startIdx < samples.Count && Math.Abs((int)samples[startIdx]) < 128) {
                startIdx++;
            }
            if (startIdx >= samples.Count) startIdx = 0;
            int avail = samples.Count - startIdx;
            int count = avail & ~1;
            byte[] adpcm = new byte[count / 2];
            int predictor = 0;
            int stepIndex = 0;
            for (int i = 0; i < count; i++) {
                int step = StepTable[stepIndex];
                int diff = samples[startIdx + i] - predictor;
                int code = 0;
                if (diff < 0) { code = 8; diff = -diff; }
                int vpdiff = step >> 3;
                if (diff >= step) { code |= 4; diff -= step; vpdiff += step; }
                step >>= 1;
                if (diff >= step) { code |= 2; diff -= step; vpdiff += step; }
                step >>= 1;
                if (diff >= step) { code |= 1; vpdiff += step; }
                if ((code & 8) != 0) predictor -= vpdiff; else predictor += vpdiff;
                if (predictor > 32767) predictor = 32767;
                if (predictor < -32768) predictor = -32768;
                stepIndex += IndexTable[code];
                if (stepIndex < 0) stepIndex = 0;
                if (stepIndex > 88) stepIndex = 88;

                if ((i & 1) == 0) adpcm[i >> 1] = (byte)(code & 0x0F);
                else adpcm[i >> 1] |= (byte)((code & 0x0F) << 4);
            }
            File.WriteAllBytes(outputPath, adpcm);
            return count;
        } finally {
            MFShutdown();
        }
    }
}
"@

Add-Type -TypeDefinition $csharpCode -Language CSharp -ReferencedAssemblies System.Drawing

$audioDir = Join-Path $repoRoot "assets\audio"
$allowedExts = @(".mp3", ".mp4", ".m4a", ".wav", ".flac", ".ogg", ".opus")
$scannedFiles = Get-ChildItem -Path $audioDir -File |
    Where-Object {
        $ext = $_.Extension.ToLowerInvariant()
        $name = $_.Name
        ($allowedExts -contains $ext) -and
        ($name -notlike "BootUpSounds*") -and
        ($name -notlike "Keyboard*Sounds*")
    } |
    Sort-Object Name

function Escape-RustStr([string]$s) {
    return $s.Replace("\", "\\").Replace("`"", "\`"")
}

function Parse-TrackMeta([System.IO.FileInfo]$f, [Mp3Id3Result]$id3) {
    $stem = [System.IO.Path]::GetFileNameWithoutExtension($f.Name)
    $ext = $f.Extension.ToLowerInvariant()
    $fmtEnum = switch ($ext) {
        ".mp3"  { "AudioFormat::Mp3" }
        ".mp4"  { "AudioFormat::Mp4" }
        ".m4a"  { "AudioFormat::M4a" }
        ".wav"  { "AudioFormat::Wav" }
        ".flac" { "AudioFormat::Flac" }
        ".ogg"  { "AudioFormat::Ogg" }
        ".opus" { "AudioFormat::Ogg" }
        default { "AudioFormat::Mp3" }
    }
    $artist = "Local Assets"
    $title = $stem
    if ($stem -eq "Nitrogen_Zenith") {
        $title = "Nitrogen Zenith"
        $artist = "RozukenZ"
    } elseif ($stem -match " by ") {
        $parts = $stem -split " by ", 2
        $left = $parts[0]
        if ($left -match " - ") {
            $sub = $left -split " - ", 2
            $title = $sub[1].Trim()
        } else {
            $title = $left.Trim()
        }
        $artist = ($parts[1] -replace "\s*\([^)]*\)\s*", "").Trim()
    } elseif ($stem -match " - ") {
        $parts = $stem -split " - ", 2
        $artist = $parts[0].Trim()
        $title = $parts[1].Trim()
    }
    # PRIORITY: Real ID3v2 TIT2 (Title) & TPE1 (Artist) embedded inside the MP3 file!
    if ($null -ne $id3) {
        if (-not [string]::IsNullOrWhiteSpace($id3.Title))  { $title = $id3.Title }
        if (-not [string]::IsNullOrWhiteSpace($id3.Artist)) { $artist = $id3.Artist }
    }
    $title = $title.Replace("_", " ").Trim()
    if ($title.Length -gt 64) { $title = $title.Substring(0, 64).Trim() }
    if ($artist.Length -gt 32) { $artist = $artist.Substring(0, 32).Trim() }
    return @{ Title = $title; Artist = $artist; Format = $fmtEnum; FileName = $f.Name }
}

$rustLines = New-Object System.Collections.Generic.List[string]
$rustLines.Add("//! Auto-generated by scripts/pack-audio.ps1 (Stage-79 Real MP3 ID3v2 Metadata + APIC Cover Art Auto-Scanner!).")
$rustLines.Add("//! Extracts REAL ID3v2 Title (`TIT2`), Artist (`TPE1`), & Embedded PNG/JPEG Album Art (`APIC` -> 128x128 RGB565)!")
$rustLines.Add("")
$rustLines.Add("use crate::audio::AudioFormat;")
$rustLines.Add("")
$rustLines.Add("#[derive(Clone, Copy)]")
$rustLines.Add("pub struct PackedAdpcmTrack {")
$rustLines.Add("    pub sample_rate_hz: u32,")
$rustLines.Add("    pub total_samples: usize,")
$rustLines.Add("    pub data: &'static [u8],")
$rustLines.Add("}")
$rustLines.Add("")
$rustLines.Add("#[derive(Clone, Copy)]")
$rustLines.Add("pub struct PackedCoverArt {")
$rustLines.Add("    pub width: u16,")
$rustLines.Add("    pub height: u16,")
$rustLines.Add("    pub rgb565_le: &'static [u8],")
$rustLines.Add("}")
$rustLines.Add("")
$rustLines.Add("#[derive(Clone, Copy)]")
$rustLines.Add("pub struct ScannedAssetTrack {")
$rustLines.Add("    pub title: &'static str,")
$rustLines.Add("    pub artist: &'static str,")
$rustLines.Add("    pub filename: &'static str,")
$rustLines.Add("    pub format: AudioFormat,")
$rustLines.Add("    pub duration_sec: u32,")
$rustLines.Add("    pub bitrate_kbps: u16,")
$rustLines.Add("    pub bpm: u16,")
$rustLines.Add("    pub primary_rgb: (u8, u8, u8),")
$rustLines.Add("    pub secondary_rgb: (u8, u8, u8),")
$rustLines.Add("    pub cover_art: Option<PackedCoverArt>,")
$rustLines.Add("    pub adpcm: PackedAdpcmTrack,")
$rustLines.Add("}")
$rustLines.Add("")

$idx = 0
$trackEntries = New-Object System.Collections.Generic.List[string]
$bpms = @(124, 134, 118, 128, 112, 120)

foreach ($f in $scannedFiles) {
    $coverName = "scanned_cover_${idx}.rgb565"
    $coverFull = Join-Path $packedDir $coverName
    $id3 = [NitrogenAudioPacker]::ExtractId3AndCover($f.FullName, $coverFull, 128)
    $meta = Parse-TrackMeta $f $id3

    $outName = "scanned_track_${idx}.adpcm"
    $outFull = Join-Path $packedDir $outName
    $rate = 22050
    $maxSec = 60
    Write-Host "[pack-audio] [$idx] Packing $($f.Name)..." -ForegroundColor Cyan
    $samples = [NitrogenAudioPacker]::DecodeToImaAdpcm($f.FullName, $outFull, $rate, $maxSec)
    $bytes = (Get-Item $outFull).Length
    $durSec = [Math]::Max(1, [int][Math]::Round($samples / $rate))
    $coverTag = if ($id3.HasCover) { "APIC 128x128 RGB565 ($((Get-Item $coverFull).Length / 1024) KiB)" } else { "No APIC (Vinyl fallback)" }
    Write-Host "  -> ID3v2: '$($meta.Title)' by '$($meta.Artist)' | $coverTag | ${durSec}s ($([Math]::Round($bytes / 1024.0, 1)) KiB ADPCM)" -ForegroundColor Green

    $bpm = $bpms[$idx % $bpms.Length]
    $tEsc = Escape-RustStr $meta.Title
    $aEsc = Escape-RustStr $meta.Artist
    $fnEsc = Escape-RustStr $meta.FileName
    $coverRust = if ($id3.HasCover) {
        @"
Some(PackedCoverArt {
            width: $($id3.CoverW),
            height: $($id3.CoverH),
            rgb565_le: include_bytes!("../../../assets/packed/$coverName"),
        })
"@
    } else {
        "None"
    }

    $entry = @"
    ScannedAssetTrack {
        title: "$tEsc",
        artist: "$aEsc",
        filename: "$fnEsc",
        format: $($meta.Format),
        duration_sec: $durSec,
        bitrate_kbps: 320,
        bpm: $bpm,
        primary_rgb: ($($id3.PrimaryR), $($id3.PrimaryG), $($id3.PrimaryB)),
        secondary_rgb: ($($id3.SecondaryR), $($id3.SecondaryG), $($id3.SecondaryB)),
        cover_art: $coverRust,
        adpcm: PackedAdpcmTrack {
            sample_rate_hz: $rate,
            total_samples: $samples,
            data: include_bytes!("../../../assets/packed/$outName"),
        },
    },
"@
    $trackEntries.Add($entry)
    $idx++
}

$rustLines.Add("pub const SCANNED_ASSET_TRACKS: &[ScannedAssetTrack] = &[")
foreach ($e in $trackEntries) {
    $rustLines.Add($e)
}
$rustLines.Add("];")
$rustLines.Add("")
$rustLines.Add("pub fn packed_adpcm_for_track(track_idx: u8) -> Option<PackedAdpcmTrack> {")
$rustLines.Add("    SCANNED_ASSET_TRACKS.get(usize::from(track_idx)).map(|t| t.adpcm)")
$rustLines.Add("}")
$rustLines.Add("")
$rustLines.Add("pub fn packed_cover_for_track(track_idx: u8) -> Option<PackedCoverArt> {")
$rustLines.Add("    SCANNED_ASSET_TRACKS.get(usize::from(track_idx)).and_then(|t| t.cover_art)")
$rustLines.Add("}")

Set-Content -Path $genRustPath -Value ($rustLines -join "`r`n") -Encoding UTF8
Write-Host "[pack-audio] Generated $genRustPath with $idx real user track(s) + ID3v2 APIC cover art!" -ForegroundColor Green
