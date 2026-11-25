# NitrogenOS Stage-39 Build-Time Real Audio Decoder & IMA-ADPCM Packer (ZERO External Dependencies!)
# Memakai Windows Media Foundation bawaan OS (mfplat.dll + mfreadwrite.dll) untuk men-decode
# file MP3 & MP4 ASLI buatan user (`Nitrogen_Zenith.mp3`, `BootUpSounds.mp4`, `Keyboard1Sounds.mp4`)
# menjadi aliran IMA-ADPCM 4-bit 22.05 kHz berkualitas tinggi (~11 KB/detik -> muat di kernel ARM64!)
# sehingga NitrogenOS benar-benar memutar musik asli dengan bass penuh & jernih lewat VirtIO-Sound!

$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$packedDir = Join-Path $repoRoot "assets\packed"
$genRustPath = Join-Path $repoRoot "kernel\src\audio\assets_audio.rs"

if (-not (Test-Path $packedDir)) {
    New-Item -ItemType Directory -Path $packedDir -Force | Out-Null
}

$csharpCode = @"
using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;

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

            reader.SetStreamSelection(0xFFFFFFFE, false); // ALL_STREAMS = false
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

            // Trim tiny MP3/AAC encoder lead-in silence so music starts crisply on frame 0!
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

Add-Type -TypeDefinition $csharpCode -Language CSharp

# Stage-67 Auto-Scanner: Scans ALL real user music files in `assets\audio\`
# (`.mp3`, `.mp4`, `.m4a`, `.wav`, `.flac`, `.ogg`, `.opus`), skipping system SFX (`BootUpSounds*`, `Keyboard*Sounds*`)!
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

function Parse-TrackMeta([System.IO.FileInfo]$f) {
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
    # Clean underscores and keep crisp UI display lengths
    $title = $title.Replace("_", " ").Trim()
    if ($title.Length -gt 24) { $title = $title.Substring(0, 24).Trim() }
    if ($artist.Length -gt 20) { $artist = $artist.Substring(0, 20).Trim() }
    return @{ Title = $title; Artist = $artist; Format = $fmtEnum; FileName = $f.Name }
}

$rustLines = New-Object System.Collections.Generic.List[string]
$rustLines.Add("//! Auto-generated by scripts/pack-audio.ps1 (Stage-67 Real User Assets Auto-Scanner!).")
$rustLines.Add("//! Scans ONLY real user music files placed inside `assets/audio/` — ZERO fake demo tracks!")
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
$rustLines.Add("pub struct ScannedAssetTrack {")
$rustLines.Add("    pub title: &'static str,")
$rustLines.Add("    pub artist: &'static str,")
$rustLines.Add("    pub filename: &'static str,")
$rustLines.Add("    pub format: AudioFormat,")
$rustLines.Add("    pub duration_sec: u32,")
$rustLines.Add("    pub bitrate_kbps: u16,")
$rustLines.Add("    pub bpm: u16,")
$rustLines.Add("    pub adpcm: PackedAdpcmTrack,")
$rustLines.Add("}")
$rustLines.Add("")

$idx = 0
$trackEntries = New-Object System.Collections.Generic.List[string]
$bpms = @(124, 134, 118, 128, 112, 120)

foreach ($f in $scannedFiles) {
    $meta = Parse-TrackMeta $f
    $outName = "scanned_track_${idx}.adpcm"
    $outFull = Join-Path $packedDir $outName
    $rate = 22050
    $maxSec = 60
    Write-Host "[pack-audio] [$idx] Decoding $($f.Name) -> $outName @ ${rate}Hz..." -ForegroundColor Cyan
    $samples = [NitrogenAudioPacker]::DecodeToImaAdpcm($f.FullName, $outFull, $rate, $maxSec)
    $bytes = (Get-Item $outFull).Length
    $durSec = [Math]::Max(1, [int][Math]::Round($samples / $rate))
    Write-Host "  -> OK! '$($meta.Title)' by '$($meta.Artist)' | $samples samples (${durSec}s), $([Math]::Round($bytes / 1024.0, 1)) KiB IMA-ADPCM!" -ForegroundColor Green

    $bpm = $bpms[$idx % $bpms.Length]
    $tEsc = Escape-RustStr $meta.Title
    $aEsc = Escape-RustStr $meta.Artist
    $fnEsc = Escape-RustStr $meta.FileName
    $entry = @"
    ScannedAssetTrack {
        title: "$tEsc",
        artist: "$aEsc",
        filename: "$fnEsc",
        format: $($meta.Format),
        duration_sec: $durSec,
        bitrate_kbps: 320,
        bpm: $bpm,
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

Set-Content -Path $genRustPath -Value ($rustLines -join "`r`n") -Encoding UTF8
Write-Host "[pack-audio] Generated $genRustPath with $idx real user music track(s)!" -ForegroundColor Green
