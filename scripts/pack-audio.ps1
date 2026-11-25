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

$tracks = @(
    @{ Id = "TRACK0_NITROGEN_ZENITH"; Src = "assets\audio\Nitrogen_Zenith.mp3"; Out = "track0_nitrogen_zenith.adpcm"; Rate = 22050; MaxSec = 65 },
    @{ Id = "TRACK1_BOOTUP_SOUNDS";   Src = "assets\audio\BootUpSounds.mp4";    Out = "track1_bootup_sounds.adpcm";   Rate = 22050; MaxSec = 30 },
    @{ Id = "TRACK2_KEYBOARD_SOUNDS"; Src = "assets\audio\Keyboard1Sounds.mp4"; Out = "track2_keyboard_sounds.adpcm"; Rate = 22050; MaxSec = 20 }
)

$rustLines = New-Object System.Collections.Generic.List[string]
$rustLines.Add("//! Auto-generated by `scripts/pack-audio.ps1` (Stage-39 Real User MP3/MP4 IMA-ADPCM Streams!).")
$rustLines.Add("//! Decoded from real user audio files via Windows Media Foundation (`22.05 kHz` IMA-ADPCM -> 2x interpolated `44.1 kHz` Stereo!).")
$rustLines.Add("")
$rustLines.Add("#[derive(Clone, Copy)]")
$rustLines.Add("pub struct PackedAdpcmTrack {")
$rustLines.Add("    pub sample_rate_hz: u32,")
$rustLines.Add("    pub total_samples: usize,")
$rustLines.Add("    pub data: &'static [u8],")
$rustLines.Add("}")
$rustLines.Add("")

foreach ($t in $tracks) {
    $srcFull = Join-Path $repoRoot $t.Src
    $outFull = Join-Path $packedDir $t.Out
    if (Test-Path $srcFull) {
        Write-Host "[pack-audio] Decoding $($t.Src) -> $($t.Out) @ $($t.Rate)Hz..." -ForegroundColor Cyan
        $samples = [NitrogenAudioPacker]::DecodeToImaAdpcm($srcFull, $outFull, $t.Rate, $t.MaxSec)
        $bytes = (Get-Item $outFull).Length
        $sec = [Math]::Round($samples / $t.Rate, 1)
        Write-Host "  -> OK! $samples samples (${sec}s), $([Math]::Round($bytes / 1024.0, 1)) KiB IMA-ADPCM!" -ForegroundColor Green
        $rustLines.Add("pub const $($t.Id): Option<PackedAdpcmTrack> = Some(PackedAdpcmTrack {")
        $rustLines.Add("    sample_rate_hz: $($t.Rate),")
        $rustLines.Add("    total_samples: $samples,")
        $rustLines.Add("    data: include_bytes!(`"../../../assets/packed/$($t.Out)`"),")
        $rustLines.Add("});")
    } else {
        $rustLines.Add("pub const $($t.Id): Option<PackedAdpcmTrack> = None;")
    }
}

$rustLines.Add("")
$rustLines.Add("pub fn packed_adpcm_for_track(track_idx: u8) -> Option<PackedAdpcmTrack> {")
$rustLines.Add("    match track_idx {")
$rustLines.Add("        0 => TRACK0_NITROGEN_ZENITH,")
$rustLines.Add("        1 => TRACK1_BOOTUP_SOUNDS,")
$rustLines.Add("        2 => TRACK2_KEYBOARD_SOUNDS,")
$rustLines.Add("        _ => None,")
$rustLines.Add("    }")
$rustLines.Add("}")

Set-Content -Path $genRustPath -Value ($rustLines -join "`r`n") -Encoding UTF8
Write-Host "[pack-audio] Generated $genRustPath cleanly!" -ForegroundColor Green
