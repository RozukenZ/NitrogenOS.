# NitrogenOS Stage-49 Build-Time Real Video + Audio Packer (`NVID` Container v1, ZERO External Dependencies!)
# Memakai Windows Media Foundation bawaan OS (`mfplat.dll` + `mfreadwrite.dll`) untuk men-decode
# video MP4 asli user di `assets\video\Douyin 2026.mp4` (H.264/HEVC + AAC) menjadi:
# 1. `assets\packed\video_douyin2026.nvid` — Frame RGB565 tajam + Audio IMA-ADPCM 22.05 kHz
#    (dimuat langsung QEMU ke Media RAM `0x4900_0000` Orange Pi 5 8GB -> 0 byte bloat di kernel ELF!).
# 2. `assets\packed\douyin2026_thumb.rgb565` — Thumbnail mini (`72x128` atau sesuai rasio, ~18 KiB)
#    yang tertanam di kernel sebagai poster galeri & fallback host tests.

$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$videoDir = Join-Path $repoRoot "assets\video"
$packedDir = Join-Path $repoRoot "assets\packed"
$genRustPath = Join-Path $repoRoot "kernel\src\ui\video_assets.rs"

if (-not (Test-Path $packedDir)) {
    New-Item -ItemType Directory -Path $packedDir -Force | Out-Null
}

$inputVideo = Get-ChildItem -Path $videoDir -Filter "*.mp4" | Select-Object -First 1
if (-not $inputVideo) {
    throw "Tidak ditemukan file .mp4 di $videoDir"
}

$outNvid = Join-Path $packedDir "video_douyin2026.nvid"
$outThumb = Join-Path $packedDir "douyin2026_thumb.rgb565"

$csharpCode = @"
using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;

public static class NitrogenVideoPacker {
    private static readonly Guid MF_MT_MAJOR_TYPE = new Guid("48eba18e-f8c9-4687-bf11-0a74c9f96a8f");
    private static readonly Guid MF_MT_SUBTYPE = new Guid("f7e34c9a-42e8-4714-b74b-cb29d72c35e5");
    private static readonly Guid MF_MT_FRAME_SIZE = new Guid("1652c33d-d6b2-4012-b834-72030849a37d");
    private static readonly Guid MF_MT_DEFAULT_STRIDE = new Guid("644b4e48-1e02-4516-b0eb-c01ca9d49ac6");
    private static readonly Guid MF_MT_AUDIO_NUM_CHANNELS = new Guid("37e48bf5-645e-4c5b-89de-ada9e29b696a");
    private static readonly Guid MF_MT_AUDIO_SAMPLES_PER_SECOND = new Guid("5faeeae7-0290-4c31-9e8a-c534f68d9dba");
    private static readonly Guid MF_MT_AUDIO_BITS_PER_SAMPLE = new Guid("f2deb57f-40fa-4764-aa33-ed4f2d1ff669");
    private static readonly Guid MF_SOURCE_READER_ENABLE_VIDEO_PROCESSING = new Guid("fb394f3d-ccf1-42ee-bbb3-f9b845d5681d");

    private static readonly Guid MFMediaType_Video = new Guid("73646976-0000-0010-8000-00aa00389b71");
    private static readonly Guid MFVideoFormat_RGB32 = new Guid("00000016-0000-0010-8000-00aa00389b71");
    private static readonly Guid MFMediaType_Audio = new Guid("73647561-0000-0010-8000-00aa00389b71");
    private static readonly Guid MFAudioFormat_PCM = new Guid("00000001-0000-0010-8000-00aa00389b71");

    private const uint MF_VERSION = 0x00020070;
    private const uint MF_SOURCE_READER_FIRST_VIDEO_STREAM = 0xFFFFFFFC;
    private const uint MF_SOURCE_READER_FIRST_AUDIO_STREAM = 0xFFFFFFFD;
    private const uint MF_SOURCE_READERF_ENDOFSTREAM = 0x00000002;
    private const uint MF_SOURCE_READERF_CURRENTMEDIATYPECHANGED = 0x00000020;

    [DllImport("mfplat.dll", ExactSpelling = true)]
    private static extern int MFStartup(uint version, uint dwFlags);

    [DllImport("mfplat.dll", ExactSpelling = true)]
    private static extern int MFShutdown();

    [DllImport("mfplat.dll", ExactSpelling = true)]
    private static extern int MFCreateMediaType(out IMFMediaType ppMFType);

    [DllImport("mfplat.dll", ExactSpelling = true)]
    private static extern int MFCreateAttributes(out IMFAttributes ppMFAttributes, uint cInitialSize);

    [DllImport("mfreadwrite.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    private static extern int MFCreateSourceReaderFromURL(string pwszURL, IMFAttributes pAttributes, out IMFSourceReader ppSourceReader);

    [ComImport, InterfaceType(ComInterfaceType.InterfaceIsIUnknown), Guid("2cd2d921-c447-44a7-a13c-4adabfc247e3")]
    private interface IMFAttributes {
        void _GetItem(); void _GetItemType(); void _CompareItem(); void _Compare();
        [PreserveSig] int GetUINT32(ref Guid guidKey, out uint punValue);
        [PreserveSig] int GetUINT64(ref Guid guidKey, out ulong punValue);
        void _GetDouble(); void _GetGUID();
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
        [PreserveSig] int GetUINT32(ref Guid guidKey, out uint punValue);
        [PreserveSig] int GetUINT64(ref Guid guidKey, out ulong punValue);
        void _GetDouble(); void _GetGUID();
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
        [PreserveSig] int GetCurrentMediaType(uint dwStreamIndex, out IMFMediaType ppMediaType);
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

    private static byte[] DownsampleRgb32ToRgb565(byte[] src, int srcW, int srcH, int stride, int dstW, int dstH) {
        byte[] dst = new byte[dstW * dstH * 2];
        bool bottomUp = stride < 0;
        int absStride = Math.Abs(stride);
        if (absStride < srcW * 4) absStride = srcW * 4;
        for (int dy = 0; dy < dstH; dy++) {
            int sy = (int)(((long)dy * srcH) / dstH);
            if (sy >= srcH) sy = srcH - 1;
            int actualY = bottomUp ? (srcH - 1 - sy) : sy;
            int srow = actualY * absStride;
            int drow = dy * dstW * 2;
            for (int dx = 0; dx < dstW; dx++) {
                int sx = (int)(((long)dx * srcW) / dstW);
                if (sx >= srcW) sx = srcW - 1;
                int si = srow + sx * 4;
                if (si + 2 >= src.Length) continue;
                int b = src[si];
                int g = src[si + 1];
                int r = src[si + 2];
                ushort p565 = (ushort)(((r & 0xF8) << 8) | ((g & 0xFC) << 3) | (b >> 3));
                dst[drow + dx * 2] = (byte)(p565 & 0xFF);
                dst[drow + dx * 2 + 1] = (byte)((p565 >> 8) & 0xFF);
            }
        }
        return dst;
    }

    private static byte[] DecodeAudioAdpcm(string inputPath, int targetRate, int maxSeconds) {
        IMFSourceReader reader;
        int hr = MFCreateSourceReaderFromURL(inputPath, null, out reader);
        if (hr < 0) return new byte[0];
        try {
            IMFMediaType pcmType;
            hr = MFCreateMediaType(out pcmType);
            if (hr < 0) return new byte[0];
            Guid major = MF_MT_MAJOR_TYPE, sub = MF_MT_SUBTYPE;
            Guid mtAudio = MFMediaType_Audio, fmtPcm = MFAudioFormat_PCM;
            Guid chKey = MF_MT_AUDIO_NUM_CHANNELS, rateKey = MF_MT_AUDIO_SAMPLES_PER_SECOND, bitsKey = MF_MT_AUDIO_BITS_PER_SAMPLE;
            pcmType.SetGUID(ref major, ref mtAudio);
            pcmType.SetGUID(ref sub, ref fmtPcm);
            pcmType.SetUINT32(ref chKey, 1);
            pcmType.SetUINT32(ref rateKey, (uint)targetRate);
            pcmType.SetUINT32(ref bitsKey, 16);
            hr = reader.SetCurrentMediaType(MF_SOURCE_READER_FIRST_AUDIO_STREAM, IntPtr.Zero, pcmType);
            if (hr < 0) return new byte[0];
            reader.SetStreamSelection(MF_SOURCE_READER_FIRST_AUDIO_STREAM, true);

            int maxSamples = targetRate * maxSeconds;
            List<short> pcm = new List<short>(Math.Min(maxSamples, targetRate * 35));
            while (pcm.Count < maxSamples) {
                uint actualStream, flags;
                long ts;
                IMFSample sample;
                hr = reader.ReadSample(MF_SOURCE_READER_FIRST_AUDIO_STREAM, 0, out actualStream, out flags, out ts, out sample);
                if (hr < 0 || (flags & MF_SOURCE_READERF_ENDOFSTREAM) != 0) break;
                if (sample == null) continue;
                IMFMediaBuffer buf;
                hr = sample.ConvertToContiguousBuffer(out buf);
                if (hr < 0 || buf == null) { Marshal.ReleaseComObject(sample); continue; }
                IntPtr ptr; uint maxLen, curLen;
                hr = buf.Lock(out ptr, out maxLen, out curLen);
                if (hr >= 0 && curLen >= 2) {
                    int n = (int)(curLen / 2);
                    byte[] raw = new byte[n * 2];
                    Marshal.Copy(ptr, raw, 0, n * 2);
                    for (int i = 0; i < n && pcm.Count < maxSamples; i++) {
                        short s = (short)(raw[i * 2] | (raw[i * 2 + 1] << 8));
                        pcm.Add(s);
                    }
                    buf.Unlock();
                }
                Marshal.ReleaseComObject(buf);
                Marshal.ReleaseComObject(sample);
            }
            if (pcm.Count < 16) return new byte[0];

            // Normalize softly
            int peak = 1;
            foreach (short s in pcm) { int a = Math.Abs((int)s); if (a > peak) peak = a; }
            double gain = Math.Min(2.0, 27000.0 / peak);

            int predictor = 0, stepIndex = 0;
            byte[] adpcm = new byte[(pcm.Count + 1) / 2];
            for (int i = 0; i < pcm.Count; i++) {
                int target = (int)(pcm[i] * gain);
                if (target > 32767) target = 32767;
                if (target < -32768) target = -32768;
                int step = StepTable[stepIndex];
                int diff = target - predictor;
                int nibble = 0;
                if (diff < 0) { nibble = 8; diff = -diff; }
                int vpdiff = step >> 3;
                if (diff >= step) { nibble |= 4; diff -= step; vpdiff += step; }
                step >>= 1;
                if (diff >= step) { nibble |= 2; diff -= step; vpdiff += step; }
                step >>= 1;
                if (diff >= step) { nibble |= 1; vpdiff += step; }
                if ((nibble & 8) != 0) predictor -= vpdiff; else predictor += vpdiff;
                if (predictor > 32767) predictor = 32767;
                if (predictor < -32768) predictor = -32768;
                stepIndex += IndexTable[nibble];
                if (stepIndex < 0) stepIndex = 0;
                if (stepIndex > 88) stepIndex = 88;
                if ((i & 1) == 0) adpcm[i >> 1] = (byte)(nibble & 0x0F);
                else adpcm[i >> 1] |= (byte)((nibble & 0x0F) << 4);
            }
            return adpcm;
        } finally {
            Marshal.ReleaseComObject(reader);
        }
    }

    public static string PackVideo(string inputPath, string outNvidPath, string outThumbPath, int targetFps, int maxFrames) {
        int hr = MFStartup(MF_VERSION, 0);
        if (hr < 0) throw new Exception("MFStartup failed: 0x" + hr.ToString("X"));
        try {
            IMFAttributes attrs;
            MFCreateAttributes(out attrs, 1);
            Guid procKey = MF_SOURCE_READER_ENABLE_VIDEO_PROCESSING;
            attrs.SetUINT32(ref procKey, 1);

            IMFSourceReader reader;
            hr = MFCreateSourceReaderFromURL(inputPath, attrs, out reader);
            Marshal.ReleaseComObject(attrs);
            if (hr < 0) throw new Exception("MFCreateSourceReaderFromURL failed: 0x" + hr.ToString("X"));

            int srcW = 720, srcH = 1280, stride = 0;
            int dstW = 144, dstH = 256;
            int thumbW = 72, thumbH = 128;
            List<byte[]> frames = new List<byte[]>();
            byte[] thumbFrame = null;
            long lastTs100ns = 0;

            try {
                IMFMediaType vidType;
                MFCreateMediaType(out vidType);
                Guid major = MF_MT_MAJOR_TYPE, sub = MF_MT_SUBTYPE;
                Guid mtVid = MFMediaType_Video, fmtRgb = MFVideoFormat_RGB32;
                vidType.SetGUID(ref major, ref mtVid);
                vidType.SetGUID(ref sub, ref fmtRgb);
                hr = reader.SetCurrentMediaType(MF_SOURCE_READER_FIRST_VIDEO_STREAM, IntPtr.Zero, vidType);
                if (hr < 0) throw new Exception("SetCurrentMediaType(RGB32) failed: 0x" + hr.ToString("X"));
                reader.SetStreamSelection(MF_SOURCE_READER_FIRST_VIDEO_STREAM, true);

                Action refreshDims = () => {
                    IMFMediaType cur;
                    if (reader.GetCurrentMediaType(MF_SOURCE_READER_FIRST_VIDEO_STREAM, out cur) >= 0 && cur != null) {
                        Guid fsKey = MF_MT_FRAME_SIZE, stKey = MF_MT_DEFAULT_STRIDE;
                        ulong packedSize;
                        if (cur.GetUINT64(ref fsKey, out packedSize) >= 0) {
                            srcW = (int)(packedSize >> 32);
                            srcH = (int)(packedSize & 0xFFFFFFFF);
                        }
                        uint uStride;
                        if (cur.GetUINT32(ref stKey, out uStride) >= 0) {
                            stride = unchecked((int)uStride);
                        } else {
                            stride = srcW * 4;
                        }
                        Marshal.ReleaseComObject(cur);
                    }
                    // Preserve exact aspect ratio cleanly inside ~36,864 px/frame (73 KiB/frame RGB565!)
                    if (srcW > srcH) {
                        dstW = 240;
                        dstH = Math.Max(96, ((240 * srcH) / Math.Max(1, srcW)) & ~1);
                        thumbW = 96;
                        thumbH = Math.Max(48, ((96 * srcH) / Math.Max(1, srcW)) & ~1);
                    } else if (srcH > srcW) {
                        dstH = 240;
                        dstW = Math.Max(96, ((240 * srcW) / Math.Max(1, srcH)) & ~1);
                        thumbH = 112;
                        thumbW = Math.Max(48, ((112 * srcW) / Math.Max(1, srcH)) & ~1);
                    } else {
                        dstW = 192; dstH = 192;
                        thumbW = 88; thumbH = 88;
                    }
                };
                refreshDims();

                long frameInterval100ns = 10000000L / targetFps;
                long nextTargetTs = 0;

                while (frames.Count < maxFrames) {
                    uint actualStream, flags;
                    long ts;
                    IMFSample sample;
                    hr = reader.ReadSample(MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, out actualStream, out flags, out ts, out sample);
                    if (hr < 0 || (flags & MF_SOURCE_READERF_ENDOFSTREAM) != 0) break;
                    if ((flags & MF_SOURCE_READERF_CURRENTMEDIATYPECHANGED) != 0) refreshDims();
                    if (sample == null) continue;

                    if (ts >= nextTargetTs || frames.Count == 0) {
                        IMFMediaBuffer buf;
                        if (sample.ConvertToContiguousBuffer(out buf) >= 0 && buf != null) {
                            IntPtr ptr; uint maxLen, curLen;
                            if (buf.Lock(out ptr, out maxLen, out curLen) >= 0 && curLen > 0) {
                                byte[] raw = new byte[curLen];
                                Marshal.Copy(ptr, raw, 0, (int)curLen);
                                buf.Unlock();
                                frames.Add(DownsampleRgb32ToRgb565(raw, srcW, srcH, stride, dstW, dstH));
                                if (thumbFrame == null && (frames.Count == 1 || frames.Count == 8)) {
                                    thumbFrame = DownsampleRgb32ToRgb565(raw, srcW, srcH, stride, thumbW, thumbH);
                                } else if (frames.Count == 8) {
                                    // Grab a vibrant frame slightly past intro fade-in for Gallery poster!
                                    thumbFrame = DownsampleRgb32ToRgb565(raw, srcW, srcH, stride, thumbW, thumbH);
                                }
                                lastTs100ns = ts;
                                nextTargetTs = ts + frameInterval100ns;
                            }
                            Marshal.ReleaseComObject(buf);
                        }
                    }
                    Marshal.ReleaseComObject(sample);
                }
            } finally {
                Marshal.ReleaseComObject(reader);
            }

            int durationMs = Math.Max(1000, (int)(lastTs100ns / 10000) + (1000 / targetFps));
            int maxAudioSec = (durationMs / 1000) + 2;
            byte[] adpcm = DecodeAudioAdpcm(inputPath, 22050, maxAudioSec);

            int frameBytes = dstW * dstH * 2;
            uint audioOffset = (uint)(40 + frames.Count * frameBytes);

            using (var bw = new BinaryWriter(File.Create(outNvidPath))) {
                bw.Write((byte)'N'); bw.Write((byte)'V'); bw.Write((byte)'I'); bw.Write((byte)'D');
                bw.Write((uint)1);                  // version
                bw.Write((uint)dstW);               // width
                bw.Write((uint)dstH);               // height
                bw.Write((uint)targetFps);          // fps
                bw.Write((uint)frames.Count);       // frame_count
                bw.Write((uint)durationMs);         // duration_ms
                bw.Write((uint)audioOffset);        // audio_offset
                bw.Write((uint)adpcm.Length);       // audio_len
                bw.Write((uint)22050);              // audio_sample_rate
                foreach (var f in frames) bw.Write(f);
                if (adpcm.Length > 0) bw.Write(adpcm);
            }

            if (thumbFrame != null) {
                File.WriteAllBytes(outThumbPath, thumbFrame);
            }

            return string.Format("{0}|{1}|{2}|{3}|{4}|{5}|{6}|{7}|{8}",
                srcW, srcH, dstW, dstH, frames.Count, durationMs, adpcm.Length, thumbW, thumbH);
        } finally {
            MFShutdown();
        }
    }
}
"@

Add-Type -TypeDefinition $csharpCode -Language CSharp

Write-Host "[pack-video] Decoding '$($inputVideo.Name)' via Windows Media Foundation -> NVID v1 (RGB565 + IMA-ADPCM)..." -ForegroundColor Cyan
$res = [NitrogenVideoPacker]::PackVideo($inputVideo.FullName, $outNvid, $outThumb, 10, 320)
$parts = $res.Split("|")
$srcW = [int]$parts[0]; $srcH = [int]$parts[1]
$dstW = [int]$parts[2]; $dstH = [int]$parts[3]
$frameCount = [int]$parts[4]; $durationMs = [int]$parts[5]
$audioLen = [int]$parts[6]; $thumbW = [int]$parts[7]; $thumbH = [int]$parts[8]
$nvidSize = (Get-Item $outNvid).Length
$thumbSize = (Get-Item $outThumb).Length

$sec = [int][math]::Floor($durationMs / 1000)
$mm = [int][math]::Floor($sec / 60)
$ss = [int]($sec % 60)
$durLabel = "{0}:{1:D2}" -f $mm, $ss

Write-Host ("[pack-video] OK! Source={0}x{1} -> Packed={2}x{3} @ 10fps, {4} frames ({5}), Audio={6} KiB, Total NVID={7:N2} MiB, Thumb={8}x{9} ({10} B)" -f `
    $srcW, $srcH, $dstW, $dstH, $frameCount, $durLabel, [math]::Round($audioLen / 1024, 1), ($nvidSize / 1MB), $thumbW, $thumbH, $thumbSize) -ForegroundColor Green

$rustSrc = @"
//! Auto-generated by `scripts/pack-video.ps1` from user's REAL video `assets/video/$($inputVideo.Name)`!
//! - Full high-res NVID container (`$($dstW)x$($dstH)` RGB565 @ 10 FPS + 22.05 kHz IMA-ADPCM audio, $([math]::Round($nvidSize / 1MB, 2)) MiB)
//!   is loaded directly into Orange Pi 5 Media RAM at `NVID_MEDIA_RAM_BASE = 0x4900_0000` (0 bytes kernel ELF bloat!).
//! - Crisp embedded poster thumbnail (`$($thumbW)x$($thumbH)` RGB565, $thumbSize bytes) is always available for Gallery & host tests!

pub const USER_VIDEO_TITLE: &str = "Douyin 2026";
pub const USER_VIDEO_DURATION_MS: u32 = $durationMs;
pub const USER_VIDEO_DURATION_LABEL: &str = "$durLabel";
pub const USER_VIDEO_FPS: u32 = 10;
pub const USER_VIDEO_FRAME_COUNT: u32 = $frameCount;
pub const USER_VIDEO_PACKED_W: usize = $dstW;
pub const USER_VIDEO_PACKED_H: usize = $dstH;

pub const USER_VIDEO_THUMB_W: usize = $thumbW;
pub const USER_VIDEO_THUMB_H: usize = $thumbH;
pub static USER_VIDEO_THUMB_RGB565: &[u8] = include_bytes!("../../../assets/packed/douyin2026_thumb.rgb565");
"@

Set-Content -Path $genRustPath -Value $rustSrc -Encoding UTF8
Write-Host "[pack-video] Generated $genRustPath!" -ForegroundColor Green
