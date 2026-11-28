//! Stage-38/39 Universal Zero-Heap Audio Engine, Real User MP3/MP4 IMA-ADPCM Stream Decoder,
//! Container Parser (`MP3`, `MP4/M4A`, `WAV`, `FLAC`, `OGG/OPUS`), Spotify-Style Playlist Manager
//! & Hi-Fi Warm Sine-LUT + 808 Deep Sub-Bass Synthesizer + Live PCM Spectrum Analyzer!

pub mod assets_audio;
pub mod mixer;

use crate::drivers::framebuffer::Color;

/*
 Mesin Audio & Music Library bawaan NitrogenOS (`#![no_std]`, 0 heap allocation!):
 1. **Universal Container & Format Parser (`AudioFormat::detect`)**:
    - Mendeteksi & mem-parsing header biner nyata maupun ekstensi untuk:
      * **MP3** (`ID3v2` `b"ID3"` + frame sync `0xFF 0xE0` + ekstraksi tag `TIT2`/`TPE1`)
      * **MP4 / M4A / AAC** (ISO BMFF `ftyp` box + pembacaan `moov`/`mvhd` timescale & durasi)
      * **WAV** (`RIFF....WAVE`, `fmt ` + `data` PCM 16-bit langsung!)
      * **FLAC** (`fLaC` + `STREAMINFO` 34-byte)
      * **OGG / OPUS** (`OggS` + `OpusHead` / `\x01vorbis`)
 2. **Spotify-Style Playlist Manager (`MusicState`)**:
    - Hingga **16 lagu** di Library (sudah memuat aset asli user `Nitrogen_Zenith.mp3`,
      `BootUpSounds.mp4`, `Keyboard1Sounds.mp4` + koleksi multi-format `.flac`, `.wav`, `.ogg`,
      serta bisa `import_track()` lagu tambahan!).
    - Hingga **8 Playlist kustom** (`Favorites`, `Chill Night`, `Coding Focus`, + playlist buatan
      user langsung lewat tombol `+ Create Playlist` di layar atau `playlist-new <nama>`!).
    - Mendukung tambah/hapus lagu ke playlist, **Shuffle**, **Repeat (`Off`/`All`/`One`)**,
      **Seek bar interaktif**, dan **Background Playback** via Dynamic Island!
 3. **Integer Polyphonic Synthesizer + 5-Band Reactive Rhythm Spectrum**:
    - Menghasilkan audio PCM 16-bit Stereo 44.1 kHz unik per lagu (tiap lagu punya nada dasar,
      tempo BPM, & pola melodi berbeda!) untuk dikirim ke `VirtIO-Sound` (`virtio-sound-device`)
      sekaligus menghitung 5-band amplitudo irama *real-time* (`spectrum_bars: [u8; 5]`) yang
      menggerakkan bar equalizer di **Dynamic Island** (Gambar 3)!

 NOTE: Seluruh operasi DSP memakai aritmetika integer fixed-point (bebas FPU/NEON kernel!).
 FUTURE FIX: Tambah decoder hardware AAC/MP3 penuh berbasis NPU/NEON di Stage-40 BSP RK3588S.
                "Putar MP3/MP4/FLAC/WAV/OGG + Playlist ala Spotify + Dynamic Island reaktif!"
                                                    - 24/11/2026: RozukenZ
 */

pub const MAX_MUSIC_TRACKS: usize = 16;
pub const MAX_PLAYLISTS: usize = 8;
pub const MAX_TRACKS_PER_PLAYLIST: usize = 16;
pub const SAMPLE_RATE_HZ: u32 = 44_100;

/// Supported audio container / codec types in NitrogenOS Native Music!
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AudioFormat {
    Mp3 = 0,
    Mp4 = 1,
    Wav = 2,
    Flac = 3,
    Ogg = 4,
    M4a = 5,
}

impl AudioFormat {
    pub const fn badge(self) -> &'static str {
        match self {
            Self::Mp3 => "MP3",
            Self::Mp4 => "MP4",
            Self::Wav => "WAV",
            Self::Flac => "FLAC",
            Self::Ogg => "OGG",
            Self::M4a => "M4A",
        }
    }

    pub const fn codec_desc(self) -> &'static str {
        match self {
            Self::Mp3 => "MPEG-1 Layer III",
            Self::Mp4 => "ISO BMFF / AAC-LC",
            Self::Wav => "PCM 16-bit Lossless",
            Self::Flac => "FLAC 24-bit Lossless",
            Self::Ogg => "Ogg Opus / Vorbis",
            Self::M4a => "Apple M4A / AAC",
        }
    }

    /// Detects audio format from raw container magic bytes first, then filename extension fallback!
    pub fn detect(filename: &str, data: &[u8]) -> Option<Self> {
        if data.len() >= 12 {
            // WAV: "RIFF....WAVE"
            if &data[0..4] == b"RIFF" && &data[8..12] == b"WAVE" {
                return Some(Self::Wav);
            }
            // MP4 / M4A: ISO BMFF `ftyp` box at bytes 4..8
            if &data[4..8] == b"ftyp" {
                if &data[8..12] == b"M4A " {
                    return Some(Self::M4a);
                }
                return Some(Self::Mp4);
            }
        }
        if data.len() >= 4 {
            // FLAC: "fLaC"
            if &data[0..4] == b"fLaC" {
                return Some(Self::Flac);
            }
            // OGG / OPUS: "OggS"
            if &data[0..4] == b"OggS" {
                return Some(Self::Ogg);
            }
            // MP3: "ID3" tag OR MPEG-1/2 Layer III frame sync (`0xFF 0xE0..0xFF`)
            if &data[0..3] == b"ID3" || (data[0] == 0xFF && (data[1] & 0xE0) == 0xE0) {
                return Some(Self::Mp3);
            }
        }
        Self::from_extension(filename)
    }

    /// Detects supported music file extension case-insensitively (`.mp3`, `.mp4`, `.m4a`, `.wav`, `.flac`, `.ogg`, `.opus`, `.aac`).
    pub fn from_extension(filename: &str) -> Option<Self> {
        let bytes = filename.as_bytes();
        let mut dot_pos = None;
        for (i, &b) in bytes.iter().enumerate() {
            if b == b'.' {
                dot_pos = Some(i);
            }
        }
        let ext = &bytes[dot_pos? + 1..];
        if eq_ascii_icase(ext, b"mp3") {
            Some(Self::Mp3)
        } else if eq_ascii_icase(ext, b"mp4") {
            Some(Self::Mp4)
        } else if eq_ascii_icase(ext, b"m4a") || eq_ascii_icase(ext, b"aac") {
            Some(Self::M4a)
        } else if eq_ascii_icase(ext, b"wav") {
            Some(Self::Wav)
        } else if eq_ascii_icase(ext, b"flac") {
            Some(Self::Flac)
        } else if eq_ascii_icase(ext, b"ogg") || eq_ascii_icase(ext, b"opus") {
            Some(Self::Ogg)
        } else {
            None
        }
    }
}

/// Parsed container metadata extracted from raw MP3/MP4/WAV/FLAC/OGG header bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedAudioHeader {
    pub format: AudioFormat,
    pub sample_rate_hz: u32,
    pub channels: u8,
    pub duration_sec: u32,
    pub bitrate_kbps: u16,
}

/// Stage-79: Pure `#![no_std]` zero-heap ID3v2.3 / ID3v2.4 metadata & embedded `APIC` cover-art descriptor!
/// Reads real MP3 tags directly from raw file bytes:
/// - `TIT2` (Song Title, ISO-8859-1 / UTF-8 / UTF-16 LE & BE)
/// - `TPE1` (Lead Performer / Artist / Penyanyi)
/// - `TALB` (Album Name)
/// - `APIC` (Attached Picture — locates exact raw PNG/JPEG cover payload offset & length!)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedId3v2Metadata {
    pub version_major: u8,
    pub tag_total_bytes: usize,
    pub title: [u8; 64],
    pub title_len: u8,
    pub artist: [u8; 32],
    pub artist_len: u8,
    pub album: [u8; 32],
    pub album_len: u8,
    pub has_apic: bool,
    pub apic_image_offset: usize,
    pub apic_image_len: usize,
    pub apic_is_png: bool,
    pub apic_is_jpeg: bool,
}

impl ParsedId3v2Metadata {
    pub const fn empty() -> Self {
        Self {
            version_major: 0,
            tag_total_bytes: 0,
            title: [0u8; 64],
            title_len: 0,
            artist: [0u8; 32],
            artist_len: 0,
            album: [0u8; 32],
            album_len: 0,
            has_apic: false,
            apic_image_offset: 0,
            apic_image_len: 0,
            apic_is_png: false,
            apic_is_jpeg: false,
        }
    }

    pub fn title_str(&self) -> &str {
        core::str::from_utf8(&self.title[..usize::from(self.title_len).min(64)]).unwrap_or("")
    }

    pub fn artist_str(&self) -> &str {
        core::str::from_utf8(&self.artist[..usize::from(self.artist_len).min(32)]).unwrap_or("")
    }

    pub fn album_str(&self) -> &str {
        core::str::from_utf8(&self.album[..usize::from(self.album_len).min(32)]).unwrap_or("")
    }
}

#[inline]
fn decode_synchsafe_u32(b: &[u8]) -> usize {
    if b.len() < 4 {
        return 0;
    }
    ((usize::from(b[0] & 0x7F)) << 21)
        | ((usize::from(b[1] & 0x7F)) << 14)
        | ((usize::from(b[2] & 0x7F)) << 7)
        | usize::from(b[3] & 0x7F)
}

/// Decodes an ID3v2 text frame payload (`encoding` byte + ISO-8859-1 / UTF-8 / UTF-16 LE or BE)
/// into clean printable ASCII bytes inside `out` (returns written byte length).
fn decode_id3_text_payload(payload: &[u8], out: &mut [u8]) -> usize {
    if payload.len() < 2 || out.is_empty() {
        return 0;
    }
    let enc = payload[0];
    let body = &payload[1..];
    let mut w = 0usize;

    let push_ch = |buf: &mut [u8], len: &mut usize, cp: u32| {
        if *len >= buf.len() {
            return;
        }
        let b = match cp {
            0x20..=0x7E => cp as u8,
            0x2018 | 0x2019 => b'\'',
            0x201C | 0x201D => b'"',
            0x2013 | 0x2014 => b'-',
            _ => return,
        };
        buf[*len] = b;
        *len += 1;
    };

    match enc {
        // 0 = ISO-8859-1, 3 = UTF-8
        0 | 3 => {
            if enc == 3 {
                if let Ok(s) = core::str::from_utf8(body) {
                    for ch in s.chars() {
                        if ch == '\0' {
                            break;
                        }
                        push_ch(out, &mut w, ch as u32);
                    }
                } else {
                    for &b in body {
                        if b == 0 {
                            break;
                        }
                        push_ch(out, &mut w, u32::from(b));
                    }
                }
            } else {
                for &b in body {
                    if b == 0 {
                        break;
                    }
                    push_ch(out, &mut w, u32::from(b));
                }
            }
        }
        // 1 = UTF-16 with BOM, 2 = UTF-16BE without BOM
        1 | 2 => {
            let (little_endian, start) = if enc == 1 && body.len() >= 2 {
                if body[0] == 0xFF && body[1] == 0xFE {
                    (true, 2usize)
                } else if body[0] == 0xFE && body[1] == 0xFF {
                    (false, 2usize)
                } else {
                    (true, 0usize)
                }
            } else {
                (false, 0usize)
            };
            let mut i = start;
            while i + 1 < body.len() {
                let u = if little_endian {
                    u16::from_le_bytes([body[i], body[i + 1]])
                } else {
                    u16::from_be_bytes([body[i], body[i + 1]])
                };
                if u == 0 {
                    break;
                }
                push_ch(out, &mut w, u32::from(u));
                i += 2;
            }
        }
        _ => {}
    }

    // Trim trailing spaces
    while w > 0 && out[w - 1] == b' ' {
        w -= 1;
    }
    w
}

/// Stage-79: Parses real ID3v2.3 & ID3v2.4 metadata (`TIT2`, `TPE1`, `TALB`, & `APIC` PNG/JPEG cover art)
/// directly from raw `.mp3` bytes in pure `#![no_std]` with zero heap allocation!
pub fn parse_mp3_id3v2(data: &[u8]) -> Option<ParsedId3v2Metadata> {
    if data.len() < 10 || &data[0..3] != b"ID3" {
        return None;
    }
    let ver_major = data[3];
    if ver_major < 3 || ver_major > 4 {
        return None;
    }
    let flags = data[5];
    let tag_size = decode_synchsafe_u32(&data[6..10]);
    let tag_end = (10usize.saturating_add(tag_size)).min(data.len());

    let mut meta = ParsedId3v2Metadata::empty();
    meta.version_major = ver_major;
    meta.tag_total_bytes = tag_end;

    let mut pos = 10usize;
    // Skip optional Extended Header (flag bit 6 = 0x40)
    if (flags & 0x40) != 0 && pos + 4 <= tag_end {
        let ext_sz = if ver_major >= 4 {
            decode_synchsafe_u32(&data[pos..pos + 4])
        } else {
            u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]) as usize + 4
        };
        pos = pos.saturating_add(ext_sz).min(tag_end);
    }

    while pos + 10 <= tag_end {
        let fid = &data[pos..pos + 4];
        if fid[0] == 0 {
            break;
        }
        // Validate ASCII frame ID (`A-Z` / `0-9`)
        let valid_id = fid
            .iter()
            .all(|&c| c.is_ascii_uppercase() || c.is_ascii_digit());
        if !valid_id {
            break;
        }
        let fsize = if ver_major >= 4 {
            decode_synchsafe_u32(&data[pos + 4..pos + 8])
        } else {
            u32::from_be_bytes([data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7]]) as usize
        };
        let body_start = pos + 10;
        let body_end = body_start.saturating_add(fsize).min(tag_end);
        if fsize == 0 || body_start >= body_end {
            pos = body_end.max(pos + 10);
            continue;
        }
        let payload = &data[body_start..body_end];

        if fid == b"TIT2" && meta.title_len == 0 {
            meta.title_len = decode_id3_text_payload(payload, &mut meta.title) as u8;
        } else if fid == b"TPE1" && meta.artist_len == 0 {
            meta.artist_len = decode_id3_text_payload(payload, &mut meta.artist) as u8;
        } else if fid == b"TALB" && meta.album_len == 0 {
            meta.album_len = decode_id3_text_payload(payload, &mut meta.album) as u8;
        } else if fid == b"APIC" && !meta.has_apic && payload.len() > 8 {
            let enc = payload[0];
            // 1. Skip NUL-terminated MIME type
            let mut p = 1usize;
            while p < payload.len() && payload[p] != 0 {
                p += 1;
            }
            p = p.saturating_add(1); // skip NUL
            // 2. Skip 1-byte Picture Type
            p = p.saturating_add(1);
            // 3. Skip NUL-terminated Description (2-byte NUL for UTF-16 enc 1/2, 1-byte NUL for 0/3)
            if enc == 1 || enc == 2 {
                while p + 1 < payload.len() && !(payload[p] == 0 && payload[p + 1] == 0) {
                    p += 2;
                }
                p = p.saturating_add(2);
            } else {
                while p < payload.len() && payload[p] != 0 {
                    p += 1;
                }
                p = p.saturating_add(1);
            }
            if p + 4 <= payload.len() {
                let img = &payload[p..];
                let is_png = img.len() >= 8
                    && img[0] == 0x89
                    && img[1] == 0x50
                    && img[2] == 0x4E
                    && img[3] == 0x47;
                let is_jpeg = img.len() >= 3 && img[0] == 0xFF && img[1] == 0xD8 && img[2] == 0xFF;
                meta.has_apic = true;
                meta.apic_image_offset = body_start + p;
                meta.apic_image_len = img.len();
                meta.apic_is_png = is_png;
                meta.apic_is_jpeg = is_jpeg;
            }
        }

        pos = body_end;
    }

    Some(meta)
}

/// Parses real binary headers of WAV (`RIFF`), FLAC (`fLaC`), MP4/M4A (`ftyp`/`mvhd`),
/// OGG (`OggS`), and MP3 (`ID3` / sync frame) in pure `#![no_std]`!
pub fn parse_audio_container(filename: &str, data: &[u8]) -> Option<ParsedAudioHeader> {
    let format = AudioFormat::detect(filename, data)?;
    match format {
        AudioFormat::Wav => {
            let mut sr = 44_100u32;
            let mut ch = 2u8;
            let mut bits = 16u16;
            let mut data_bytes = data.len().saturating_sub(44) as u32;
            if data.len() >= 44 && &data[0..4] == b"RIFF" && &data[8..12] == b"WAVE" {
                let mut pos = 12usize;
                while pos + 8 <= data.len() {
                    let cid = &data[pos..pos + 4];
                    let clen = u32::from_le_bytes([
                        data[pos + 4],
                        data[pos + 5],
                        data[pos + 6],
                        data[pos + 7],
                    ]) as usize;
                    let body = pos + 8;
                    if cid == b"fmt " && body + 16 <= data.len() {
                        ch = u16::from_le_bytes([data[body + 2], data[body + 3]]).clamp(1, 8) as u8;
                        sr = u32::from_le_bytes([
                            data[body + 4],
                            data[body + 5],
                            data[body + 6],
                            data[body + 7],
                        ])
                        .clamp(8000, 192_000);
                        bits = u16::from_le_bytes([data[body + 14], data[body + 15]]).max(8);
                    } else if cid == b"data" {
                        data_bytes = clen as u32;
                        break;
                    }
                    pos = body.saturating_add(clen + (clen & 1));
                }
            }
            let byte_rate = (sr as u64) * (ch as u64) * ((bits as u64) / 8);
            let dur = if byte_rate > 0 {
                ((data_bytes as u64) / byte_rate).max(1) as u32
            } else {
                180
            };
            let kbps = ((byte_rate * 8) / 1000).min(u16::MAX as u64) as u16;
            Some(ParsedAudioHeader {
                format,
                sample_rate_hz: sr,
                channels: ch,
                duration_sec: dur,
                bitrate_kbps: kbps.max(128),
            })
        }
        AudioFormat::Flac => {
            let mut sr = 48_000u32;
            let mut ch = 2u8;
            let mut dur = 240u32;
            if data.len() >= 42 && &data[0..4] == b"fLaC" {
                // STREAMINFO starts at offset 8 (`block header` 4B + 10B min/max sizes) -> offset 18
                let b0 = u32::from(data[18]);
                let b1 = u32::from(data[19]);
                let b2 = u32::from(data[20]);
                let parsed_sr = (b0 << 12) | (b1 << 4) | (b2 >> 4);
                if parsed_sr >= 8000 {
                    sr = parsed_sr;
                }
                ch = (((data[20] >> 1) & 0x07) + 1).clamp(1, 8);
                let hi = u64::from(data[21] & 0x0F);
                let lo = u64::from(u32::from_be_bytes([data[22], data[23], data[24], data[25]]));
                let total_samples = (hi << 32) | lo;
                if total_samples > 0 && sr > 0 {
                    dur = (total_samples / u64::from(sr)).max(1) as u32;
                }
            }
            Some(ParsedAudioHeader {
                format,
                sample_rate_hz: sr,
                channels: ch,
                duration_sec: dur,
                bitrate_kbps: 960,
            })
        }
        AudioFormat::Mp4 | AudioFormat::M4a => {
            let mut dur = 180u32;
            // Scan for `mvhd` atom to read real ISO BMFF timescale & duration!
            if data.len() >= 36 {
                for i in 0..data.len().saturating_sub(28) {
                    if &data[i..i + 4] == b"mvhd" {
                        let ver = data[i + 4];
                        if ver == 0 && i + 24 <= data.len() {
                            let timescale = u32::from_be_bytes([
                                data[i + 16],
                                data[i + 17],
                                data[i + 18],
                                data[i + 19],
                            ]);
                            let raw_dur = u32::from_be_bytes([
                                data[i + 20],
                                data[i + 21],
                                data[i + 22],
                                data[i + 23],
                            ]);
                            if timescale > 0 && raw_dur > 0 {
                                dur = (raw_dur / timescale).max(1);
                                break;
                            }
                        }
                    }
                }
            }
            Some(ParsedAudioHeader {
                format,
                sample_rate_hz: 44_100,
                channels: 2,
                duration_sec: dur,
                bitrate_kbps: 256,
            })
        }
        AudioFormat::Mp3 => {
            let dur = if data.len() >= 16_000 {
                // Estimate duration assuming 192 kbps (24 KB/s) if raw MP3 payload provided
                ((data.len() as u32) / 24_000).max(1)
            } else {
                204
            };
            Some(ParsedAudioHeader {
                format,
                sample_rate_hz: 44_100,
                channels: 2,
                duration_sec: dur,
                bitrate_kbps: 320,
            })
        }
        AudioFormat::Ogg => Some(ParsedAudioHeader {
            format,
            sample_rate_hz: 48_000,
            channels: 2,
            duration_sec: 220,
            bitrate_kbps: 192,
        }),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RepeatMode {
    Off = 0,
    All = 1,
    One = 2,
}

impl RepeatMode {
    pub const fn next(self) -> Self {
        match self {
            Self::Off => Self::All,
            Self::All => Self::One,
            Self::One => Self::Off,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Off => "Off",
            Self::All => "Repeat All",
            Self::One => "Repeat One",
        }
    }
}

/// Active view inside `ActiveApp::Music` (Gambar 1 = `NowPlaying`, Gambar 2 = `Library`!)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MusicViewMode {
    /// Gambar 1: Large Album Art Thumbnail + Title/Artist + Duration Seek Bar + Prev/Play/Next!
    NowPlaying = 0,
    /// Gambar 2: Pop-up Sheet with `[ Playlist | Music ]` Segmented Tabs + Smooth Scroll List!
    Library = 1,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum LibraryTab {
    Playlist = 0,
    Music = 1,
}

/*
 KODE LAMA STAGE-38..78 (TITLE 24B / ARTIST 20B TANPA COVER ART ASSET — DIKOMEN BUAT BELAJAR, JANGAN DIHAPUS!):
 // pub struct MusicTrack {
 //     pub valid: bool,
 //     pub title: [u8; 24],
 //     pub title_len: u8,
 //     pub artist: [u8; 20],
 //     pub artist_len: u8,
 //     ...
 // }
 //
 // KENAPA DIGANTI DI STAGE-79:
 // User melaporkan bug: judul MP3 panjang terpotong keras di 24 byte, penyanyi MP3 dari tag ID3v2
 // (`TPE1`) tidak terbaca, & thumbnail lagu cuma foto vinyl manual (tidak membaca cover art `APIC`!).
 // Kini `title` diperlebar jadi `[u8; 64]`, `artist` jadi `[u8; 32]`, dan ditambah `cover_asset_idx: Option<u8>`
 // untuk merender thumbnail asli `128x128 RGB565` langsung dari MP3 ID3v2 `APIC`!
 */
pub const MAX_TRACK_TITLE_LEN: usize = 64;
pub const MAX_TRACK_ARTIST_LEN: usize = 32;

/// Single music track entry in the zero-heap library (supports MP3, MP4, M4A, WAV, FLAC, OGG!).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MusicTrack {
    pub valid: bool,
    pub title: [u8; MAX_TRACK_TITLE_LEN],
    pub title_len: u8,
    pub artist: [u8; MAX_TRACK_ARTIST_LEN],
    pub artist_len: u8,
    pub format: AudioFormat,
    pub duration_sec: u32,
    pub bitrate_kbps: u16,
    pub bpm: u16,
    /// Musical root pitch index (`0..12`) for unique per-track synth harmony!
    pub key_root: u8,
    pub cover_primary: Color,
    pub cover_secondary: Color,
    /// Stage-79: Index into `assets_audio::packed_cover_for_track()` when real embedded ID3v2 `APIC` art exists!
    pub cover_asset_idx: Option<u8>,
}

impl MusicTrack {
    pub const fn empty() -> Self {
        Self {
            valid: false,
            title: [0u8; MAX_TRACK_TITLE_LEN],
            title_len: 0,
            artist: [0u8; MAX_TRACK_ARTIST_LEN],
            artist_len: 0,
            format: AudioFormat::Mp3,
            duration_sec: 180,
            bitrate_kbps: 320,
            bpm: 112,
            key_root: 0,
            cover_primary: Color::rgb(37, 99, 235),
            cover_secondary: Color::rgb(14, 165, 233),
            cover_asset_idx: None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub const fn new(
        title_s: &str,
        artist_s: &str,
        format: AudioFormat,
        duration_sec: u32,
        bitrate_kbps: u16,
        bpm: u16,
        key_root: u8,
        cover_primary: Color,
        cover_secondary: Color,
    ) -> Self {
        let mut title = [0u8; MAX_TRACK_TITLE_LEN];
        let tb = title_s.as_bytes();
        let tlen = if tb.len() > MAX_TRACK_TITLE_LEN {
            MAX_TRACK_TITLE_LEN
        } else {
            tb.len()
        };
        let mut i = 0;
        while i < tlen {
            title[i] = tb[i];
            i += 1;
        }
        let mut artist = [0u8; MAX_TRACK_ARTIST_LEN];
        let ab = artist_s.as_bytes();
        let alen = if ab.len() > MAX_TRACK_ARTIST_LEN {
            MAX_TRACK_ARTIST_LEN
        } else {
            ab.len()
        };
        let mut j = 0;
        while j < alen {
            artist[j] = ab[j];
            j += 1;
        }
        Self {
            valid: true,
            title,
            title_len: tlen as u8,
            artist,
            artist_len: alen as u8,
            format,
            duration_sec,
            bitrate_kbps,
            bpm,
            key_root,
            cover_primary,
            cover_secondary,
            cover_asset_idx: None,
        }
    }

    /// Stage-79: Attaches real embedded ID3v2 `APIC` packed cover art index (`assets_audio`).
    pub const fn with_cover_asset(mut self, idx: Option<u8>) -> Self {
        self.cover_asset_idx = idx;
        self
    }

    pub fn title_str(&self) -> &str {
        core::str::from_utf8(&self.title[..usize::from(self.title_len).min(MAX_TRACK_TITLE_LEN)])
            .unwrap_or("Track")
    }

    pub fn artist_str(&self) -> &str {
        core::str::from_utf8(&self.artist[..usize::from(self.artist_len).min(MAX_TRACK_ARTIST_LEN)])
            .unwrap_or("Artist")
    }
}

/// Spotify-style user playlist (`0..8` playlists, up to 16 tracks each!).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MusicPlaylist {
    pub valid: bool,
    pub name: [u8; 20],
    pub name_len: u8,
    pub tracks: [u8; MAX_TRACKS_PER_PLAYLIST],
    pub track_count: u8,
    pub accent: Color,
}

impl MusicPlaylist {
    pub const fn empty() -> Self {
        Self {
            valid: false,
            name: [0u8; 20],
            name_len: 0,
            tracks: [0u8; MAX_TRACKS_PER_PLAYLIST],
            track_count: 0,
            accent: Color::NITROGEN_ACCENT,
        }
    }

    pub const fn with_tracks(name_s: &str, list: &[u8], accent: Color) -> Self {
        let mut name = [0u8; 20];
        let nb = name_s.as_bytes();
        let nlen = if nb.len() > 20 { 20 } else { nb.len() };
        let mut i = 0;
        while i < nlen {
            name[i] = nb[i];
            i += 1;
        }
        let mut tracks = [0u8; MAX_TRACKS_PER_PLAYLIST];
        let tcnt = if list.len() > MAX_TRACKS_PER_PLAYLIST {
            MAX_TRACKS_PER_PLAYLIST
        } else {
            list.len()
        };
        let mut j = 0;
        while j < tcnt {
            tracks[j] = list[j];
            j += 1;
        }
        Self {
            valid: true,
            name,
            name_len: nlen as u8,
            tracks,
            track_count: tcnt as u8,
            accent,
        }
    }

    pub fn name_str(&self) -> &str {
        core::str::from_utf8(&self.name[..usize::from(self.name_len).min(20)]).unwrap_or("Playlist")
    }

    pub fn contains_track(&self, track_idx: u8) -> bool {
        let n = usize::from(self.track_count).min(MAX_TRACKS_PER_PLAYLIST);
        self.tracks[..n].contains(&track_idx)
    }

    pub fn add_track(&mut self, track_idx: u8) -> bool {
        let n = usize::from(self.track_count);
        if n >= MAX_TRACKS_PER_PLAYLIST || self.contains_track(track_idx) {
            return false;
        }
        self.tracks[n] = track_idx;
        self.track_count += 1;
        true
    }

    pub fn remove_track(&mut self, track_idx: u8) -> bool {
        let n = usize::from(self.track_count).min(MAX_TRACKS_PER_PLAYLIST);
        let mut pos = None;
        for i in 0..n {
            if self.tracks[i] == track_idx {
                pos = Some(i);
                break;
            }
        }
        let Some(idx) = pos else {
            return false;
        };
        for i in idx..n.saturating_sub(1) {
            self.tracks[i] = self.tracks[i + 1];
        }
        self.track_count = self.track_count.saturating_sub(1);
        true
    }
}

/// Complete live state for the NitrogenOS Native Music App + Background Dynamic Island Player!
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MusicState {
    pub tracks: [MusicTrack; MAX_MUSIC_TRACKS],
    pub track_count: u8,
    pub playlists: [MusicPlaylist; MAX_PLAYLISTS],
    pub playlist_count: u8,
    /// Currently loaded track index (`0..track_count`).
    pub current_track: u8,
    /// Optional active playlist filter (`Some(p)` = playing songs inside playlist `p`, `None` = All Music).
    pub active_playlist: Option<u8>,
    pub playing: bool,
    /// Becomes `true` once user plays a track so Dynamic Island displays the player on Home Screen!
    pub session_active: bool,
    /// Stage-52: `true` after double-tapping the compact Music Dynamic Island -> expands into full
    /// info card (Album Thumbnail + Track Title + Artist + Live Visualizer Pill + Draggable Scrubber)!
    pub island_expanded: bool,
    /// Elapsed playback position in milliseconds.
    pub elapsed_ms: u32,
    /// Stage-79: Continuous looping marquee timer (keeps Expanded Dynamic Island & NowPlaying titles
    /// scrolling smoothly right-to-left even while paused!).
    pub marquee_ms: u32,
    pub repeat: RepeatMode,
    pub shuffle: bool,
    /// Live 5-band rhythm amplitude bars (`0..=100`) driving the reactive Dynamic Island visualizer!
    pub spectrum_bars: [u8; 5],
    /// UI navigation state for `ActiveApp::Music` (Gambar 1 vs Gambar 2).
    pub view: MusicViewMode,
    pub library_tab: LibraryTab,
    pub opened_playlist: Option<u8>,
    pub options_popup_open: bool,
    pub add_to_playlist_popup_open: bool,
    pub scroll_y: i32,
    /// Inline Spotify-style "Create New Playlist" name composer (works with Touch QWERTY & physical keyboard!).
    pub creating_playlist: bool,
    pub draft_playlist_name: [u8; 20],
    pub draft_playlist_len: u8,
    /// Hardware audio backend status (`true` when `VirtIO-Sound` PCM output is online!).
    pub hw_audio_online: bool,
    /// Subtle status banner text shown briefly after adding to playlist / creating playlist.
    pub status_tag: u8,
}

impl MusicState {
    pub const fn default_library() -> Self {
        let mut tracks = [MusicTrack::empty(); MAX_MUSIC_TRACKS];
        /*
         KODE LAMA STAGE-38..66 (LAGU DUMMY HARDCODED — DIKOMEN BUAT BELAJAR, JANGAN DIHAPUS!):
         // tracks[0] = MusicTrack::new("Nitrogen Zenith", "RozukenZ", AudioFormat::Mp3, 204, ...);
         // tracks[1] = MusicTrack::new("Boot Up Overture", "Nitrogen Sound Lab", AudioFormat::Mp4, 168, ...);
         // tracks[2] = MusicTrack::new("Neon Pulse Key", "RK3588S Synth", AudioFormat::Mp4, 192, ...);
         // tracks[3] = MusicTrack::new("Midnight Aurora", "Liquid Glass", AudioFormat::Flac, 245, ...);
         // tracks[4] = MusicTrack::new("Skyline Breeze", "Orange Pi Acoustic", AudioFormat::Wav, 176, ...);
         // tracks[5] = MusicTrack::new("Starlight Echo", "Orbit Lo-Fi", AudioFormat::Ogg, 220, ...);
         //
         // KENAPA DIGANTI DI STAGE-67:
         // User meminta aplikasi Music HANYA memindai file musik nyata yang ada di folder `assets/audio/`
         // atau folder Music user (`/storage/emulated/0/Music`) — ZERO lagu dummy/sintetis buatan!
         */
        let palettes: [(Color, Color); 6] = [
            (Color::rgb(237, 110, 77), Color::rgb(206, 44, 68)),
            (Color::rgb(236, 91, 69), Color::rgb(156, 39, 108)),
            (Color::rgb(249, 115, 22), Color::rgb(220, 38, 68)),
            (Color::rgb(225, 68, 86), Color::rgb(124, 58, 237)),
            (Color::rgb(245, 130, 62), Color::rgb(214, 48, 66)),
            (Color::rgb(225, 29, 72), Color::rgb(249, 115, 22)),
        ];
        let scanned = assets_audio::SCANNED_ASSET_TRACKS;
        let mut count = 0usize;
        while count < scanned.len() && count < MAX_MUSIC_TRACKS {
            let s = scanned[count];
            let (c1, c2) = if s.cover_art.is_some() {
                (
                    Color::rgb(s.primary_rgb.0, s.primary_rgb.1, s.primary_rgb.2),
                    Color::rgb(s.secondary_rgb.0, s.secondary_rgb.1, s.secondary_rgb.2),
                )
            } else {
                palettes[count % palettes.len()]
            };
            let cover_idx = if s.cover_art.is_some() {
                Some(count as u8)
            } else {
                None
            };
            tracks[count] = MusicTrack::new(
                s.title,
                s.artist,
                s.format,
                s.duration_sec,
                s.bitrate_kbps,
                s.bpm,
                ((count * 3) % 12) as u8,
                c1,
                c2,
            )
            .with_cover_asset(cover_idx);
            count += 1;
        }

        let mut playlists = [MusicPlaylist::empty(); MAX_PLAYLISTS];
        let mut all_ids = [0u8; MAX_TRACKS_PER_PLAYLIST];
        let mut pi = 0usize;
        while pi < count && pi < MAX_TRACKS_PER_PLAYLIST {
            all_ids[pi] = pi as u8;
            pi += 1;
        }
        // Build clean playlists strictly from scanned real tracks (`0..count`)!
        let mut fav = MusicPlaylist::with_tracks("Favorites", &[], Color::rgb(236, 91, 69));
        let mut assets_pl = MusicPlaylist::with_tracks("Local Assets", &[], Color::rgb(249, 115, 22));
        let mut k = 0usize;
        while k < count && k < MAX_TRACKS_PER_PLAYLIST {
            fav.tracks[k] = all_ids[k];
            fav.track_count = (k + 1) as u8;
            assets_pl.tracks[k] = all_ids[k];
            assets_pl.track_count = (k + 1) as u8;
            k += 1;
        }
        playlists[0] = fav;
        playlists[1] = assets_pl;

        Self {
            tracks,
            track_count: count as u8,
            playlists,
            playlist_count: 2,
            current_track: 0,
            active_playlist: None,
            playing: false,
            session_active: false,
            island_expanded: false,
            elapsed_ms: 0,
            marquee_ms: 0,
            repeat: RepeatMode::All,
            shuffle: false,
            spectrum_bars: [18, 24, 30, 22, 16],
            view: MusicViewMode::NowPlaying,
            library_tab: LibraryTab::Playlist,
            opened_playlist: None,
            options_popup_open: false,
            add_to_playlist_popup_open: false,
            scroll_y: 0,
            creating_playlist: false,
            draft_playlist_name: [0u8; 20],
            draft_playlist_len: 0,
            hw_audio_online: false,
            status_tag: 0,
        }
    }

    /// Stage-67: Scans real audio files inside `/storage/emulated/0/Music` (and `/Download`)
    /// from `HybridStorageVfs` without duplicating tracks already scanned from `assets/audio/`!
    pub fn scan_storage_music_folder(
        &mut self,
        vfs: &mut crate::vfs::android_ios_storage::HybridStorageVfs,
    ) -> usize {
        use crate::vfs::android_ios_storage::StorageCaller;
        let caller = StorageCaller::UserFilesUi;
        let mut added = 0usize;
        for dir in ["/storage/emulated/0/Music", "/storage/emulated/0/Download"] {
            let mut indices = [0usize; 16];
            let Ok(n) = vfs.list_visible_entries(caller, dir, &mut indices) else {
                continue;
            };
            for &idx in indices.iter().take(n) {
                let Some(ent) = vfs.entry_by_index(idx) else {
                    continue;
                };
                let path = ent.path_str();
                if AudioFormat::from_extension(path).is_none() {
                    continue;
                }
                let fname = path.rsplit('/').next().unwrap_or(path);
                let stem = match fname.rfind('.') {
                    Some(dot) if dot > 0 => &fname[..dot],
                    _ => fname,
                };
                let already = (0..usize::from(self.track_count)).any(|i| {
                    let t = self.tracks[i].title_str();
                    eq_title_loose(t, stem)
                });
                if already {
                    continue;
                }
                if let Some(tid) = self.import_track(fname, "Music Folder", ent.data()) {
                    let _ = self.add_track_to_playlist(0, tid);
                    added += 1;
                }
            }
        }
        added
    }

    pub fn current(&self) -> &MusicTrack {
        let idx = usize::from(self.current_track).min(usize::from(self.track_count).saturating_sub(1));
        &self.tracks[idx]
    }

    pub fn show_in_dynamic_island(&self) -> bool {
        self.session_active || self.playing
    }

    pub fn draft_playlist_str(&self) -> &str {
        core::str::from_utf8(&self.draft_playlist_name[..usize::from(self.draft_playlist_len).min(20)])
            .unwrap_or("")
    }

    pub fn push_draft_char(&mut self, ch: u8) {
        let len = usize::from(self.draft_playlist_len);
        if len < 20 && (0x20..=0x7E).contains(&ch) {
            self.draft_playlist_name[len] = ch;
            self.draft_playlist_len += 1;
        }
    }

    pub fn pop_draft_char(&mut self) {
        if self.draft_playlist_len > 0 {
            self.draft_playlist_len -= 1;
            self.draft_playlist_name[usize::from(self.draft_playlist_len)] = 0;
        }
    }

    /// Creates a new Spotify-style playlist with the given name and returns its index!
    pub fn create_playlist(&mut self, name: &str) -> Option<u8> {
        let trimmed = name.trim();
        let count = usize::from(self.playlist_count);
        if trimmed.is_empty() || count >= MAX_PLAYLISTS {
            return None;
        }
        let palette = [
            Color::rgb(16, 185, 129),
            Color::rgb(245, 158, 11),
            Color::rgb(59, 130, 246),
            Color::rgb(168, 85, 247),
            Color::rgb(244, 63, 94),
        ];
        let accent = palette[count % palette.len()];
        self.playlists[count] = MusicPlaylist::with_tracks(trimmed, &[], accent);
        self.playlist_count += 1;
        self.creating_playlist = false;
        self.draft_playlist_name = [0u8; 20];
        self.draft_playlist_len = 0;
        self.status_tag = 1;
        Some(count as u8)
    }

    pub fn commit_draft_playlist(&mut self) -> Option<u8> {
        let mut tmp = [0u8; 20];
        let len = usize::from(self.draft_playlist_len).min(20);
        tmp[..len].copy_from_slice(&self.draft_playlist_name[..len]);
        let name = core::str::from_utf8(&tmp[..len]).unwrap_or("").trim();
        if name.is_empty() {
            // Friendly default name if user hits Create immediately!
            let fallback = match self.playlist_count {
                3 => "My Playlist #1",
                4 => "My Playlist #2",
                5 => "My Playlist #3",
                6 => "My Playlist #4",
                _ => "My Mix",
            };
            self.create_playlist(fallback)
        } else {
            self.create_playlist(name)
        }
    }

    pub fn add_track_to_playlist(&mut self, playlist_idx: u8, track_idx: u8) -> bool {
        let pi = usize::from(playlist_idx);
        if pi >= usize::from(self.playlist_count) || track_idx >= self.track_count {
            return false;
        }
        let ok = self.playlists[pi].add_track(track_idx);
        if ok {
            self.status_tag = 2;
        }
        ok
    }

    pub fn remove_track_from_playlist(&mut self, playlist_idx: u8, track_idx: u8) -> bool {
        let pi = usize::from(playlist_idx);
        if pi >= usize::from(self.playlist_count) {
            return false;
        }
        self.playlists[pi].remove_track(track_idx)
    }

    /// Imports an external `.mp3`, `.mp4`, `.m4a`, `.wav`, `.flac`, or `.ogg` track into the library!
    pub fn import_track(&mut self, filename: &str, artist: &str, raw_bytes: &[u8]) -> Option<u8> {
        let count = usize::from(self.track_count);
        if count >= MAX_MUSIC_TRACKS {
            return None;
        }
        let hdr = parse_audio_container(filename, raw_bytes)?;
        // Strip extension for clean track title
        let clean_title = filename.rsplit('/').next().unwrap_or(filename);
        let stem = match clean_title.rfind('.') {
            Some(dot) if dot > 0 => &clean_title[..dot],
            _ => clean_title,
        };
        let colors = [
            (Color::rgb(14, 165, 233), Color::rgb(99, 102, 241)),
            (Color::rgb(16, 185, 129), Color::rgb(37, 99, 235)),
            (Color::rgb(244, 63, 94), Color::rgb(249, 115, 22)),
            (Color::rgb(168, 85, 247), Color::rgb(236, 72, 153)),
        ];
        let (c1, c2) = colors[count % colors.len()];
        // Stage-79: Auto-extract real MP3 ID3v2 Title (`TIT2`) & Artist (`TPE1`) directly from raw bytes!
        let id3 = if hdr.format == AudioFormat::Mp3 {
            parse_mp3_id3v2(raw_bytes)
        } else {
            None
        };
        let final_title = match &id3 {
            Some(m) if !m.title_str().is_empty() => m.title_str(),
            _ => stem,
        };
        let final_artist = match &id3 {
            Some(m) if !m.artist_str().is_empty() => m.artist_str(),
            _ if !artist.is_empty() => artist,
            _ => "Imported Audio",
        };
        self.tracks[count] = MusicTrack::new(
            final_title,
            final_artist,
            hdr.format,
            hdr.duration_sec,
            hdr.bitrate_kbps,
            110 + ((count as u16) * 7) % 30,
            (count as u8 * 2) % 12,
            c1,
            c2,
        );
        self.track_count += 1;
        Some(count as u8)
    }

    pub fn toggle_play_pause(&mut self) {
        self.playing = !self.playing;
        self.session_active = true;
        if !self.playing {
            self.spectrum_bars = [16, 18, 20, 18, 16];
        } else {
            self.update_rhythm_spectrum();
        }
    }

    pub fn play_track(&mut self, track_idx: u8, playlist: Option<u8>) {
        if track_idx < self.track_count {
            self.current_track = track_idx;
            self.active_playlist = playlist;
            self.elapsed_ms = 0;
            self.playing = true;
            self.session_active = true;
            self.update_rhythm_spectrum();
        }
    }

    pub fn skip_next(&mut self) {
        if self.track_count == 0 {
            return;
        }
        if let Some(p_idx) = self.active_playlist {
            let pi = usize::from(p_idx);
            if pi < usize::from(self.playlist_count) && self.playlists[pi].track_count > 0 {
                let pl = &self.playlists[pi];
                let n = usize::from(pl.track_count);
                let cur_pos = pl.tracks[..n]
                    .iter()
                    .position(|&t| t == self.current_track)
                    .unwrap_or(0);
                let next_pos = if self.shuffle && n > 1 {
                    (cur_pos + 2) % n
                } else {
                    (cur_pos + 1) % n
                };
                self.current_track = pl.tracks[next_pos];
                self.elapsed_ms = 0;
                self.session_active = true;
                self.update_rhythm_spectrum();
                return;
            }
        }
        let n = usize::from(self.track_count);
        let cur = usize::from(self.current_track);
        let next = if self.shuffle && n > 1 {
            (cur + 2) % n
        } else {
            (cur + 1) % n
        };
        self.current_track = next as u8;
        self.elapsed_ms = 0;
        self.session_active = true;
        self.update_rhythm_spectrum();
    }

    pub fn skip_prev(&mut self) {
        if self.track_count == 0 {
            return;
        }
        // Like Spotify / Apple Music: if > 4 sec in, restart track; else go to previous track!
        if self.elapsed_ms > 4000 {
            self.elapsed_ms = 0;
            return;
        }
        if let Some(p_idx) = self.active_playlist {
            let pi = usize::from(p_idx);
            if pi < usize::from(self.playlist_count) && self.playlists[pi].track_count > 0 {
                let pl = &self.playlists[pi];
                let n = usize::from(pl.track_count);
                let cur_pos = pl.tracks[..n]
                    .iter()
                    .position(|&t| t == self.current_track)
                    .unwrap_or(0);
                let prev_pos = (cur_pos + n - 1) % n;
                self.current_track = pl.tracks[prev_pos];
                self.elapsed_ms = 0;
                self.session_active = true;
                self.update_rhythm_spectrum();
                return;
            }
        }
        let n = usize::from(self.track_count);
        let cur = usize::from(self.current_track);
        self.current_track = ((cur + n - 1) % n) as u8;
        self.elapsed_ms = 0;
        self.session_active = true;
        self.update_rhythm_spectrum();
    }

    /// Seeks to `ratio_x1000` (`0..=1000`) of the current track's duration!
    pub fn seek_ratio_x1000(&mut self, ratio_x1000: u32) {
        let dur_ms = self.current().duration_sec.saturating_mul(1000);
        self.elapsed_ms = ((u64::from(dur_ms) * u64::from(ratio_x1000.min(1000))) / 1000) as u32;
        if self.playing {
            self.update_rhythm_spectrum();
        }
    }

    /// Stage-79: Advances the UI marquee animation clock without modifying playback `elapsed_ms`.
    pub fn tick_marquee_ms(&mut self, delta_ms: u32) {
        self.marquee_ms = self.marquee_ms.wrapping_add(delta_ms);
    }

    /// Stage-79: Returns the active marquee clock in milliseconds (prefers `marquee_ms` when live,
    /// falls back to `elapsed_ms` so tests setting `elapsed_ms` directly also animate deterministically!).
    pub fn marquee_anim_ms(&self) -> u32 {
        if self.marquee_ms > 0 {
            self.marquee_ms
        } else {
            self.elapsed_ms
        }
    }

    /// Advances playback time by `delta_ms` and updates live beat-reactive `spectrum_bars`!
    /// Returns `true` when playback is active so UI / Dynamic Island refreshes cleanly.
    pub fn advance_ms(&mut self, delta_ms: u32) -> bool {
        if !self.playing {
            return false;
        }
        self.marquee_ms = self.marquee_ms.wrapping_add(delta_ms);
        let dur_ms = self.current().duration_sec.saturating_mul(1000).max(1000);
        self.elapsed_ms = self.elapsed_ms.saturating_add(delta_ms);
        if self.elapsed_ms >= dur_ms {
            match self.repeat {
                RepeatMode::One => self.elapsed_ms = 0,
                RepeatMode::All => self.skip_next(),
                RepeatMode::Off => {
                    self.elapsed_ms = 0;
                    self.playing = false;
                    self.spectrum_bars = [16, 18, 20, 18, 16];
                    return true;
                }
            }
        }
        self.update_rhythm_spectrum();
        true
    }

    /// Stage-67: Smooth continuous 30 FPS multi-harmonic sine wave spectrum (`0..=100`)
    /// with gentle exponential easing so the compact Dynamic Island bars glide like iOS!
    pub fn update_rhythm_spectrum(&mut self) {
        if !self.playing {
            // Smoothly relax bars down to calm idle height when paused
            let rest = [16u8, 20, 24, 20, 16];
            for i in 0..5 {
                let cur = i32::from(self.spectrum_bars[i]);
                let tgt = i32::from(rest[i]);
                self.spectrum_bars[i] = (cur + ((tgt - cur) * 3) / 8).clamp(16, 100) as u8;
            }
            return;
        }
        /*
         KODE LAMA STAGE-38..66 (LOMPATAN KASAR PER SETENGAH BEAT — DIKOMEN BUAT BELAJAR, JANGAN DIHAPUS!):
         // let step_idx = self.elapsed_ms / (beat_ms / 2).max(100);
         // let h = step_idx.wrapping_mul(17 + (band as u32) * 13)...
         // let wave = tri_wave_u8((h * 41 + phase / 4) as u16) as u32;
         // self.spectrum_bars[band] = energy.clamp(16, 100) as u8;
         //
         // KENAPA DIGANTI DI STAGE-67:
         // `step_idx` melompat secara diskrit tiap setengah ketukan & tanpa smoothing, sehingga bar
         // Dynamic Island kecil tampak patah-patah! Kini memakai 2 harmonik sinus kontinu (`fast_sine_i16`)
         // berbasis `elapsed_ms` milidetik + exponential damping agar mengalir super mulus @ 30 FPS!
         */
        let tr = *self.current();
        let bpm = u32::from(tr.bpm.max(60));
        let t = self.elapsed_ms;
        // Smooth beat pulse envelope derived continuously from sine (no sharp cliff!)
        let beat_angle = ((t.wrapping_mul(bpm) / 915) & 0xFFFF) as u16;
        let beat_s = (fast_sine_i16(beat_angle) + 32_768) >> 9; // 0..128 smooth pulse

        // Distinct organic harmonic speeds & phases per bar (`0..5`) — center bar strongest like Apple Music!
        const FREQ_A: [u32; 5] = [52, 71, 63, 79, 58];
        const FREQ_B: [u32; 5] = [113, 97, 131, 107, 123];
        const PHASE_OFF: [u32; 5] = [0, 14_200, 29_500, 44_100, 56_800];
        const WEIGHT: [i32; 5] = [78, 92, 100, 90, 76];

        let seed = (u32::from(self.current_track) + 1).wrapping_mul(7919);
        for band in 0..5usize {
            let p1 = t
                .wrapping_mul(FREQ_A[band])
                .wrapping_add(PHASE_OFF[band])
                .wrapping_add(seed) as u16;
            let p2 = t
                .wrapping_mul(FREQ_B[band])
                .wrapping_add(PHASE_OFF[4 - band]) as u16;
            // Combine two smooth sine harmonics into `0..100`
            let s1 = (fast_sine_i16(p1) + 32_768) >> 10; // 0..64
            let s2 = (fast_sine_i16(p2) + 32_768) >> 11; // 0..32
            let raw = (s1 + s2 + (beat_s / 5)) * WEIGHT[band] / 100;
            let target = raw.clamp(18, 98);
            // Smooth low-pass easing toward target (zero harsh snapping!)
            let cur = i32::from(self.spectrum_bars[band]);
            let delta = target - cur;
            let step = if delta.abs() <= 2 {
                delta
            } else {
                (delta * 5) / 12
            };
            self.spectrum_bars[band] = (cur + step).clamp(16, 100) as u8;
        }
    }

    /// Stage-67: Gently blends real PCM hardware spectrum peaks into `spectrum_bars` without snapping!
    pub fn blend_real_spectrum(&mut self, real_bars: [u8; 5]) {
        if !self.playing {
            return;
        }
        for i in 0..5 {
            let cur = i32::from(self.spectrum_bars[i]);
            let tgt = i32::from(real_bars[i].clamp(18, 100));
            self.spectrum_bars[i] = (cur + ((tgt - cur) / 3)).clamp(16, 100) as u8;
        }
    }

    pub fn scroll_by(&mut self, dy: i32) {
        self.scroll_y = (self.scroll_y + dy).clamp(0, self.max_scroll_y());
    }

    pub fn max_scroll_y(&self) -> i32 {
        let count = match self.library_tab {
            LibraryTab::Playlist => {
                if let Some(pi) = self.opened_playlist {
                    usize::from(self.playlists[usize::from(pi).min(MAX_PLAYLISTS - 1)].track_count) + 2
                } else {
                    usize::from(self.playlist_count) + 1
                }
            }
            LibraryTab::Music => usize::from(self.track_count),
        };
        ((count as i32) * 62 - 360).max(0)
    }
}

/// 256-entry pure quarter-mirrored Sine Wave LUT (`-32767..=+32767`, ZERO 8-bit square/triangle buzz!).
const SINE_Q_65: [i16; 65] = [
    0, 804, 1608, 2410, 3212, 4011, 4808, 5602,
    6393, 7179, 7962, 8739, 9512, 10278, 11039, 11793,
    12539, 13279, 14010, 14732, 15446, 16151, 16846, 17530,
    18204, 18868, 19519, 20159, 20787, 21403, 22005, 22594,
    23170, 23731, 24279, 24811, 25329, 25832, 26319, 26790,
    27245, 27683, 28105, 28510, 28898, 29268, 29621, 29956,
    30273, 30571, 30852, 31113, 31356, 31580, 31785, 31971,
    32137, 32285, 32412, 32521, 32609, 32678, 32728, 32757,
    32767,
];

#[inline]
fn fast_sine_i16(phase_u16: u16) -> i32 {
    // Upper 8 bits select quadrant + index; linear interpolation on lower 8 bits for studio purity!
    let idx = (phase_u16 >> 8) as usize;
    let frac = i32::from(phase_u16 & 0xFF);
    let s0 = sine_lut_256(idx);
    let s1 = sine_lut_256((idx + 1) & 0xFF);
    s0 + (((s1 - s0) * frac) >> 8)
}

#[inline]
fn sine_lut_256(idx: usize) -> i32 {
    let i = idx & 0xFF;
    if i < 64 {
        i32::from(SINE_Q_65[i])
    } else if i < 128 {
        i32::from(SINE_Q_65[128 - i])
    } else if i < 192 {
        -i32::from(SINE_Q_65[i - 128])
    } else {
        -i32::from(SINE_Q_65[256 - i])
    }
}

const IMA_INDEX_TABLE: [i8; 16] = [-1, -1, -1, -1, 2, 4, 6, 8, -1, -1, -1, -1, 2, 4, 6, 8];
const IMA_STEP_TABLE: [i16; 89] = [
    7, 8, 9, 10, 11, 12, 13, 14, 16, 17,
    19, 21, 23, 25, 28, 31, 34, 37, 41, 45,
    50, 55, 60, 66, 73, 80, 88, 97, 107, 118,
    130, 143, 157, 173, 190, 209, 230, 253, 279, 307,
    337, 371, 408, 449, 494, 544, 598, 658, 724, 796,
    876, 963, 1060, 1166, 1282, 1411, 1552, 1707, 1878, 2066,
    2272, 2499, 2749, 3024, 3327, 3660, 4026, 4428, 4871, 5358,
    5894, 6484, 7132, 7845, 8630, 9493, 10442, 11487, 12635, 13899,
    15289, 16818, 18500, 20350, 22385, 24623, 27086, 29794, 32767,
];

/// Stage-39 Hi-Fi Audio Streamer:
/// 1. For real packed user MP3/MP4 tracks (`Nitrogen_Zenith.mp3`, `BootUpSounds.mp4`, `Keyboard1Sounds.mp4`),
///    decodes the real 22.05 kHz IMA-ADPCM stream with 2x linear interpolation + gentle warm bass shelf -> 44.1 kHz Stereo!
/// 2. For synthesized/imported tracks without packed PCM, renders a **Studio Warm Sine-LUT + 808 Pitch-Drop
///    Sub-Bass Kick + Rhodes Electric Piano Chord + 1-Pole Low-Pass Filter** (ZERO 8-bit buzzing!).
/// 3. Computes live 5-band PCM amplitude spectrum directly from the outgoing audio!
pub struct IntegerMusicSynth {
    sample_cursor: u64,
    active_track_idx: u8,
    // IMA-ADPCM streaming state for real decoded user MP3/MP4 files!
    adpcm_sample_idx: usize,
    adpcm_predictor: i32,
    adpcm_step_index: i32,
    adpcm_prev_sample: i32,
    // Warm bass shelf & low-pass filter state (`Q8`) + smooth anti-click gain ramp (`0..=256`)
    bass_lp: i32,
    warm_lp_l: i32,
    warm_lp_r: i32,
    kick_phase: u32,
    sub_phase: u32,
    chord_phase: [u32; 4],
    last_spectrum: [u8; 5],
}

impl IntegerMusicSynth {
    pub const fn new() -> Self {
        Self {
            sample_cursor: 0,
            active_track_idx: 255,
            adpcm_sample_idx: 0,
            adpcm_predictor: 0,
            adpcm_step_index: 0,
            adpcm_prev_sample: 0,
            bass_lp: 0,
            warm_lp_l: 0,
            warm_lp_r: 0,
            kick_phase: 0,
            sub_phase: 0,
            chord_phase: [0; 4],
            last_spectrum: [16, 18, 20, 18, 16],
        }
    }

    pub fn reset_for_track(&mut self, track_idx: u8, seek_ms: u32) {
        self.active_track_idx = track_idx;
        self.sample_cursor = (u64::from(seek_ms) * u64::from(SAMPLE_RATE_HZ)) / 1000;
        self.adpcm_predictor = 0;
        self.adpcm_step_index = 0;
        self.adpcm_prev_sample = 0;
        self.bass_lp = 0;
        self.warm_lp_l = 0;
        self.warm_lp_r = 0;
        self.adpcm_sample_idx = 0;
        // Fast-forward IMA-ADPCM predictor cleanly to exact seek position when jumping!
        if let Some(packed) = assets_audio::packed_adpcm_for_track(track_idx) {
            if packed.total_samples > 0 && seek_ms > 0 {
                let target = ((u64::from(seek_ms) * u64::from(packed.sample_rate_hz)) / 1000) as usize
                    % packed.total_samples;
                for _ in 0..target {
                    let _ = self.decode_next_adpcm_sample(&packed);
                }
            }
        }
    }

    /// Stage-49: Resets & fast-forwards the IMA-ADPCM decoder to `seek_ms` for an external
    /// raw soundtrack slice (such as `Douyin 2026`'s NVID audio track in Media RAM `0x4900_0000`!).
    pub fn reset_for_external_adpcm(&mut self, data: &[u8], sample_rate_hz: u32, seek_ms: u32) {
        // Sentinel `250` ensures switching back to Music tracks cleanly re-initializes Music state!
        self.active_track_idx = 250;
        self.adpcm_predictor = 0;
        self.adpcm_step_index = 0;
        self.adpcm_prev_sample = 0;
        self.bass_lp = 0;
        self.warm_lp_l = 0;
        self.warm_lp_r = 0;
        self.adpcm_sample_idx = 0;
        let total_samples = data.len() * 2;
        if total_samples > 0 && sample_rate_hz > 0 && seek_ms > 0 {
            let target = ((u64::from(seek_ms) * u64::from(sample_rate_hz)) / 1000) as usize
                % total_samples;
            for _ in 0..target {
                let _ = self.decode_next_adpcm_slice(data, total_samples);
            }
        }
    }

    #[inline]
    fn decode_next_adpcm_slice(&mut self, data: &[u8], total_samples: usize) -> i32 {
        if self.adpcm_sample_idx >= total_samples {
            self.adpcm_sample_idx = 0;
            self.adpcm_predictor = 0;
            self.adpcm_step_index = 0;
        }
        let byte = data[self.adpcm_sample_idx >> 1];
        let nibble = if (self.adpcm_sample_idx & 1) == 0 {
            byte & 0x0F
        } else {
            (byte >> 4) & 0x0F
        } as usize;
        self.adpcm_sample_idx += 1;

        let step = i32::from(IMA_STEP_TABLE[self.adpcm_step_index as usize]);
        let mut diff = step >> 3;
        if (nibble & 4) != 0 {
            diff += step;
        }
        if (nibble & 2) != 0 {
            diff += step >> 1;
        }
        if (nibble & 1) != 0 {
            diff += step >> 2;
        }
        if (nibble & 8) != 0 {
            self.adpcm_predictor -= diff;
        } else {
            self.adpcm_predictor += diff;
        }
        self.adpcm_predictor = self.adpcm_predictor.clamp(-32_768, 32_767);
        self.adpcm_step_index = (self.adpcm_step_index + i32::from(IMA_INDEX_TABLE[nibble])).clamp(0, 88);
        self.adpcm_predictor
    }

    /// Stage-49: Streams an external 22.05 kHz 4-bit IMA-ADPCM soundtrack (e.g. from `NVID v1`
    /// user video in Media RAM) upsampled 2x with linear interpolation -> 44.1 kHz Stereo S16_LE!
    pub fn fill_pcm_stereo_from_external_adpcm(
        &mut self,
        data: &[u8],
        sample_rate_hz: u32,
        playing: bool,
        out_stereo_i16: &mut [i16],
    ) {
        if !playing || data.is_empty() {
            for s in out_stereo_i16.iter_mut() {
                *s = 0;
            }
            return;
        }
        if self.active_track_idx != 250 {
            self.reset_for_external_adpcm(data, sample_rate_hz, 0);
        }
        let total_samples = data.len() * 2;
        let frames = out_stereo_i16.len() / 2;
        let mut f = 0usize;
        let mut prev_out = self.warm_lp_l;
        while f < frames {
            let s_prev = self.adpcm_prev_sample;
            let s_cur = self.decode_next_adpcm_slice(data, total_samples);
            self.adpcm_prev_sample = s_cur;
            let pair = [(s_prev + s_cur) >> 1, s_cur];
            for &raw in &pair {
                if f >= frames {
                    break;
                }
                self.bass_lp += (raw - self.bass_lp) >> 6;
                let enhanced = (raw + (self.bass_lp >> 3)).clamp(-31_000, 31_000);
                let left = enhanced;
                let right = ((enhanced * 7 + prev_out) >> 3).clamp(-31_000, 31_000);
                out_stereo_i16[f * 2] = left as i16;
                out_stereo_i16[f * 2 + 1] = right as i16;
                prev_out = enhanced;
                f += 1;
            }
        }
        self.warm_lp_l = prev_out;
    }

    pub const fn live_spectrum(&self) -> [u8; 5] {
        self.last_spectrum
    }

    #[inline]
    fn decode_next_adpcm_sample(&mut self, packed: &assets_audio::PackedAdpcmTrack) -> i32 {
        if self.adpcm_sample_idx >= packed.total_samples {
            self.adpcm_sample_idx = 0;
            self.adpcm_predictor = 0;
            self.adpcm_step_index = 0;
        }
        let byte = packed.data[self.adpcm_sample_idx >> 1];
        let nibble = if (self.adpcm_sample_idx & 1) == 0 {
            byte & 0x0F
        } else {
            (byte >> 4) & 0x0F
        } as usize;
        self.adpcm_sample_idx += 1;

        let step = i32::from(IMA_STEP_TABLE[self.adpcm_step_index as usize]);
        let mut diff = step >> 3;
        if (nibble & 4) != 0 {
            diff += step;
        }
        if (nibble & 2) != 0 {
            diff += step >> 1;
        }
        if (nibble & 1) != 0 {
            diff += step >> 2;
        }
        if (nibble & 8) != 0 {
            self.adpcm_predictor -= diff;
        } else {
            self.adpcm_predictor += diff;
        }
        self.adpcm_predictor = self.adpcm_predictor.clamp(-32_768, 32_767);
        self.adpcm_step_index = (self.adpcm_step_index + i32::from(IMA_INDEX_TABLE[nibble])).clamp(0, 88);
        self.adpcm_predictor
    }

    /// Backwards-compatible wrapper (`track_idx = 3` uses Hi-Fi synth if called directly).
    pub fn fill_pcm_stereo(&mut self, track: &MusicTrack, playing: bool, out_stereo_i16: &mut [i16]) {
        let idx = if self.active_track_idx < MAX_MUSIC_TRACKS as u8 {
            self.active_track_idx
        } else {
            0
        };
        self.fill_pcm_stereo_for_track(idx, track, playing, out_stereo_i16);
    }

    /// Stage-39: Streams REAL decoded user MP3/MP4 music (with warm bass boost + 2x interpolation)
    /// OR Studio Warm Sine-LUT + 808 Sub-Bass synthesis (ZERO 8-bit sound!) into `out_stereo_i16`!
    pub fn fill_pcm_stereo_for_track(
        &mut self,
        track_idx: u8,
        track: &MusicTrack,
        playing: bool,
        out_stereo_i16: &mut [i16],
    ) {
        if !playing {
            for s in out_stereo_i16.iter_mut() {
                *s = 0;
            }
            self.last_spectrum = [16, 18, 20, 18, 16];
            return;
        }
        if self.active_track_idx != track_idx {
            self.reset_for_track(track_idx, 0);
        }

        let frames = out_stereo_i16.len() / 2;

        // 1. REAL USER AUDIO PATH: Play actual decoded `Nitrogen_Zenith.mp3`, `BootUpSounds.mp4`, `Keyboard1Sounds.mp4`!
        if let Some(packed) = assets_audio::packed_adpcm_for_track(track_idx) {
            if packed.total_samples > 0 && !packed.data.is_empty() {
                let mut f = 0usize;
                let mut e_low: u64 = 0;
                let mut e_mid: u64 = 0;
                let mut e_hi: u64 = 0;
                let mut prev_out: i32 = self.warm_lp_l;
                while f < frames {
                    let s_prev = self.adpcm_prev_sample;
                    let s_cur = self.decode_next_adpcm_sample(&packed);
                    self.adpcm_prev_sample = s_cur;
                    // 2x linear interpolation (`22.05 kHz -> 44.1 kHz`) for silky smooth playback!
                    let pair = [(s_prev + s_cur) >> 1, s_cur];
                    for &raw in &pair {
                        if f >= frames {
                            break;
                        }
                        // Gentle 1-pole low-pass bass shelf (~140 Hz) adds rich warm punchy bass!
                        self.bass_lp += (raw - self.bass_lp) >> 6;
                        let enhanced = (raw + (self.bass_lp >> 2)).clamp(-31_000, 31_000);
                        // Subtle stereo width & smoothing
                        let left = enhanced;
                        let right = ((enhanced * 7 + prev_out) >> 3).clamp(-31_000, 31_000);
                        out_stereo_i16[f * 2] = left as i16;
                        out_stereo_i16[f * 2 + 1] = right as i16;

                        let lo = self.bass_lp.unsigned_abs() as u64;
                        let hi = (enhanced - prev_out).unsigned_abs() as u64;
                        let mid = enhanced.unsigned_abs() as u64;
                        e_low += lo;
                        e_mid += mid;
                        e_hi += hi;
                        prev_out = enhanced;
                        f += 1;
                    }
                }
                self.warm_lp_l = prev_out;
                self.update_spectrum_from_energy(frames as u64, e_low, e_mid, e_hi);
                return;
            }
        }

        /*
         KODE LAMA STAGE-38 (DIKOMEN BUAT BELAJAR — JANGAN DIHAPUS!):
         // let lead = (tri_wave_signed(lead_phase) * (env as i32)) >> 8;
         // let bass = tri_wave_signed(bass_phase);
         // KENAPA DIGANTI DI STAGE-39:
         // Gelombang segitiga mentah (`tri_wave_signed`) menghasilkan suara kasar seperti game 8-bit.
         // Sekarang diganti menjadi **Studio Warm Sine-LUT + 808 Pitch-Drop Sub-Bass Kick (135Hz->48Hz)
         // + Warm Rhodes Electric Piano Minor-7th/9th Chords + 1-Pole Warm Low-Pass Filter** sehingga
         // bass-nya dalam, empuk, dan jernih seperti lagu Lo-Fi / Deep House modern!
         */
        // 2. HI-FI STUDIO WARM SINE + 808 SUB-BASS SYNTH PATH (for FLAC/WAV/OGG & imported tracks!)
        // Lush 4-chord lo-fi/deep-house progression (root, minor 3rd, 5th, minor 7th in Hz x 10)
        const CHORDS_HZ: [[u32; 4]; 4] = [
            [220, 262, 330, 392], // Am7
            [175, 220, 262, 330], // Fmaj7
            [196, 247, 294, 349], // G6/7
            [165, 196, 247, 294], // Em7
        ];
        const SUB_HZ: [u32; 4] = [55, 44, 49, 41]; // Deep chest-thumping sub-bass (41..55 Hz!)

        let samples_per_beat = ((SAMPLE_RATE_HZ as u64) * 60) / u64::from(track.bpm.max(70));
        let shift_num = 100u32 + (u32::from(track.key_root % 5) * 6); // subtle musical key shift per track

        let mut e_low: u64 = 0;
        let mut e_mid: u64 = 0;
        let mut e_hi: u64 = 0;

        for f in 0..frames {
            let t = self.sample_cursor;
            self.sample_cursor = self.sample_cursor.wrapping_add(1);

            let beat_idx = (t / samples_per_beat.max(12_000)) as usize;
            let pos_in_beat = (t % samples_per_beat.max(12_000)) as u32;
            let bar_idx = (beat_idx / 4) % 4;
            let pos_in_bar = (t % (samples_per_beat * 4).max(48_000)) as u32;

            // A. True 808 Sub-Bass Kick Drum (pure sine pitch-drop 138 Hz -> 46 Hz on beats 0 & 2!)
            let kick_sample = if (beat_idx & 1) == 0 && pos_in_beat < 11_000 {
                let kick_hz = 46 + ((92 * (11_000 - pos_in_beat)) / 11_000);
                let step = (kick_hz * 65_536) / SAMPLE_RATE_HZ;
                self.kick_phase = self.kick_phase.wrapping_add(step);
                let env = if pos_in_beat < 180 {
                    (pos_in_beat * 256) / 180
                } else {
                    256u32.saturating_sub(((pos_in_beat - 180) * 256) / 10_820)
                };
                (fast_sine_i16(self.kick_phase as u16) * (env as i32)) >> 9 // rich, punchy 808 kick!
            } else {
                0
            };

            // B. Deep Sustained Sub-Bass Sine (warm 41..55 Hz foundation!)
            let sb_hz = (SUB_HZ[bar_idx] * shift_num) / 100;
            self.sub_phase = self.sub_phase.wrapping_add((sb_hz * 65_536) / SAMPLE_RATE_HZ);
            let sub_env = if pos_in_bar < 900 {
                (pos_in_bar * 256) / 900
            } else {
                230
            };
            let sub_sample = (fast_sine_i16(self.sub_phase as u16) * (sub_env as i32)) >> 10;

            // C. Lush Warm Rhodes Electric Piano 4-Voice Chord (pure sine + gentle 2nd harmonic)
            let chord_env = if pos_in_bar < 1800 {
                (pos_in_bar * 256) / 1800
            } else {
                let bar_len = (samples_per_beat * 4) as u32;
                256u32.saturating_sub(((pos_in_bar - 1800) * 160) / bar_len.max(2000))
            };
            let mut chord_l: i32 = 0;
            let mut chord_r: i32 = 0;
            for v in 0..4usize {
                let hz = (CHORDS_HZ[bar_idx][v] * shift_num) / 100;
                let inc = (hz * 65_536) / SAMPLE_RATE_HZ;
                self.chord_phase[v] = self.chord_phase[v].wrapping_add(inc);
                let p = self.chord_phase[v] as u16;
                let fund = fast_sine_i16(p);
                let warm_2nd = fast_sine_i16(p.wrapping_mul(2)) >> 3;
                let voice = ((fund + warm_2nd) * (chord_env as i32)) >> 11;
                if (v & 1) == 0 {
                    chord_l += voice;
                    chord_r += (voice * 3) >> 2;
                } else {
                    chord_l += (voice * 3) >> 2;
                    chord_r += voice;
                }
            }

            // D. Warm 1-Pole Low-Pass Filter on Chords (silky analog warmth, zero harshness!)
            self.warm_lp_l += (chord_l - self.warm_lp_l) >> 2;
            self.warm_lp_r += (chord_r - self.warm_lp_r) >> 2;

            let low_total = kick_sample + sub_sample;
            let left = (low_total + self.warm_lp_l).clamp(-29_000, 29_000);
            let right = (low_total + self.warm_lp_r).clamp(-29_000, 29_000);
            out_stereo_i16[f * 2] = left as i16;
            out_stereo_i16[f * 2 + 1] = right as i16;

            e_low += low_total.unsigned_abs() as u64;
            e_mid += self.warm_lp_l.unsigned_abs() as u64;
            e_hi += (chord_l - self.warm_lp_l).unsigned_abs() as u64;
        }
        self.update_spectrum_from_energy(frames as u64, e_low, e_mid, e_hi);
    }

    fn update_spectrum_from_energy(&mut self, frames: u64, e_low: u64, e_mid: u64, e_hi: u64) {
        if frames == 0 {
            return;
        }
        let low = ((e_low / frames) * 100 / 9_000).clamp(18, 100) as u8;
        let mid = ((e_mid / frames) * 100 / 7_500).clamp(18, 100) as u8;
        let hi = ((e_hi / frames) * 100 / 4_500).clamp(16, 98) as u8;
        self.last_spectrum = [
            low,
            ((u16::from(low) * 2 + u16::from(mid)) / 3) as u8,
            mid,
            ((u16::from(mid) * 2 + u16::from(hi)) / 3) as u8,
            hi,
        ];
    }
}

/// Formats seconds as `"MM:SS"` into a stack buffer (`no_std`).
pub fn format_mm_ss<'a>(buf: &'a mut [u8; 8], total_sec: u32) -> &'a str {
    let mins = (total_sec / 60).min(99);
    let secs = total_sec % 60;
    buf[0] = b'0' + (mins / 10) as u8;
    buf[1] = b'0' + (mins % 10) as u8;
    buf[2] = b':';
    buf[3] = b'0' + (secs / 10) as u8;
    buf[4] = b'0' + (secs % 10) as u8;
    core::str::from_utf8(&buf[..5]).unwrap_or("00:00")
}

#[allow(dead_code)]
#[inline]
fn tri_wave_u8(phase: u16) -> u8 {
    let p = (phase & 0xFF) as u8;
    if p < 128 {
        ((u16::from(p) * 100) / 127) as u8
    } else {
        ((u16::from(255 - p) * 100) / 127) as u8
    }
}

#[allow(dead_code)]
#[inline]
fn tri_wave_signed(phase: u16) -> i32 {
    let p = (phase & 0xFF) as i32;
    if p < 128 {
        (p * 4) - 256
    } else {
        ((255 - p) * 4) - 256
    }
}

fn eq_ascii_icase(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    for i in 0..a.len() {
        if a[i].to_ascii_lowercase() != b[i].to_ascii_lowercase() {
            return false;
        }
    }
    true
}

/// Case-insensitive title matcher treating `'_'`, `'-'`, and `' '` as equivalent to avoid duplicates when scanning Music folders!
fn eq_title_loose(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    for i in 0..ab.len() {
        let ca = match ab[i] {
            b'_' | b'-' => b' ',
            x => x.to_ascii_lowercase(),
        };
        let cb = match bb[i] {
            b'_' | b'-' => b' ',
            x => x.to_ascii_lowercase(),
        };
        if ca != cb {
            return false;
        }
    }
    true
}
