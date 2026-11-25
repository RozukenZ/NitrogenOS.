//! Stage-59: **Global On-the-Fly Theme Pack Engine (`.ntheme`)**!
//!
//! Solves Audit Point #12 (*Global Layout & Theme Engine — zero-restart visual customization*):
//! - Parses verified binary **`.ntheme`** packs (`NTHM` v1 magic + FNV-1a 32-bit checksum!)
//! - Switches system accent, warm accent, glass tint alpha, corner radius scale, & animation speed
//!   **instantly on-the-fly** (zero reboot!) across NitrogenOS Shell & **Aura UI** apps!

use crate::drivers::framebuffer::Color;
use crate::sync::SpinLock;

pub const NTHEME_MAGIC: [u8; 4] = *b"NTHM";
pub const NTHEME_VERSION: u8 = 1;
pub const NTHEME_PACK_BYTES: usize = 40;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThemePackError {
    TooShort,
    BadMagic,
    UnsupportedVersion,
    ChecksumMismatch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuiltinThemePreset {
    NitrogenDefault,
    CyberNeon,
    EmeraldForest,
    MidnightGold,
}

/// Active global visual theme applied instantaneously without restarting the OS!
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GlobalThemePack {
    pub name: [u8; 16],
    pub name_len: u8,
    pub accent_rgb: [u8; 3],
    pub accent_warm_rgb: [u8; 3],
    pub glass_alpha: u8,
    /// Corner radius percentage (`100` = standard iOS squircle, `130` = ultra-rounded, `60` = crisp).
    pub corner_radius_pct: u8,
    /// Spring animation speed percentage (`100` = normal, `150` = snappy 120Hz feel).
    pub anim_speed_pct: u8,
}

impl GlobalThemePack {
    pub const fn preset(p: BuiltinThemePreset) -> Self {
        match p {
            BuiltinThemePreset::NitrogenDefault => Self::from_parts(
                *b"Nitrogen Default",
                16,
                [0, 122, 255],
                [236, 91, 69],
                165,
                100,
                100,
            ),
            BuiltinThemePreset::CyberNeon => Self::from_parts(
                *b"Cyber Neon      ",
                10,
                [56, 189, 248],
                [244, 63, 94],
                185,
                115,
                135,
            ),
            BuiltinThemePreset::EmeraldForest => Self::from_parts(
                *b"Emerald Forest  ",
                14,
                [16, 185, 129],
                [245, 158, 11],
                155,
                105,
                100,
            ),
            BuiltinThemePreset::MidnightGold => Self::from_parts(
                *b"Midnight Gold   ",
                13,
                [234, 179, 8],
                [249, 115, 22],
                195,
                90,
                120,
            ),
        }
    }

    const fn from_parts(
        name: [u8; 16],
        name_len: u8,
        accent_rgb: [u8; 3],
        accent_warm_rgb: [u8; 3],
        glass_alpha: u8,
        corner_radius_pct: u8,
        anim_speed_pct: u8,
    ) -> Self {
        Self {
            name,
            name_len,
            accent_rgb,
            accent_warm_rgb,
            glass_alpha,
            corner_radius_pct,
            anim_speed_pct,
        }
    }

    pub fn name_str(&self) -> &str {
        let n = usize::from(self.name_len).min(16);
        core::str::from_utf8(&self.name[..n]).unwrap_or("Custom")
    }

    pub const fn accent_color(&self) -> Color {
        Color::rgb(self.accent_rgb[0], self.accent_rgb[1], self.accent_rgb[2])
    }

    pub const fn accent_warm_color(&self) -> Color {
        Color::rgb(
            self.accent_warm_rgb[0],
            self.accent_warm_rgb[1],
            self.accent_warm_rgb[2],
        )
    }

    fn fnv1a_32(bytes: &[u8]) -> u32 {
        let mut h: u32 = 0x811C_9DC5;
        for &b in bytes {
            h ^= u32::from(b);
            h = h.wrapping_mul(0x0100_0193);
        }
        h
    }

    /// Serializes this theme into a 40-byte verified `.ntheme` binary pack (`NTHM` v1 + FNV-1a).
    pub fn encode_ntheme(&self) -> [u8; NTHEME_PACK_BYTES] {
        let mut out = [0u8; NTHEME_PACK_BYTES];
        out[0..4].copy_from_slice(&NTHEME_MAGIC);
        out[4] = NTHEME_VERSION;
        out[5] = self.name_len.min(16);
        out[6..22].copy_from_slice(&self.name);
        out[22..25].copy_from_slice(&self.accent_rgb);
        out[25..28].copy_from_slice(&self.accent_warm_rgb);
        out[28] = self.glass_alpha;
        out[29] = self.corner_radius_pct;
        out[30] = self.anim_speed_pct;
        let cksum = Self::fnv1a_32(&out[0..36]);
        out[36..40].copy_from_slice(&cksum.to_le_bytes());
        out
    }

    /// Parses & integrity-verifies an external `.ntheme` pack before applying on-the-fly!
    pub fn parse_ntheme(blob: &[u8]) -> Result<Self, ThemePackError> {
        if blob.len() < NTHEME_PACK_BYTES {
            return Err(ThemePackError::TooShort);
        }
        if blob[0..4] != NTHEME_MAGIC {
            return Err(ThemePackError::BadMagic);
        }
        if blob[4] != NTHEME_VERSION {
            return Err(ThemePackError::UnsupportedVersion);
        }
        let stored = u32::from_le_bytes([blob[36], blob[37], blob[38], blob[39]]);
        if Self::fnv1a_32(&blob[0..36]) != stored {
            return Err(ThemePackError::ChecksumMismatch);
        }
        let mut name = [0u8; 16];
        name.copy_from_slice(&blob[6..22]);
        Ok(Self {
            name,
            name_len: blob[5].min(16),
            accent_rgb: [blob[22], blob[23], blob[24]],
            accent_warm_rgb: [blob[25], blob[26], blob[27]],
            glass_alpha: blob[28].clamp(64, 245),
            corner_radius_pct: blob[29].clamp(50, 150),
            anim_speed_pct: blob[30].clamp(50, 200),
        })
    }
}

pub static GLOBAL_THEME: SpinLock<GlobalThemePack> =
    SpinLock::new(GlobalThemePack::preset(BuiltinThemePreset::NitrogenDefault));

pub fn apply_preset(preset: BuiltinThemePreset) -> GlobalThemePack {
    let pack = GlobalThemePack::preset(preset);
    *GLOBAL_THEME.lock() = pack;
    pack
}

pub fn apply_ntheme_blob(blob: &[u8]) -> Result<GlobalThemePack, ThemePackError> {
    let pack = GlobalThemePack::parse_ntheme(blob)?;
    *GLOBAL_THEME.lock() = pack;
    Ok(pack)
}

pub fn current_theme() -> GlobalThemePack {
    *GLOBAL_THEME.lock()
}
