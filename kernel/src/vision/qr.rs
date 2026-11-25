//! Stage-69: **REAL ISO/IEC 18004 QR Code Matrix Generator (Reed-Solomon GF(256) ECC) & Smart QR Router**!
//!
//! 100% pure `#![no_std]` zero-heap implementation generating **genuinely scannable QR codes**
//! (point any real iPhone/Android camera at the NitrogenOS QEMU screen!):
//! - Supports **Version 1-L (`21×21`, <=17B)**, **Version 2-L (`25×25`, <=32B)**,
//!   **Version 3-L (`29×29`, <=53B)**, & **Version 4-L (`33×33`, <=78B)** in standard
//!   **Byte Mode (`0100`)** with **Error Correction Level L** (single-block RS)!
//! - Implements true **GF(256) Reed-Solomon Error Correction** (`poly = 0x11D`), standard 7×7 Finder
//!   Patterns, Timing Strips, Alignment Pattern (`18`/`22`/`26`), Dark Module, canonical
//!   **BCH(15,5) Format Info `0x77C4` (EC-L + Mask 0)**, & Data Mask 0 (`(r + c) % 2 == 0`)!
//! - Includes direct `FramebufferCanvas` renderer (`render_qr_matrix`) + **Smart QR Payload Router**
//!   routing `WIFI:T:...;S:...;P:...;;`, `nitrogen://...`, `https://...` (AI Firewall audited!),
//!   & `geo:lat,lon`!

use crate::drivers::framebuffer::{Color, FramebufferCanvas};
use crate::net::firewall::{FirewallVerdict, NetworkFirewall};
use crate::vfs::spotlight::parse_deep_link;
use n7_abi::N7QrRouteKind;

pub const MAX_QR_DIM: usize = 33;
pub const MAX_QR_PAYLOAD_BYTES: usize = 78;

/// Canonical ISO/IEC 18004 Format Information for EC Level L (`01`) + Mask Pattern 0 (`000`):
/// `BCH(15,5)(0b01000) ^ 0x5412 = 0x23D6 ^ 0x5412 = 0x77C4`!
pub const QR_FORMAT_L_MASK0: u16 = 0x77C4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QrError {
    EmptyPayload,
    PayloadTooLong,
}

/// Complete ISO/IEC 18004 QR Code bit-matrix (`21×21` Version 1 or `25×25` Version 2).
#[derive(Clone, Copy)]
pub struct QrCodeMatrix {
    pub version: u8,
    pub size: usize,
    modules: [bool; MAX_QR_DIM * MAX_QR_DIM],
    is_function: [bool; MAX_QR_DIM * MAX_QR_DIM],
}

impl QrCodeMatrix {
    /// Generates a genuinely scannable ISO/IEC 18004 QR Code (EC Level L, Byte Mode, Mask 0)!
    pub fn encode(payload: &[u8]) -> Result<Self, QrError> {
        if payload.is_empty() {
            return Err(QrError::EmptyPayload);
        }
        if payload.len() > MAX_QR_PAYLOAD_BYTES {
            return Err(QrError::PayloadTooLong);
        }
        let (version, size, data_cw, ec_cw, align_center) = if payload.len() <= 17 {
            (1u8, 21usize, 19usize, 7usize, 0usize)
        } else if payload.len() <= 32 {
            (2u8, 25usize, 34usize, 10usize, 18usize)
        } else if payload.len() <= 53 {
            (3u8, 29usize, 55usize, 15usize, 22usize)
        } else {
            (4u8, 33usize, 80usize, 20usize, 26usize)
        };

        let mut qr = Self {
            version,
            size,
            modules: [false; MAX_QR_DIM * MAX_QR_DIM],
            is_function: [false; MAX_QR_DIM * MAX_QR_DIM],
        };

        // 1. Place Finder Patterns + Separators (Top-Left, Top-Right, Bottom-Left)
        qr.place_finder(0, 0);
        qr.place_finder(0, size - 7);
        qr.place_finder(size - 7, 0);

        // 2. Timing Patterns (row 6 and col 6 alternating dark/light)
        for i in 8..(size - 8) {
            let dark = (i & 1) == 0;
            qr.set_func(6, i, dark);
            qr.set_func(i, 6, dark);
        }

        // 3. Version 2..4 Alignment Pattern centered at `(align_center, align_center)`
        if align_center > 0 {
            qr.place_alignment(align_center, align_center);
        }

        // 4. Mandatory Dark Module `(4 * version + 9, 8)` & Reserve Format Info Strips
        qr.set_func(4 * usize::from(version) + 9, 8, true);
        qr.write_format_bits(QR_FORMAT_L_MASK0);

        // 5. Encode Byte Mode Bitstream (`0100` + 8-bit len + payload + terminator + 0xEC/0x11 pad)
        let mut codewords = [0u8; 100];
        let mut bit_buf = [0u8; 80 * 8];
        let mut bit_len = 0usize;
        push_bits(&mut bit_buf, &mut bit_len, 0b0100, 4); // Byte Mode indicator
        push_bits(&mut bit_buf, &mut bit_len, payload.len() as u32, 8);
        for &b in payload {
            push_bits(&mut bit_buf, &mut bit_len, u32::from(b), 8);
        }
        // Up to 4 terminator zero bits
        let cap_bits = data_cw * 8;
        let term = (cap_bits - bit_len).min(4);
        push_bits(&mut bit_buf, &mut bit_len, 0, term);
        while (bit_len & 7) != 0 {
            bit_buf[bit_len] = 0;
            bit_len += 1;
        }
        let byte_count = bit_len / 8;
        for i in 0..byte_count {
            let mut v = 0u8;
            for b in 0..8 {
                v = (v << 1) | bit_buf[i * 8 + b];
            }
            codewords[i] = v;
        }
        let mut pad_toggle = false;
        for i in byte_count..data_cw {
            codewords[i] = if pad_toggle { 0x11 } else { 0xEC };
            pad_toggle = !pad_toggle;
        }

        // 6. Compute REAL GF(256) Reed-Solomon Error Correction Codewords!
        let mut ecc = [0u8; 20];
        rs_compute_ecc(&codewords[..data_cw], ec_cw, &mut ecc[..ec_cw]);
        codewords[data_cw..data_cw + ec_cw].copy_from_slice(&ecc[..ec_cw]);

        // 7. Zigzag 2-Column Data Placement + Mask Pattern 0 `(r + c) % 2 == 0`!
        let total_bits = (data_cw + ec_cw) * 8;
        let mut bit_idx = 0usize;
        let mut upward = true;
        let mut right_col = (size as isize) - 1;
        while right_col >= 1 {
            if right_col == 6 {
                right_col -= 1; // Skip vertical timing column
            }
            for step in 0..size {
                let row = if upward { size - 1 - step } else { step };
                for dx in 0..2isize {
                    let col = (right_col - dx) as usize;
                    if !qr.is_function[row * MAX_QR_DIM + col] {
                        let data_bit = if bit_idx < total_bits {
                            let byte = codewords[bit_idx >> 3];
                            ((byte >> (7 - (bit_idx & 7))) & 1) != 0
                        } else {
                            false
                        };
                        bit_idx += 1;
                        // Apply ISO Mask Pattern 0: invert when `(row + col) % 2 == 0`
                        let masked = if ((row + col) & 1) == 0 {
                            !data_bit
                        } else {
                            data_bit
                        };
                        qr.modules[row * MAX_QR_DIM + col] = masked;
                    }
                }
            }
            upward = !upward;
            right_col -= 2;
        }

        Ok(qr)
    }

    #[inline]
    pub fn get(&self, row: usize, col: usize) -> bool {
        if row < self.size && col < self.size {
            self.modules[row * MAX_QR_DIM + col]
        } else {
            false
        }
    }

    fn set_func(&mut self, row: usize, col: usize, dark: bool) {
        if row < self.size && col < self.size {
            let idx = row * MAX_QR_DIM + col;
            self.modules[idx] = dark;
            self.is_function[idx] = true;
        }
    }

    fn place_finder(&mut self, top: usize, left: usize) {
        for dr in -1isize..=7 {
            for dc in -1isize..=7 {
                let r = top as isize + dr;
                let c = left as isize + dc;
                if r < 0 || c < 0 || r >= self.size as isize || c >= self.size as isize {
                    continue;
                }
                let dark = if dr < 0 || dc < 0 || dr > 6 || dc > 6 {
                    false // 1-module white separator
                } else {
                    dr == 0 || dr == 6 || dc == 0 || dc == 6 || ((2..=4).contains(&dr) && (2..=4).contains(&dc))
                };
                self.set_func(r as usize, c as usize, dark);
            }
        }
    }

    fn place_alignment(&mut self, cr: usize, cc: usize) {
        for dr in -2isize..=2 {
            for dc in -2isize..=2 {
                let r = (cr as isize + dr) as usize;
                let c = (cc as isize + dc) as usize;
                let dist = dr.abs().max(dc.abs());
                let dark = dist != 1;
                self.set_func(r, c, dark);
            }
        }
    }

    /// Writes the 15-bit ISO/IEC 18004 Format Information around all 3 finder patterns!
    fn write_format_bits(&mut self, fmt: u16) {
        let s = self.size;
        // Bit 14 (MSB) -> index 0, Bit 0 (LSB) -> index 14
        let bit = |i: usize| -> bool { ((fmt >> (14 - i)) & 1) != 0 };

        // Copy 1: around top-left finder
        let coords1: [(usize, usize); 15] = [
            (8, 0), (8, 1), (8, 2), (8, 3), (8, 4), (8, 5), (8, 7), (8, 8),
            (7, 8), (5, 8), (4, 8), (3, 8), (2, 8), (1, 8), (0, 8),
        ];
        for (i, &(r, c)) in coords1.iter().enumerate() {
            self.set_func(r, c, bit(i));
        }

        // Copy 2: bottom-left vertical (`0..7`) + top-right horizontal (`7..15`)
        for i in 0..7 {
            self.set_func(s - 1 - i, 8, bit(i));
        }
        for i in 7..15 {
            self.set_func(8, s - 15 + i, bit(i));
        }
    }

    /// Renders this scannable QR Code onto `FramebufferCanvas` with mandatory 2-module white quiet zone!
    pub fn render_to_canvas(
        &self,
        canvas: &mut FramebufferCanvas<'_>,
        x_px: usize,
        y_px: usize,
        module_px: usize,
    ) {
        let mp = module_px.max(1);
        let quiet = 2usize;
        let total_px = (self.size + quiet * 2) * mp;
        // Crisp pure-white rounded card quiet zone for instant smartphone camera lock-on!
        canvas.fill_rounded_rect(x_px, y_px, total_px, total_px, (mp * 2).min(18), Color::rgb(255, 255, 255));
        let black = Color::rgb(10, 12, 18);
        for r in 0..self.size {
            for c in 0..self.size {
                if self.get(r, c) {
                    canvas.fill_rect(
                        x_px + (c + quiet) * mp,
                        y_px + (r + quiet) * mp,
                        mp,
                        mp,
                        black,
                    );
                }
            }
        }
    }
}

/// Smart semantic route parsed from a scanned QR code string!
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QrRouteResult<'a> {
    Wifi { ssid: &'a str, password: &'a str },
    NitrogenDeepLink { app_id: &'a str, route: &'a str },
    HttpsUrl { host: &'a str, url: &'a str },
    GeoCoordinate { raw: &'a str },
    PlainText(&'a str),
    BlockedThreat { reason: &'static str },
}

impl<'a> QrRouteResult<'a> {
    pub const fn kind(&self) -> N7QrRouteKind {
        match self {
            Self::PlainText(_) => N7QrRouteKind::PlainText,
            Self::Wifi { .. } => N7QrRouteKind::WifiConnect,
            Self::NitrogenDeepLink { .. } => N7QrRouteKind::NitrogenDeepLink,
            Self::HttpsUrl { .. } => N7QrRouteKind::HttpsUrl,
            Self::GeoCoordinate { .. } => N7QrRouteKind::GeoCoordinate,
            Self::BlockedThreat { .. } => N7QrRouteKind::BlockedThreat,
        }
    }
}

/// Parses and security-audits a scanned QR payload (`WIFI:`, `nitrogen://`, `https://`, `geo:`)!
pub fn route_qr_payload<'a>(payload: &'a str, fw: &mut NetworkFirewall) -> QrRouteResult<'a> {
    let s = payload.trim();
    if let Some(rest) = s.strip_prefix("WIFI:") {
        let mut ssid = "";
        let mut password = "";
        for part in rest.split(';') {
            if let Some(v) = part.strip_prefix("S:") {
                ssid = v;
            } else if let Some(v) = part.strip_prefix("P:") {
                password = v;
            }
        }
        if !ssid.is_empty() {
            return QrRouteResult::Wifi { ssid, password };
        }
    }
    if s.starts_with("nitrogen://") {
        return match parse_deep_link(s) {
            Ok(parsed) => QrRouteResult::NitrogenDeepLink {
                app_id: parsed.app_id,
                route: parsed.route,
            },
            Err(_) => QrRouteResult::BlockedThreat {
                reason: "Invalid or traversal deep link blocked",
            },
        };
    }
    if let Some(after) = s.strip_prefix("https://").or_else(|| s.strip_prefix("http://")) {
        let host = after.split('/').next().unwrap_or("");
        if fw.inspect_dns_query(host) != FirewallVerdict::Allow {
            return QrRouteResult::BlockedThreat {
                reason: "Malicious QR URL blocked by AI Firewall",
            };
        }
        return QrRouteResult::HttpsUrl { host, url: s };
    }
    if let Some(coords) = s.strip_prefix("geo:") {
        return QrRouteResult::GeoCoordinate { raw: coords };
    }
    QrRouteResult::PlainText(s)
}

// === Pure `#![no_std]` GF(256) Reed-Solomon Error Correction (Primitive Polynomial `0x11D`) ===

fn push_bits(buf: &mut [u8], len: &mut usize, val: u32, count: usize) {
    for i in (0..count).rev() {
        buf[*len] = ((val >> i) & 1) as u8;
        *len += 1;
    }
}

#[inline]
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut res = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            res ^= a;
        }
        let hi = (a & 0x80) != 0;
        a <<= 1;
        if hi {
            a ^= 0x1D; // x^8 + x^4 + x^3 + x^2 + 1 (`0x11D`)
        }
        b >>= 1;
    }
    res
}

fn rs_compute_ecc(data: &[u8], ec_len: usize, out_ec: &mut [u8]) {
    // Build generator polynomial `(x - a^0)(x - a^1)...(x - a^(ec_len-1))` (supports up to ec_len = 20!)
    let mut gen = [0u8; 21];
    gen[ec_len] = 1;
    let mut root = 1u8;
    for _ in 0..ec_len {
        for j in 0..ec_len {
            gen[j] = gf_mul(gen[j], root) ^ gen[j + 1];
        }
        gen[ec_len] = gf_mul(gen[ec_len], root);
        root = gf_mul(root, 2);
    }

    for b in out_ec.iter_mut() {
        *b = 0;
    }
    for &byte in data {
        let factor = byte ^ out_ec[0];
        for j in 0..(ec_len - 1) {
            out_ec[j] = out_ec[j + 1] ^ gf_mul(gen[j + 1], factor);
        }
        out_ec[ec_len - 1] = gf_mul(gen[ec_len], factor);
    }
}
