//! Stage-69: **Zero-Heap GNSS / GPS Driver (`NMEA-0183` Parser + iOS Privacy Fuzzing)**!
//!
//! Hardware-ready `#![no_std]` location stack for **Orange Pi 5 (`RK3588S` UART GPS module)** & QEMU:
//! - Parses real **NMEA-0183** sentences (`$GPGGA`, `$GNGGA`, `$GPRMC`, `$GNRMC`) with strict
//!   XOR `*HH` checksum validation (drops corrupted serial frames immediately!).
//! - Converts `DDMM.MMMM` + `N/S/E/W` into exact fixed-point **`1e-7` degrees (`i32`)** with ZERO FPU!
//! - **iOS-Style Location Privacy**: Enforces `N7GpsPrecision::CoarseApprox` (~550m neighborhood grid
//!   snapping) unless the app explicitly holds Precise authorization!
//! - Tracks active GPS consumer PIDs so the Status Bar / Dynamic Island can show a live blue GPS dot!

use crate::security::policy::ProcessId;
use crate::sync::SpinLock;
use n7_abi::{N7GpsFix, N7GpsPrecision};

/// Zero-cost hardware GNSS UART receiver abstraction (implemented by RK3588S UART GPS & QEMU mock).
pub trait GpsHal {
    fn read_nmea_sentence<'a>(&mut self, out: &'a mut [u8]) -> Option<&'a str>;
    fn is_hardware_present(&self) -> bool;
}

/// Grid step for iOS-style Coarse Approximate Location (`0.005°` = `50_000` in `1e-7` deg ≈ `555 m`).
pub const COARSE_GRID_E7: i32 = 50_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GpsError {
    BadChecksum,
    UnsupportedSentence,
    InvalidFormat,
    NoFix,
    PermissionDenied,
    TaskHalted,
}

/// Validates an NMEA-0183 sentence (`$...*HH`) XOR checksum in constant zero-heap `#![no_std]`.
pub fn verify_nmea_checksum(sentence: &str) -> Result<&str, GpsError> {
    let trimmed = sentence.trim();
    if !trimmed.starts_with('$') {
        return Err(GpsError::InvalidFormat);
    }
    let body_plus_cs = &trimmed[1..];
    let star = body_plus_cs.find('*').ok_or(GpsError::BadChecksum)?;
    let body = &body_plus_cs[..star];
    let cs_hex = &body_plus_cs[star + 1..];
    if cs_hex.len() < 2 {
        return Err(GpsError::BadChecksum);
    }
    let expected = parse_hex_u8(&cs_hex.as_bytes()[..2]).ok_or(GpsError::BadChecksum)?;
    let mut xor = 0u8;
    for &b in body.as_bytes() {
        xor ^= b;
    }
    if xor != expected {
        return Err(GpsError::BadChecksum);
    }
    Ok(body)
}

/// Parses an NMEA-0183 `$GPGGA` / `$GNGGA` or `$GPRMC` / `$GNRMC` sentence into a fixed-point `N7GpsFix`!
pub fn parse_nmea_sentence(sentence: &str) -> Result<N7GpsFix, GpsError> {
    let body = verify_nmea_checksum(sentence)?;
    let mut fields = [""; 16];
    let mut fcount = 0usize;
    for part in body.split(',') {
        if fcount < 16 {
            fields[fcount] = part;
            fcount += 1;
        }
    }
    if fcount < 10 {
        return Err(GpsError::InvalidFormat);
    }
    let talker = fields[0];
    if talker == "GPGGA" || talker == "GNGGA" {
        let quality = parse_u32_ascii(fields[6]).unwrap_or(0) as u8;
        if quality == 0 {
            return Err(GpsError::NoFix);
        }
        let lat_e7 = parse_nmea_coord_e7(fields[2], fields[3], false).ok_or(GpsError::InvalidFormat)?;
        let lon_e7 = parse_nmea_coord_e7(fields[4], fields[5], true).ok_or(GpsError::InvalidFormat)?;
        let sats = parse_u32_ascii(fields[7]).unwrap_or(0).min(32) as u8;
        let alt_cm = parse_decimal_cm(fields[9]).unwrap_or(0);
        Ok(N7GpsFix {
            valid: 1,
            precision: N7GpsPrecision::Precise as u8,
            satellites: sats,
            fix_quality: quality,
            lat_e7,
            lon_e7,
            alt_cm,
            speed_cms: 0,
            accuracy_m: if sats >= 8 { 3 } else { 8 },
            reserved: 0,
        })
    } else if talker == "GPRMC" || talker == "GNRMC" {
        if fields[2] != "A" {
            return Err(GpsError::NoFix);
        }
        let lat_e7 = parse_nmea_coord_e7(fields[3], fields[4], false).ok_or(GpsError::InvalidFormat)?;
        let lon_e7 = parse_nmea_coord_e7(fields[5], fields[6], true).ok_or(GpsError::InvalidFormat)?;
        // Speed in knots -> cm/s (1 knot = 51.444 cm/s)
        let knots_x100 = parse_decimal_cm(fields[7]).unwrap_or(0).max(0) as u32;
        let speed_cms = (knots_x100.saturating_mul(5144)) / 10_000;
        Ok(N7GpsFix {
            valid: 1,
            precision: N7GpsPrecision::Precise as u8,
            satellites: 8,
            fix_quality: 1,
            lat_e7,
            lon_e7,
            alt_cm: 0,
            speed_cms,
            accuracy_m: 4,
            reserved: 0,
        })
    } else {
        Err(GpsError::UnsupportedSentence)
    }
}

/// Applies iOS-style Coarse Location Privacy (~550m grid snapping) when `precision == CoarseApprox`!
pub const fn apply_privacy_precision(mut fix: N7GpsFix, precision: N7GpsPrecision) -> N7GpsFix {
    match precision {
        N7GpsPrecision::Precise => {
            fix.precision = N7GpsPrecision::Precise as u8;
            fix
        }
        N7GpsPrecision::CoarseApprox => {
            fix.precision = N7GpsPrecision::CoarseApprox as u8;
            fix.lat_e7 = (fix.lat_e7 / COARSE_GRID_E7) * COARSE_GRID_E7;
            fix.lon_e7 = (fix.lon_e7 / COARSE_GRID_E7) * COARSE_GRID_E7;
            fix.alt_cm = 0;
            fix.speed_cms = 0;
            fix.accuracy_m = 550;
            fix
        }
    }
}

/// Kernel GNSS / GPS Location Service with per-PID privacy precision & NMEA ingestion!
pub struct GpsService {
    latest_fix: N7GpsFix,
    total_sentences_parsed: u64,
    bad_checksum_drops: u64,
    active_pid_precision: [(ProcessId, N7GpsPrecision); 8],
    active_count: usize,
}

impl GpsService {
    pub const fn new() -> Self {
        Self {
            // Default seeded fix (Jakarta Monas: -6.1753924, 106.8271528, 12m alt, 11 sats)
            latest_fix: N7GpsFix {
                valid: 1,
                precision: N7GpsPrecision::Precise as u8,
                satellites: 11,
                fix_quality: 1,
                lat_e7: -61_753_924,
                lon_e7: 1_068_271_528,
                alt_cm: 1200,
                speed_cms: 0,
                accuracy_m: 3,
                reserved: 0,
            },
            total_sentences_parsed: 0,
            bad_checksum_drops: 0,
            active_pid_precision: [(ProcessId(0), N7GpsPrecision::CoarseApprox); 8],
            active_count: 0,
        }
    }

    /// Ingests a raw NMEA-0183 UART sentence and updates the live kernel GNSS fix!
    pub fn ingest_nmea(&mut self, sentence: &str) -> Result<N7GpsFix, GpsError> {
        match parse_nmea_sentence(sentence) {
            Ok(mut fix) => {
                // Preserve altitude/speed across GGA <-> RMC interleaved sentences
                if fix.alt_cm == 0 && self.latest_fix.valid != 0 {
                    fix.alt_cm = self.latest_fix.alt_cm;
                }
                if fix.speed_cms == 0 && self.latest_fix.valid != 0 {
                    fix.speed_cms = self.latest_fix.speed_cms;
                }
                self.latest_fix = fix;
                self.total_sentences_parsed = self.total_sentences_parsed.saturating_add(1);
                Ok(fix)
            }
            Err(GpsError::BadChecksum) => {
                self.bad_checksum_drops = self.bad_checksum_drops.saturating_add(1);
                Err(GpsError::BadChecksum)
            }
            Err(e) => Err(e),
        }
    }

    pub fn set_pid_precision(
        &mut self,
        pid: ProcessId,
        precision: N7GpsPrecision,
    ) -> Result<(), GpsError> {
        if crate::security::is_task_halted(pid) {
            return Err(GpsError::TaskHalted);
        }
        for i in 0..self.active_count {
            if self.active_pid_precision[i].0 == pid {
                self.active_pid_precision[i].1 = precision;
                return Ok(());
            }
        }
        if self.active_count < 8 {
            self.active_pid_precision[self.active_count] = (pid, precision);
            self.active_count += 1;
        }
        Ok(())
    }

    /// Returns the latest GPS fix respecting `pid`'s configured privacy precision (default: Coarse!).
    pub fn query_fix_for_pid(&self, pid: ProcessId) -> Result<N7GpsFix, GpsError> {
        if crate::security::is_task_halted(pid) {
            return Err(GpsError::TaskHalted);
        }
        if self.latest_fix.valid == 0 {
            return Err(GpsError::NoFix);
        }
        let mut prec = N7GpsPrecision::CoarseApprox;
        for i in 0..self.active_count {
            if self.active_pid_precision[i].0 == pid {
                prec = self.active_pid_precision[i].1;
                break;
            }
        }
        Ok(apply_privacy_precision(self.latest_fix, prec))
    }

    pub fn is_gps_in_use(&self) -> bool {
        self.active_count > 0
    }

    pub fn purge_pid(&mut self, pid: ProcessId) {
        let mut i = 0;
        while i < self.active_count {
            if self.active_pid_precision[i].0 == pid {
                self.active_count -= 1;
                self.active_pid_precision[i] = self.active_pid_precision[self.active_count];
            } else {
                i += 1;
            }
        }
    }

    pub const fn total_sentences_parsed(&self) -> u64 {
        self.total_sentences_parsed
    }

    pub const fn bad_checksum_drops(&self) -> u64 {
        self.bad_checksum_drops
    }

    /// EL1 kernel-internal raw GNSS fix reader used by `drivers::camera_isp` for EXIF tagging
    /// (ONLY embedded when user explicitly disables `STRIP EXIF` privacy scrubbing!).
    pub const fn latest_fix_el1(&self) -> N7GpsFix {
        self.latest_fix
    }
}

pub static GPS_SERVICE: SpinLock<GpsService> = SpinLock::new(GpsService::new());

fn parse_hex_u8(two: &[u8]) -> Option<u8> {
    let hi = hex_nibble(two[0])?;
    let lo = hex_nibble(two[1])?;
    Some((hi << 4) | lo)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_u32_ascii(s: &str) -> Option<u32> {
    if s.is_empty() {
        return None;
    }
    let mut acc = 0u32;
    for &b in s.as_bytes() {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
    }
    Some(acc)
}

/// Converts `"12.34"` -> `1234` (two decimal places, e.g., meters -> cm or knots -> knots*100).
fn parse_decimal_cm(s: &str) -> Option<i32> {
    if s.is_empty() {
        return None;
    }
    let bytes = s.as_bytes();
    let (neg, rest) = if bytes[0] == b'-' {
        (true, &bytes[1..])
    } else {
        (false, bytes)
    };
    let mut whole = 0i32;
    let mut frac = 0i32;
    let mut frac_digits = 0u32;
    let mut in_frac = false;
    for &b in rest {
        if b == b'.' {
            in_frac = true;
            continue;
        }
        if !b.is_ascii_digit() {
            return None;
        }
        let d = i32::from(b - b'0');
        if !in_frac {
            whole = whole.saturating_mul(10).saturating_add(d);
        } else if frac_digits < 2 {
            frac = frac * 10 + d;
            frac_digits += 1;
        }
    }
    while frac_digits < 2 {
        frac *= 10;
        frac_digits += 1;
    }
    let val = whole.saturating_mul(100).saturating_add(frac);
    Some(if neg { -val } else { val })
}

/// Parses NMEA `DDMM.MMMM` (lat, `is_lon=false`) or `DDDMM.MMMM` (lon, `is_lon=true`) -> `1e-7` deg `i32`!
fn parse_nmea_coord_e7(raw: &str, hemi: &str, is_lon: bool) -> Option<i32> {
    let deg_digits = if is_lon { 3 } else { 2 };
    if raw.len() < deg_digits + 2 {
        return None;
    }
    let deg = parse_u32_ascii(&raw[..deg_digits])? as i64;
    let min_str = &raw[deg_digits..];
    let mut min_whole = 0i64;
    let mut min_frac = 0i64;
    let mut frac_scale = 1i64;
    let mut in_frac = false;
    for &b in min_str.as_bytes() {
        if b == b'.' {
            in_frac = true;
            continue;
        }
        if !b.is_ascii_digit() {
            return None;
        }
        let d = i64::from(b - b'0');
        if !in_frac {
            min_whole = min_whole * 10 + d;
        } else if frac_scale < 10_000_000 {
            min_frac = min_frac * 10 + d;
            frac_scale *= 10;
        }
    }
    // Convert minutes to `1e-7` degrees: `(min_whole * 10_000_000 + min_frac * 10_000_000 / frac_scale) / 60`
    let min_e7 = (min_whole * 10_000_000 + (min_frac * 10_000_000) / frac_scale) / 60;
    let total = deg * 10_000_000 + min_e7;
    let signed = match hemi {
        "S" | "W" => -total,
        "N" | "E" => total,
        _ => return None,
    };
    Some(signed as i32)
}
