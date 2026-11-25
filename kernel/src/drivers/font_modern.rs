//! Stage-28 Modern Proportional Mixed-Case Typography & Geometric SDF Anti-Aliased iOS Display Clock!

use crate::drivers::framebuffer::{Color, FramebufferCanvas};

/*
 Biar tampilan NitrogenOS gak lagi kaku kayak terminal debug 8x8 huruf kapital semua,
 modul `font_modern` menghadirkan dua mesin tipografi `#![no_std]` murni integer (0 heap, 0 FPU):
 1. **Geometric SDF Anti-Aliased Display Clock (`draw_ios_clock`)**:
    Angka jam besar Lock Screen, Home Screen, & digit keypad PIN digambar langsung dari jarak
    geometris (*Signed Distance Field* kapsul & elips) dengan anti-aliasing 1-piksel halus!
    Hasilnya lengkungan angka `0..9` super mulus ala iOS SF Pro Display tanpa kotak piksel!
 2. **Proportional Mixed-Case Sans-Serif (`draw_modern_text`)**:
    Mendukung huruf besar & kecil (`A-Z`, `a-z`, `0-9`, tanda baca) dengan lebar karakter proporsional
    alami (`i/l` ramping, `m/w` lebar) untuk teks tanggal `"Saturday, Nov 22"`, `"Swipe up to unlock"`,
    `"Enter Passcode"`, dan label ikon `"Camera"`, `"Notes"`, `"Files"`, `"Shield"`, `"Settings"`!

 NOTE: 100% `#![no_std]` integer, aman di EL1 tanpa menyentuh register FP/NEON.
 FUTURE FIX: Tambah dukungan font vektor outline kustom dari aset `.otf`/bitmap SDF user.
                "Tipografi halus proporsional ala flagship!"
                                                    - 22/11/2026: RozukenZ
 */

pub const MODERN_FONT_HEIGHT: usize = 9;

/// Fast exact integer square root (`isqrt`) for pure-integer SDF anti-aliasing.
#[inline]
pub fn isqrt_u64(n: u64) -> u64 {
    if n < 2 {
        return n;
    }
    let mut x = 1u64 << ((64 - n.leading_zeros()).div_ceil(2));
    loop {
        let next = (x + n / x) >> 1;
        if next >= x {
            return x;
        }
        x = next;
    }
}

/// Returns `(advance_width, rows[9])` for a crisp proportional mixed-case 7x9 sans-serif glyph.
/// Bits `0x40..0x01` (7 columns, MSB = bit 6 leftmost) represent lit pixels.
pub const fn modern_glyph(ch: char) -> (usize, [u8; 9]) {
    match ch {
        ' ' => (4, [0; 9]),
        // Uppercase A-Z (cap height rows 1..=7, 7px tall clean sans)
        'A' => (7, [0x00, 0x1C, 0x22, 0x22, 0x3E, 0x22, 0x22, 0x22, 0x00]),
        'B' => (7, [0x00, 0x3C, 0x22, 0x22, 0x3C, 0x22, 0x22, 0x3C, 0x00]),
        'C' => (7, [0x00, 0x1C, 0x22, 0x20, 0x20, 0x20, 0x22, 0x1C, 0x00]),
        'D' => (7, [0x00, 0x38, 0x24, 0x22, 0x22, 0x22, 0x24, 0x38, 0x00]),
        'E' => (6, [0x00, 0x3E, 0x20, 0x20, 0x3C, 0x20, 0x20, 0x3E, 0x00]),
        'F' => (6, [0x00, 0x3E, 0x20, 0x20, 0x3C, 0x20, 0x20, 0x20, 0x00]),
        'G' => (7, [0x00, 0x1C, 0x22, 0x20, 0x26, 0x22, 0x22, 0x1E, 0x00]),
        'H' => (7, [0x00, 0x22, 0x22, 0x22, 0x3E, 0x22, 0x22, 0x22, 0x00]),
        'I' => (4, [0x00, 0x1C, 0x08, 0x08, 0x08, 0x08, 0x08, 0x1C, 0x00]),
        'J' => (6, [0x00, 0x0E, 0x04, 0x04, 0x04, 0x24, 0x24, 0x18, 0x00]),
        'K' => (7, [0x00, 0x22, 0x24, 0x28, 0x30, 0x28, 0x24, 0x22, 0x00]),
        'L' => (6, [0x00, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x3E, 0x00]),
        'M' => (8, [0x00, 0x41, 0x63, 0x55, 0x49, 0x41, 0x41, 0x41, 0x00]),
        'N' => (7, [0x00, 0x22, 0x32, 0x2A, 0x26, 0x22, 0x22, 0x22, 0x00]),
        'O' => (7, [0x00, 0x1C, 0x22, 0x22, 0x22, 0x22, 0x22, 0x1C, 0x00]),
        'P' => (7, [0x00, 0x3C, 0x22, 0x22, 0x3C, 0x20, 0x20, 0x20, 0x00]),
        'Q' => (7, [0x00, 0x1C, 0x22, 0x22, 0x22, 0x2A, 0x24, 0x1A, 0x00]),
        'R' => (7, [0x00, 0x3C, 0x22, 0x22, 0x3C, 0x28, 0x24, 0x22, 0x00]),
        'S' => (7, [0x00, 0x1E, 0x20, 0x20, 0x1C, 0x02, 0x02, 0x3C, 0x00]),
        'T' => (7, [0x00, 0x3E, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x00]),
        'U' => (7, [0x00, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x1C, 0x00]),
        'V' => (7, [0x00, 0x22, 0x22, 0x22, 0x22, 0x14, 0x14, 0x08, 0x00]),
        'W' => (8, [0x00, 0x41, 0x41, 0x41, 0x49, 0x55, 0x63, 0x41, 0x00]),
        'X' => (7, [0x00, 0x22, 0x22, 0x14, 0x08, 0x14, 0x22, 0x22, 0x00]),
        'Y' => (7, [0x00, 0x22, 0x22, 0x14, 0x08, 0x08, 0x08, 0x08, 0x00]),
        'Z' => (7, [0x00, 0x3E, 0x02, 0x04, 0x08, 0x10, 0x20, 0x3E, 0x00]),
        // Lowercase a-z (x-height rows 3..=7, ascenders 1..=7, descenders 3..=8)
        'a' => (6, [0x00, 0x00, 0x00, 0x1C, 0x02, 0x1E, 0x22, 0x1E, 0x00]),
        'b' => (6, [0x00, 0x20, 0x20, 0x3C, 0x22, 0x22, 0x22, 0x3C, 0x00]),
        'c' => (6, [0x00, 0x00, 0x00, 0x1C, 0x20, 0x20, 0x20, 0x1C, 0x00]),
        'd' => (6, [0x00, 0x02, 0x02, 0x1E, 0x22, 0x22, 0x22, 0x1E, 0x00]),
        'e' => (6, [0x00, 0x00, 0x00, 0x1C, 0x22, 0x3E, 0x20, 0x1E, 0x00]),
        'f' => (5, [0x00, 0x0C, 0x10, 0x38, 0x10, 0x10, 0x10, 0x10, 0x00]),
        'g' => (6, [0x00, 0x00, 0x00, 0x1E, 0x22, 0x22, 0x1E, 0x02, 0x1C]),
        'h' => (6, [0x00, 0x20, 0x20, 0x3C, 0x22, 0x22, 0x22, 0x22, 0x00]),
        'i' => (3, [0x00, 0x10, 0x00, 0x10, 0x10, 0x10, 0x10, 0x10, 0x00]),
        'j' => (4, [0x00, 0x08, 0x00, 0x08, 0x08, 0x08, 0x08, 0x28, 0x10]),
        'k' => (6, [0x00, 0x20, 0x20, 0x24, 0x28, 0x30, 0x28, 0x24, 0x00]),
        'l' => (3, [0x00, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x08, 0x00]),
        'm' => (8, [0x00, 0x00, 0x00, 0x6C, 0x52, 0x52, 0x52, 0x52, 0x00]),
        'n' => (6, [0x00, 0x00, 0x00, 0x3C, 0x22, 0x22, 0x22, 0x22, 0x00]),
        'o' => (6, [0x00, 0x00, 0x00, 0x1C, 0x22, 0x22, 0x22, 0x1C, 0x00]),
        'p' => (6, [0x00, 0x00, 0x00, 0x3C, 0x22, 0x22, 0x3C, 0x20, 0x20]),
        'q' => (6, [0x00, 0x00, 0x00, 0x1E, 0x22, 0x22, 0x1E, 0x02, 0x02]),
        'r' => (5, [0x00, 0x00, 0x00, 0x2C, 0x30, 0x20, 0x20, 0x20, 0x00]),
        's' => (6, [0x00, 0x00, 0x00, 0x1E, 0x20, 0x1C, 0x02, 0x3C, 0x00]),
        't' => (5, [0x00, 0x10, 0x10, 0x38, 0x10, 0x10, 0x10, 0x0C, 0x00]),
        'u' => (6, [0x00, 0x00, 0x00, 0x22, 0x22, 0x22, 0x22, 0x1E, 0x00]),
        'v' => (6, [0x00, 0x00, 0x00, 0x22, 0x22, 0x22, 0x14, 0x08, 0x00]),
        'w' => (8, [0x00, 0x00, 0x00, 0x41, 0x41, 0x49, 0x55, 0x22, 0x00]),
        'x' => (6, [0x00, 0x00, 0x00, 0x22, 0x14, 0x08, 0x14, 0x22, 0x00]),
        'y' => (6, [0x00, 0x00, 0x00, 0x22, 0x22, 0x22, 0x1E, 0x02, 0x1C]),
        'z' => (6, [0x00, 0x00, 0x00, 0x3E, 0x04, 0x08, 0x10, 0x3E, 0x00]),
        // Digits 0-9
        '0' => (6, [0x00, 0x1C, 0x22, 0x26, 0x2A, 0x32, 0x22, 0x1C, 0x00]),
        '1' => (5, [0x00, 0x08, 0x18, 0x08, 0x08, 0x08, 0x08, 0x1C, 0x00]),
        '2' => (6, [0x00, 0x1C, 0x22, 0x02, 0x0C, 0x10, 0x20, 0x3E, 0x00]),
        '3' => (6, [0x00, 0x1C, 0x22, 0x02, 0x0C, 0x02, 0x22, 0x1C, 0x00]),
        '4' => (6, [0x00, 0x04, 0x0C, 0x14, 0x24, 0x3E, 0x04, 0x04, 0x00]),
        '5' => (6, [0x00, 0x3E, 0x20, 0x3C, 0x02, 0x02, 0x22, 0x1C, 0x00]),
        '6' => (6, [0x00, 0x1C, 0x20, 0x3C, 0x22, 0x22, 0x22, 0x1C, 0x00]),
        '7' => (6, [0x00, 0x3E, 0x02, 0x04, 0x08, 0x10, 0x10, 0x10, 0x00]),
        '8' => (6, [0x00, 0x1C, 0x22, 0x22, 0x1C, 0x22, 0x22, 0x1C, 0x00]),
        '9' => (6, [0x00, 0x1C, 0x22, 0x22, 0x1E, 0x02, 0x22, 0x1C, 0x00]),
        // Punctuation
        ':' => (3, [0x00, 0x00, 0x10, 0x10, 0x00, 0x10, 0x10, 0x00, 0x00]),
        ',' => (3, [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x10, 0x20]),
        '.' => (3, [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x10, 0x00]),
        '-' => (5, [0x00, 0x00, 0x00, 0x00, 0x1C, 0x00, 0x00, 0x00, 0x00]),
        '/' => (5, [0x00, 0x02, 0x04, 0x04, 0x08, 0x10, 0x10, 0x20, 0x00]),
        '!' => (3, [0x00, 0x10, 0x10, 0x10, 0x10, 0x10, 0x00, 0x10, 0x00]),
        '?' => (6, [0x00, 0x1C, 0x22, 0x04, 0x08, 0x08, 0x00, 0x08, 0x00]),
        '%' => (7, [0x00, 0x22, 0x24, 0x08, 0x08, 0x10, 0x22, 0x00, 0x00]),
        '&' => (7, [0x00, 0x18, 0x24, 0x18, 0x2A, 0x24, 0x24, 0x1A, 0x00]),
        '<' => (5, [0x00, 0x04, 0x08, 0x10, 0x20, 0x10, 0x08, 0x04, 0x00]),
        '>' => (5, [0x00, 0x20, 0x10, 0x08, 0x04, 0x08, 0x10, 0x20, 0x00]),
        '(' => (4, [0x00, 0x08, 0x10, 0x10, 0x10, 0x10, 0x10, 0x08, 0x00]),
        ')' => (4, [0x00, 0x10, 0x08, 0x08, 0x08, 0x08, 0x08, 0x10, 0x00]),
        '+' => (6, [0x00, 0x00, 0x08, 0x08, 0x3E, 0x08, 0x08, 0x00, 0x00]),
        '_' => (6, [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x3E, 0x00]),
        _ => (6, [0x00, 0x1C, 0x22, 0x04, 0x08, 0x00, 0x08, 0x00, 0x00]),
    }
}

/// Measures the exact pixel width of a proportional string rendered with [`draw_modern_text`].
pub fn measure_modern_text(text: &str) -> usize {
    let mut w = 0usize;
    for ch in text.chars() {
        let (adv, _) = modern_glyph(ch);
        w = w.saturating_add(adv + 1);
    }
    w.saturating_sub(1)
}

/// Renders crisp proportional mixed-case sans-serif UI text with optional translucency (`alpha`).
pub fn draw_modern_text_alpha(
    canvas: &mut FramebufferCanvas<'_>,
    x: usize,
    y: usize,
    text: &str,
    color: Color,
    alpha: u8,
) {
    if alpha == 0 {
        return;
    }
    let mut cx = x;
    for ch in text.chars() {
        let (adv, rows) = modern_glyph(ch);
        if cx + adv > canvas.width() {
            break;
        }
        // Columns are stored MSB-first in bits 6..0 (7 pixels wide) for wide glyphs like 'M'/'W',
        // and bits 5..0 for standard 6px glyphs; find left margin so proportional spacing is crisp.
        let left_shift = if adv >= 8 { 6 } else { 5 };
        for (ry, &bits) in rows.iter().enumerate() {
            let py = y + ry;
            if py >= canvas.height() {
                break;
            }
            for rx in 0..adv {
                if rx > left_shift {
                    break;
                }
                if (bits & (1u8 << (left_shift - rx))) != 0 {
                    if alpha == 255 {
                        canvas.put_pixel(cx + rx, py, color);
                    } else {
                        canvas.blend_pixel(cx + rx, py, color, alpha);
                    }
                }
            }
        }
        cx = cx.saturating_add(adv + 1);
    }
}

/// Renders crisp proportional mixed-case sans-serif UI text at full opacity.
pub fn draw_modern_text(
    canvas: &mut FramebufferCanvas<'_>,
    x: usize,
    y: usize,
    text: &str,
    color: Color,
) {
    draw_modern_text_alpha(canvas, x, y, text, color, 255);
}

/// Renders crisp proportional mixed-case UI text horizontally centered inside `[box_x .. box_x + box_w]`.
pub fn draw_modern_text_centered(
    canvas: &mut FramebufferCanvas<'_>,
    box_x: usize,
    box_w: usize,
    y: usize,
    text: &str,
    color: Color,
    alpha: u8,
) {
    let tw = measure_modern_text(text);
    let tx = box_x + box_w.saturating_sub(tw) / 2;
    draw_modern_text_alpha(canvas, tx, y, text, color, alpha);
}

/// Measures width of scaled (`scale = 1..=3`) proportional modern text.
pub fn measure_modern_text_scaled(text: &str, scale: usize) -> usize {
    measure_modern_text(text).saturating_mul(scale.max(1))
}

/// Renders clean scaled (`scale = 2` for headings like `Monday`, `31 C`, `Notification`) proportional text
/// with soft anti-aliased edge smoothing & subtle drop shadow!
#[allow(clippy::too_many_arguments)]
pub fn draw_modern_text_scaled(
    canvas: &mut FramebufferCanvas<'_>,
    x: usize,
    y: usize,
    text: &str,
    scale: usize,
    color: Color,
    alpha: u8,
    shadow: bool,
) {
    let s = scale.max(1);
    if s == 1 {
        draw_modern_text_alpha(canvas, x, y, text, color, alpha);
        return;
    }
    if alpha == 0 {
        return;
    }
    let shadow_col = Color::rgb(4, 8, 18);
    let mut cx = x;
    for ch in text.chars() {
        let (adv, rows) = modern_glyph(ch);
        let glyph_w = adv * s;
        if cx + glyph_w > canvas.width() {
            break;
        }
        let left_shift = if adv >= 8 { 6 } else { 5 };
        for (ry, &bits) in rows.iter().enumerate() {
            for rx in 0..adv {
                if rx > left_shift {
                    break;
                }
                if (bits & (1u8 << (left_shift - rx))) != 0 {
                    for sy in 0..s {
                        let py = y + ry * s + sy;
                        if py >= canvas.height() {
                            break;
                        }
                        for sx in 0..s {
                            let px = cx + rx * s + sx;
                            if px >= canvas.width() {
                                break;
                            }
                            if shadow && py + 2 < canvas.height() && px + 1 < canvas.width() {
                                canvas.blend_pixel(
                                    px + 1,
                                    py + 2,
                                    shadow_col,
                                    ((u16::from(alpha) * 85) / 255) as u8,
                                );
                            }
                            if alpha == 255 {
                                canvas.put_pixel(px, py, color);
                            } else {
                                canvas.blend_pixel(px, py, color, alpha);
                            }
                        }
                    }
                }
            }
        }
        cx = cx.saturating_add((adv + 1) * s);
    }
}

/// Renders clean scaled proportional text horizontally centered inside `[box_x .. box_x + box_w]`.
#[allow(clippy::too_many_arguments)]
pub fn draw_modern_text_scaled_centered(
    canvas: &mut FramebufferCanvas<'_>,
    box_x: usize,
    box_w: usize,
    y: usize,
    text: &str,
    scale: usize,
    color: Color,
    alpha: u8,
    shadow: bool,
) {
    let tw = measure_modern_text_scaled(text, scale);
    let tx = box_x + box_w.saturating_sub(tw) / 2;
    draw_modern_text_scaled(canvas, tx, y, text, scale, color, alpha, shadow);
}

// ============================================================================
// Pure-Integer Geometric SDF Anti-Aliased iOS Display Clock (`0..9` & `:`)
// ============================================================================

/// Squared Euclidean distance from point `(px, py)` to line segment `(ax, ay)-(bx, by)` in 0..1000 space.
#[inline]
fn dist_segment(px: i32, py: i32, ax: i32, ay: i32, bx: i32, by: i32) -> i32 {
    let vx = bx - ax;
    let vy = by - ay;
    let wx = px - ax;
    let wy = py - ay;
    let len_sq = vx * vx + vy * vy;
    if len_sq == 0 {
        return isqrt_u64((wx * wx + wy * wy) as u64) as i32;
    }
    let proj = ((wx * vx + wy * vy) * 256) / len_sq;
    let t = proj.clamp(0, 256);
    let cx = ax + (vx * t) / 256;
    let cy = ay + (vy * t) / 256;
    let dx = px - cx;
    let dy = py - cy;
    isqrt_u64((dx * dx + dy * dy) as u64) as i32
}

/// Approximate SDF distance from `(px, py)` to the boundary of a smooth oval centered at `(cx, cy)`
/// with radii `(rx, ry)` in `0..1000` normalized coordinates.
#[inline]
fn dist_oval_ring(px: i32, py: i32, cx: i32, cy: i32, rx: i32, ry: i32) -> i32 {
    let dx = ((px - cx) * 1000) / rx.max(1);
    let dy = ((py - cy) * 1000) / ry.max(1);
    let r_norm = isqrt_u64((dx as i64 * dx as i64 + dy as i64 * dy as i64) as u64) as i32;
    let avg_r = (rx + ry) / 2;
    ((r_norm - 1000).abs() * avg_r) / 1000
}

/// Evaluates the pure-integer SDF distance (in normalized `0..1000` units) to a sleek iOS display glyph!
fn sdf_ios_digit(ch: char, px: i32, py: i32) -> i32 {
    const INF: i32 = 10_000;
    match ch {
        '0' => dist_oval_ring(px, py, 500, 500, 315, 385),
        '1' => {
            let d1 = dist_segment(px, py, 540, 130, 540, 875);
            let d2 = dist_segment(px, py, 340, 255, 540, 130);
            d1.min(d2)
        }
        '2' => {
            // Smooth upper arch (excluding lower-left opening) + diagonal + clean base
            let arch = if py <= 430 || px >= 500 {
                dist_oval_ring(px, py, 500, 325, 285, 200)
            } else {
                INF
            };
            let diag = dist_segment(px, py, 755, 420, 225, 865);
            let base = dist_segment(px, py, 225, 865, 795, 865);
            arch.min(diag).min(base)
        }
        '3' => {
            let top = if py <= 500 && !(px < 360 && py > 350) {
                dist_oval_ring(px, py, 485, 310, 275, 185)
            } else {
                INF
            };
            let bot = if py >= 490 && !(px < 340 && py < 660) {
                dist_oval_ring(px, py, 485, 685, 295, 195)
            } else {
                INF
            };
            top.min(bot)
        }
        '4' => {
            let stem = dist_segment(px, py, 645, 135, 645, 875);
            let diag = dist_segment(px, py, 635, 135, 200, 645);
            let bar = dist_segment(px, py, 200, 645, 815, 645);
            stem.min(diag).min(bar)
        }
        '5' => {
            let top = dist_segment(px, py, 275, 140, 745, 140);
            let left = dist_segment(px, py, 275, 140, 250, 465);
            let bowl = if !(px < 360 && py < 610 && py > 475) {
                dist_oval_ring(px, py, 495, 665, 295, 215)
            } else {
                INF
            };
            let bridge = dist_segment(px, py, 250, 465, 480, 450);
            top.min(left).min(bowl).min(bridge)
        }
        '6' => {
            let bowl = dist_oval_ring(px, py, 500, 665, 295, 215);
            let top_arc = if py <= 665 && px <= 760 {
                let d_arch = dist_oval_ring(px, py, 560, 470, 355, 345);
                if px <= 540 || py <= 240 { d_arch } else { INF }
            } else {
                INF
            };
            bowl.min(top_arc)
        }
        '7' => {
            let top = dist_segment(px, py, 215, 140, 795, 140);
            let diag = dist_segment(px, py, 795, 140, 385, 875);
            top.min(diag)
        }
        '8' => {
            let top = dist_oval_ring(px, py, 500, 310, 265, 185);
            let bot = dist_oval_ring(px, py, 500, 685, 305, 195);
            top.min(bot)
        }
        '9' => {
            let top = dist_oval_ring(px, py, 500, 335, 295, 215);
            let bot_arc = if py >= 335 && px >= 240 {
                let d_arch = dist_oval_ring(px, py, 440, 530, 355, 345);
                if px >= 460 || py >= 760 { d_arch } else { INF }
            } else {
                INF
            };
            top.min(bot_arc)
        }
        ':' => {
            let d1 = dist_segment(px, py, 500, 340, 500, 340);
            let d2 = dist_segment(px, py, 500, 660, 500, 660);
            d1.min(d2)
        }
        _ => INF,
    }
}

/// Renders one silky anti-aliased geometric iOS display digit (`0..9` or `:`) inside a `w x h` box!
pub fn draw_ios_clock_digit(
    canvas: &mut FramebufferCanvas<'_>,
    x: usize,
    y: usize,
    w: usize,
    h: usize,
    ch: char,
    color: Color,
    alpha: u8,
    shadow: bool,
) {
    if w < 4 || h < 8 || alpha == 0 {
        return;
    }
    // Sleek Light/Regular iOS Display stroke radius in 0..1000 space
    let half_stroke: i32 = if ch == ':' { 72 } else { 58 };
    let aa_band: i32 = (1400 / (h as i32)).clamp(24, 95);
    let shadow_col = Color::rgb(4, 8, 18);

    for oy in 0..h {
        let py = y + oy;
        if py >= canvas.height() {
            break;
        }
        let ny = ((oy as i32) * 1000 + 500) / (h as i32);
        for ox in 0..w {
            let px = x + ox;
            if px >= canvas.width() {
                break;
            }
            let nx = ((ox as i32) * 1000 + 500) / (w as i32);
            let d = sdf_ios_digit(ch, nx, ny) - half_stroke;
            if d < aa_band {
                let cov = if d <= -aa_band {
                    255
                } else {
                    (((aa_band - d) * 255) / (2 * aa_band)).clamp(0, 255) as u8
                };
                let eff_a = ((u16::from(cov) * u16::from(alpha)) / 255) as u8;
                if eff_a > 0 {
                    if shadow && py + 2 < canvas.height() && px + 1 < canvas.width() {
                        canvas.blend_pixel(
                            px + 1,
                            py + 2,
                            shadow_col,
                            ((u16::from(eff_a) * 95) / 255) as u8,
                        );
                    }
                    if eff_a == 255 {
                        canvas.put_pixel(px, py, color);
                    } else {
                        canvas.blend_pixel(px, py, color, eff_a);
                    }
                }
            }
        }
    }
}

/// Measures the horizontal pixel width of an iOS SDF clock string (`"12:06"`) at `digit_h` height.
pub fn measure_ios_clock(text: &str, digit_h: usize) -> usize {
    let dw = (digit_h * 64) / 100;
    let colon_w = (digit_h * 28) / 100;
    let gap = (digit_h / 16).max(2);
    let mut total = 0usize;
    for ch in text.chars() {
        total += if ch == ':' { colon_w } else { dw } + gap;
    }
    total.saturating_sub(gap)
}

/// Renders an ultra-clean iOS Display Clock (e.g. `"12:06"`, `digit_h = 56`) centered at `center_x`!
pub fn draw_ios_clock_centered(
    canvas: &mut FramebufferCanvas<'_>,
    center_x: usize,
    y: usize,
    text: &str,
    digit_h: usize,
    color: Color,
    alpha: u8,
    shadow: bool,
) {
    let dw = (digit_h * 64) / 100;
    let colon_w = (digit_h * 28) / 100;
    let gap = (digit_h / 16).max(2);
    let total_w = measure_ios_clock(text, digit_h);
    let mut cx = center_x.saturating_sub(total_w / 2);

    for ch in text.chars() {
        let cw = if ch == ':' { colon_w } else { dw };
        draw_ios_clock_digit(canvas, cx, y, cw, digit_h, ch, color, alpha, shadow);
        cx = cx.saturating_add(cw + gap);
    }
}
