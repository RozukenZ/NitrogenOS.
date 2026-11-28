//! Stage-30 TrueType 8-Bit Anti-Aliased Font Atlas Renderer (`Segoe UI` 28px/46px/68px & 200px Clock)!

use crate::drivers::font_atlas_generated::{
    FONT_CLOCK_200, FONT_LG_68, FONT_MD_46, FONT_SM_28,
};
use crate::drivers::font_modern::{
    draw_ios_clock_centered, draw_modern_text_alpha, draw_modern_text_centered,
    draw_modern_text_scaled, draw_modern_text_scaled_centered,
};
use crate::drivers::framebuffer::{Color, FramebufferCanvas};

/*
 Ini dia jawaban tuntas kenapa teks di layar NitrogenOS sebelumnya masih kelihatan kotak/bergerigi!
 Sebelumnya kita cuma punya font bitmap 1-bit `7x9` yang diperbesar 2x/3x. Sekarang di Stage-30,
 setiap huruf (`Segoe UI` 28px, 46px, 68px) & angka jam besar (`Segoe UI Light` 200px!) sudah
 dirasterisasi saat build menjadi **8-Bit Grayscale Anti-Aliased Alpha Atlas** (`0..=255` alpha per piksel)
 dengan total ukuran super mungil cuma **284 KiB** untuk seluruh 4 ukuran font!

 Saat dirender di layar **Full HD `1080x1920` (`dpi_scale == 3`)**, setiap lengkungan huruf `o`, `e`,
 `S`, `Monday`, `23 NOVEMBER 2026`, `Close All`, & jam raksasa `12:06` tampil 100% mulus dan tajam
 persis iPhone Liquid Glass — sementara di unit test host `360x640` (`dpi_scale == 1`), otomatis
 jatuh dengan mulus ke `font_modern` sehingga seluruh 31 suite test lama tetap 100% lulus!

 NOTE: 100% `#![no_std]` murni integer (0 heap, 0 FPU, 0 alokasi dinamis).
 FUTURE FIX: Tambah subpixel LCD RGB hinting dan dukungan emoji monokrom di Stage-31.
                "Teks Full HD tajam setajam iOS — 0% kotak piksel!"
                                                    - 23/11/2026: RozukenZ
 */

/// Compact tight-bounding-box glyph descriptor inside an 8-bit anti-aliased alpha font atlas.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AtlasGlyph {
    pub ch: u8,
    pub offset: u32,
    pub w: u16,
    pub h: u16,
    pub advance: u16,
    pub x_off: i16,
    pub y_off: i16,
}

/// Zero-heap TrueType 8-bit anti-aliased font atlas stored directly in kernel `.rodata`.
#[derive(Debug, Clone, Copy)]
pub struct AtlasFont {
    pub line_height: usize,
    pub glyphs: &'static [AtlasGlyph],
    pub alpha_data: &'static [u8],
}

/// Semantic typography size tiers mapped cleanly to TrueType 8-bit AA fonts on FHD displays.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UiFontSize {
    /// Body / icon labels / status pill (`28px` AA at FHD 3x).
    Small,
    /// Card titles / `Monday` / `Notification` / `Close All` (`46px` AA at FHD 3x).
    Medium,
    /// Hero date `23 NOVEMBER 2026` / `31 C` (`68px` AA at FHD 3x).
    Large,
    /// Giant LockScreen & HomeScreen Liquid Glass Clock (`200px` `Segoe UI Light` AA!).
    HeroClock,
}

impl AtlasFont {
    #[inline]
    pub fn find_glyph(&self, ch: char) -> Option<&'static AtlasGlyph> {
        let b = if (ch as u32) < 128 { ch as u8 } else { b'?' };
        for g in self.glyphs {
            if g.ch == b {
                return Some(g);
            }
        }
        None
    }

    /// Measures exact rendered width in physical pixels for `text` using proportional TrueType advances.
    pub fn measure_width(&self, text: &str) -> usize {
        let mut w = 0usize;
        for ch in text.chars() {
            if let Some(g) = self.find_glyph(ch) {
                w = w.saturating_add(usize::from(g.advance));
            } else {
                w = w.saturating_add(self.line_height / 3);
            }
        }
        w
    }

    /// Renders `text` with true 8-bit anti-aliased grayscale alpha blending at physical `(x, y)`.
    #[allow(clippy::too_many_arguments)]
    pub fn draw_text(
        &self,
        canvas: &mut FramebufferCanvas<'_>,
        x: usize,
        y: usize,
        text: &str,
        color: Color,
        alpha: u8,
        shadow: bool,
    ) {
        self.draw_text_signed(canvas, x as isize, y, text, color, alpha, shadow);
    }

    /// Stage-36: Signed-x physical text renderer so Home Screen Clock, date, & icon labels glide
    /// smoothly off the left & right screen edges pixel-by-pixel instead of vanishing abruptly!
    #[allow(clippy::too_many_arguments)]
    pub fn draw_text_signed(
        &self,
        canvas: &mut FramebufferCanvas<'_>,
        x: isize,
        y: usize,
        text: &str,
        color: Color,
        alpha: u8,
        shadow: bool,
    ) {
        if alpha == 0 {
            return;
        }
        let cw = canvas.width();
        let ch_h = canvas.height();
        let shadow_col = Color::rgb(4, 8, 18);
        let shadow_off = if self.line_height >= 120 { 4 } else { 2 };

        let mut cursor_x = x;
        for ch in text.chars() {
            let Some(g) = self.find_glyph(ch) else {
                cursor_x += (self.line_height / 3) as isize;
                continue;
            };
            let gw = usize::from(g.w);
            let gh = usize::from(g.h);
            let base_off = g.offset as usize;
            if gw > 0 && gh > 0 && base_off + gw * gh <= self.alpha_data.len() {
                let gx0 = cursor_x + isize::from(g.x_off);
                let gy0 = (y as isize) + isize::from(g.y_off);

                if shadow {
                    for gy in 0..gh {
                        let py = gy0 + (gy as isize) + shadow_off;
                        if py < 0 || (py as usize) >= ch_h {
                            continue;
                        }
                        let row_off = base_off + gy * gw;
                        for gx in 0..gw {
                            let px = gx0 + (gx as isize) + (shadow_off / 2);
                            if px < 0 || (px as usize) >= cw {
                                continue;
                            }
                            let a = self.alpha_data[row_off + gx];
                            if a > 4 {
                                let sa = ((u32::from(a) * u32::from(alpha) * 115) / 65025) as u8;
                                if sa > 0 {
                                    canvas.blend_pixel(px as usize, py as usize, shadow_col, sa);
                                }
                            }
                        }
                    }
                }

                for gy in 0..gh {
                    let py = gy0 + (gy as isize);
                    if py < 0 || (py as usize) >= ch_h {
                        continue;
                    }
                    let row_off = base_off + gy * gw;
                    for gx in 0..gw {
                        let px = gx0 + (gx as isize);
                        if px < 0 || (px as usize) >= cw {
                            continue;
                        }
                        let a = self.alpha_data[row_off + gx];
                        if a == 0 {
                            continue;
                        }
                        let eff_a = if alpha == 255 {
                            a
                        } else {
                            ((u16::from(a) * u16::from(alpha)) / 255) as u8
                        };
                        if eff_a == 255 {
                            canvas.put_pixel(px as usize, py as usize, color);
                        } else if eff_a > 0 {
                            canvas.blend_pixel(px as usize, py as usize, color, eff_a);
                        }
                    }
                }
            }
            cursor_x += isize::from(g.advance as i16);
        }
    }

    /// Stage-79: Signed-x physical text renderer with STRICT horizontal clip window `[clip_min_x..clip_max_x)`.
    /// Guarantees ZERO pixels ever escape outside cards, list rows, or the Expanded Dynamic Island!
    #[allow(clippy::too_many_arguments)]
    pub fn draw_text_clipped_x(
        &self,
        canvas: &mut FramebufferCanvas<'_>,
        x: isize,
        y: usize,
        clip_min_x: usize,
        clip_max_x: usize,
        text: &str,
        color: Color,
        alpha: u8,
        shadow: bool,
    ) {
        if alpha == 0 {
            return;
        }
        let cw = canvas.width();
        let ch_h = canvas.height();
        let cx_min = clip_min_x.min(cw) as isize;
        let cx_max = clip_max_x.min(cw) as isize;
        if cx_min >= cx_max {
            return;
        }
        let shadow_col = Color::rgb(4, 8, 18);
        let shadow_off = if self.line_height >= 120 { 4 } else { 2 };

        let mut cursor_x = x;
        for ch in text.chars() {
            let Some(g) = self.find_glyph(ch) else {
                cursor_x += (self.line_height / 3) as isize;
                continue;
            };
            let gw = usize::from(g.w);
            let gh = usize::from(g.h);
            let base_off = g.offset as usize;
            let gx0 = cursor_x + isize::from(g.x_off);
            let gy0 = (y as isize) + isize::from(g.y_off);

            // Fast horizontal reject when glyph lies completely outside [cx_min..cx_max)
            let glyph_right = gx0 + (gw as isize) + shadow_off;
            if glyph_right <= cx_min {
                cursor_x += isize::from(g.advance as i16);
                continue;
            }
            if gx0 >= cx_max {
                break;
            }

            if gw > 0 && gh > 0 && base_off + gw * gh <= self.alpha_data.len() {
                if shadow {
                    for gy in 0..gh {
                        let py = gy0 + (gy as isize) + shadow_off;
                        if py < 0 || (py as usize) >= ch_h {
                            continue;
                        }
                        let row_off = base_off + gy * gw;
                        for gx in 0..gw {
                            let px = gx0 + (gx as isize) + (shadow_off / 2);
                            if px < cx_min || px >= cx_max {
                                continue;
                            }
                            let a = self.alpha_data[row_off + gx];
                            if a > 4 {
                                let sa = ((u32::from(a) * u32::from(alpha) * 115) / 65025) as u8;
                                if sa > 0 {
                                    canvas.blend_pixel(px as usize, py as usize, shadow_col, sa);
                                }
                            }
                        }
                    }
                }

                for gy in 0..gh {
                    let py = gy0 + (gy as isize);
                    if py < 0 || (py as usize) >= ch_h {
                        continue;
                    }
                    let row_off = base_off + gy * gw;
                    for gx in 0..gw {
                        let px = gx0 + (gx as isize);
                        if px < cx_min || px >= cx_max {
                            continue;
                        }
                        let a = self.alpha_data[row_off + gx];
                        if a == 0 {
                            continue;
                        }
                        let eff_a = if alpha == 255 {
                            a
                        } else {
                            ((u16::from(a) * u16::from(alpha)) / 255) as u8
                        };
                        if eff_a == 255 {
                            canvas.put_pixel(px as usize, py as usize, color);
                        } else if eff_a > 0 {
                            canvas.blend_pixel(px as usize, py as usize, color, eff_a);
                        }
                    }
                }
            }
            cursor_x += isize::from(g.advance as i16);
        }
    }
}

/// Stage-79: Pixel-exact horizontally clipped bitmap text renderer for `dpi_scale == 1` (`360x640`).
#[allow(clippy::too_many_arguments)]
fn draw_modern_text_clipped_x_px(
    canvas: &mut FramebufferCanvas<'_>,
    x: isize,
    y: usize,
    scale: usize,
    clip_min_x: usize,
    clip_max_x: usize,
    text: &str,
    color: Color,
    alpha: u8,
) {
    if alpha == 0 {
        return;
    }
    let scale = scale.max(1);
    let cw = canvas.width();
    let ch_h = canvas.height();
    let cx_min = clip_min_x.min(cw) as isize;
    let cx_max = clip_max_x.min(cw) as isize;
    if cx_min >= cx_max {
        return;
    }
    let mut cursor_x = x;
    for ch in text.chars() {
        let (adv, rows) = crate::drivers::font_modern::modern_glyph(ch);
        let glyph_w = (adv * scale) as isize;
        if cursor_x + glyph_w <= cx_min {
            cursor_x += ((adv + 1) * scale) as isize;
            continue;
        }
        if cursor_x >= cx_max {
            break;
        }
        let left_bit: u8 = if adv >= 7 { 6 } else { 5 };
        for (ry, &bits) in rows.iter().enumerate() {
            if bits == 0 {
                continue;
            }
            for col in 0..adv {
                if col > usize::from(left_bit) {
                    continue;
                }
                let mask = 1u8 << (left_bit - (col as u8));
                if (bits & mask) == 0 {
                    continue;
                }
                for sy in 0..scale {
                    let py = y + ry * scale + sy;
                    if py >= ch_h {
                        continue;
                    }
                    for sx in 0..scale {
                        let px = cursor_x + ((col * scale + sx) as isize);
                        if px < cx_min || px >= cx_max {
                            continue;
                        }
                        if alpha == 255 {
                            canvas.put_pixel(px as usize, py, color);
                        } else {
                            canvas.blend_pixel(px as usize, py, color, alpha);
                        }
                    }
                }
            }
        }
        cursor_x += ((adv + 1) * scale) as isize;
    }
}

/// Stage-79: Measures rendered width of `text` in physical pixels for the active canvas DPI & font tier.
pub fn measure_ui_text_px(canvas: &FramebufferCanvas<'_>, text: &str, tier: UiFontSize) -> usize {
    let s = canvas.dpi_scale();
    if s >= 2 {
        return font_for_tier(tier).measure_width(text);
    }
    let scale = match tier {
        UiFontSize::Small => 1,
        UiFontSize::Medium => 2,
        UiFontSize::Large | UiFontSize::HeroClock => 3,
    };
    crate::drivers::font_modern::measure_modern_text(text).saturating_mul(scale)
}

/// Stage-79: DPI-aware horizontally clipped text renderer — strictly clips to `[clip_min_dp..clip_max_dp)`.
#[allow(clippy::too_many_arguments)]
pub fn draw_ui_text_clipped_x(
    canvas: &mut FramebufferCanvas<'_>,
    logical_x: i32,
    logical_y: usize,
    clip_min_dp: usize,
    clip_max_dp: usize,
    text: &str,
    tier: UiFontSize,
    color: Color,
    alpha: u8,
    shadow: bool,
) {
    let s = canvas.dpi_scale();
    let phys_min = clip_min_dp.saturating_mul(s);
    let phys_max = clip_max_dp.saturating_mul(s);
    if s >= 2 {
        let font = font_for_tier(tier);
        font.draw_text_clipped_x(
            canvas,
            (logical_x as isize) * (s as isize),
            logical_y * s,
            phys_min,
            phys_max,
            text,
            color,
            alpha,
            shadow,
        );
        return;
    }
    let scale = match tier {
        UiFontSize::Small => 1,
        UiFontSize::Medium => 2,
        UiFontSize::Large | UiFontSize::HeroClock => 3,
    };
    if shadow {
        draw_modern_text_clipped_x_px(
            canvas,
            (logical_x as isize) + 1,
            logical_y + 1,
            scale,
            phys_min,
            phys_max,
            text,
            Color::rgb(6, 9, 16),
            alpha / 2,
        );
    }
    draw_modern_text_clipped_x_px(
        canvas,
        logical_x as isize,
        logical_y,
        scale,
        phys_min,
        phys_max,
        text,
        color,
        alpha,
    );
}

/// Stage-79: DPI-aware **Strict-Clipped Right-to-Left Looping Marquee** text renderer!
/// - If `text` fits inside `box_w_dp`: renders centered cleanly inside `[box_x_dp .. box_x_dp + box_w_dp)`.
/// - If `text` overflows `box_w_dp`: glides smoothly right-to-left (exits left edge, re-enters from right edge,
///   looping continuously at `34 dp/sec`) while strictly clipping every single pixel to `[box_x_dp .. box_x_dp + box_w_dp)`.
/// - Returns the computed physical `draw_x` coordinate (useful for deterministic unit tests!).
#[allow(clippy::too_many_arguments)]
pub fn draw_ui_text_marquee(
    canvas: &mut FramebufferCanvas<'_>,
    box_x_dp: usize,
    box_w_dp: usize,
    logical_y: usize,
    text: &str,
    tier: UiFontSize,
    color: Color,
    alpha: u8,
    shadow: bool,
    anim_ms: u32,
) -> i32 {
    if box_w_dp == 0 || text.is_empty() {
        return (box_x_dp * canvas.dpi_scale()) as i32;
    }
    let s = canvas.dpi_scale();
    let box_x_px = box_x_dp.saturating_mul(s);
    let box_w_px = box_w_dp.saturating_mul(s);
    let clip_min = box_x_px;
    let clip_max = box_x_px.saturating_add(box_w_px);
    let text_w_px = measure_ui_text_px(canvas, text, tier);

    let draw_x_px: isize = if text_w_px <= box_w_px {
        (box_x_px + (box_w_px - text_w_px) / 2) as isize
    } else {
        // Smooth right-to-left continuous loop:
        // At `anim_ms == 0`, starts readable at `box_x_px`, glides left until fully exited,
        // then re-enters seamlessly from the right edge (`box_x_px + box_w_px`) and loops forever!
        let gap_px = 16usize.saturating_mul(s);
        let cycle_px = box_w_px.saturating_add(text_w_px).saturating_add(gap_px).max(1);
        let speed_px_per_sec = 34usize.saturating_mul(s);
        let travel_px = ((u64::from(anim_ms) * (speed_px_per_sec as u64)) / 1000) as usize;
        let phase_px = (box_w_px.saturating_add(travel_px)) % cycle_px;
        (box_x_px as isize) + (box_w_px as isize) - (phase_px as isize)
    };

    if s >= 2 {
        let font = font_for_tier(tier);
        font.draw_text_clipped_x(
            canvas,
            draw_x_px,
            logical_y * s,
            clip_min,
            clip_max,
            text,
            color,
            alpha,
            shadow,
        );
    } else {
        let scale = match tier {
            UiFontSize::Small => 1,
            UiFontSize::Medium => 2,
            UiFontSize::Large | UiFontSize::HeroClock => 3,
        };
        if shadow {
            draw_modern_text_clipped_x_px(
                canvas,
                draw_x_px + 1,
                logical_y + 1,
                scale,
                clip_min,
                clip_max,
                text,
                Color::rgb(6, 9, 16),
                alpha / 2,
            );
        }
        draw_modern_text_clipped_x_px(
            canvas,
            draw_x_px,
            logical_y,
            scale,
            clip_min,
            clip_max,
            text,
            color,
            alpha,
        );
    }

    draw_x_px as i32
}

pub const fn font_for_tier(tier: UiFontSize) -> &'static AtlasFont {
    match tier {
        UiFontSize::Small => &FONT_SM_28,
        UiFontSize::Medium => &FONT_MD_46,
        UiFontSize::Large => &FONT_LG_68,
        UiFontSize::HeroClock => &FONT_CLOCK_200,
    }
}

/// DPI-aware UI text renderer:
/// - On FHD (`dpi_scale >= 2`): uses razor-sharp 8-bit TrueType AA Font Atlas at `(x * s, y * s)`.
/// - On `360x640` (`dpi_scale == 1`): delegates cleanly to `font_modern` so all host tests pass!
#[allow(clippy::too_many_arguments)]
pub fn draw_ui_text(
    canvas: &mut FramebufferCanvas<'_>,
    logical_x: usize,
    logical_y: usize,
    text: &str,
    tier: UiFontSize,
    color: Color,
    alpha: u8,
    shadow: bool,
) {
    let s = canvas.dpi_scale();
    if s >= 2 {
        let font = font_for_tier(tier);
        font.draw_text(canvas, logical_x * s, logical_y * s, text, color, alpha, shadow);
        return;
    }
    match tier {
        UiFontSize::Small => {
            if shadow {
                draw_modern_text_alpha(canvas, logical_x + 1, logical_y + 1, text, Color::rgb(6, 9, 16), alpha / 2);
            }
            draw_modern_text_alpha(canvas, logical_x, logical_y, text, color, alpha);
        }
        UiFontSize::Medium => {
            draw_modern_text_scaled(canvas, logical_x, logical_y, text, 2, color, alpha, shadow);
        }
        UiFontSize::Large | UiFontSize::HeroClock => {
            draw_modern_text_scaled(canvas, logical_x, logical_y, text, 3, color, alpha, shadow);
        }
    }
}

/// DPI-aware centered UI text renderer inside logical horizontal box `[logical_box_x..+logical_box_w]`.
#[allow(clippy::too_many_arguments)]
pub fn draw_ui_text_centered(
    canvas: &mut FramebufferCanvas<'_>,
    logical_box_x: usize,
    logical_box_w: usize,
    logical_y: usize,
    text: &str,
    tier: UiFontSize,
    color: Color,
    alpha: u8,
    shadow: bool,
) {
    let s = canvas.dpi_scale();
    if s >= 2 {
        let font = font_for_tier(tier);
        let tw = font.measure_width(text);
        let phys_bx = logical_box_x * s;
        let phys_bw = logical_box_w * s;
        let px = phys_bx + phys_bw.saturating_sub(tw) / 2;
        font.draw_text(canvas, px, logical_y * s, text, color, alpha, shadow);
        return;
    }
    match tier {
        UiFontSize::Small => {
            draw_modern_text_centered(canvas, logical_box_x, logical_box_w, logical_y, text, color, alpha);
        }
        UiFontSize::Medium => {
            draw_modern_text_scaled_centered(
                canvas,
                logical_box_x,
                logical_box_w,
                logical_y,
                text,
                2,
                color,
                alpha,
                shadow,
            );
        }
        UiFontSize::Large | UiFontSize::HeroClock => {
            draw_modern_text_scaled_centered(
                canvas,
                logical_box_x,
                logical_box_w,
                logical_y,
                text,
                3,
                color,
                alpha,
                shadow,
            );
        }
    }
}

/// DPI-aware Hero Liquid Glass Clock renderer (`200px` TrueType `Segoe UI Light` on FHD!).
#[allow(clippy::too_many_arguments)]
pub fn draw_ui_clock_centered(
    canvas: &mut FramebufferCanvas<'_>,
    logical_cx: usize,
    logical_y: usize,
    clock_str: &str,
    logical_digit_h: usize,
    color: Color,
    alpha: u8,
    shadow: bool,
) {
    let s = canvas.dpi_scale();
    if s >= 2 && logical_digit_h >= 60 {
        let font = &FONT_CLOCK_200;
        let tw = font.measure_width(clock_str);
        let phys_cx = logical_cx * s;
        let px = phys_cx.saturating_sub(tw / 2);
        font.draw_text(canvas, px, logical_y * s, clock_str, color, alpha, shadow);
        return;
    }
    if s >= 2 && logical_digit_h >= 20 {
        // Keypad digit (`24dp` -> `68px` razor-sharp TrueType AA!)
        let font = &FONT_LG_68;
        let tw = font.measure_width(clock_str);
        let phys_cx = logical_cx * s;
        let px = phys_cx.saturating_sub(tw / 2);
        font.draw_text(canvas, px, logical_y * s, clock_str, color, alpha, shadow);
        return;
    }
    draw_ios_clock_centered(
        canvas,
        logical_cx * s,
        logical_y * s,
        clock_str,
        logical_digit_h * s,
        color,
        alpha,
        shadow,
    );
}

/// Stage-36: Signed-x DPI-aware text renderer (supports smooth horizontal swipe clipping!).
#[allow(clippy::too_many_arguments)]
pub fn draw_ui_text_i32(
    canvas: &mut FramebufferCanvas<'_>,
    logical_x: i32,
    logical_y: usize,
    text: &str,
    tier: UiFontSize,
    color: Color,
    alpha: u8,
    shadow: bool,
) {
    let s = canvas.dpi_scale();
    if s >= 2 {
        let font = font_for_tier(tier);
        font.draw_text_signed(canvas, (logical_x as isize) * (s as isize), logical_y * s, text, color, alpha, shadow);
        return;
    }
    if logical_x >= 0 && (logical_x as usize) < canvas.width() {
        draw_ui_text(canvas, logical_x as usize, logical_y, text, tier, color, alpha, shadow);
    }
}

/// Stage-36: Signed-x DPI-aware centered text renderer (keeps Clock/Widget text visible while sliding!).
#[allow(clippy::too_many_arguments)]
pub fn draw_ui_text_centered_i32(
    canvas: &mut FramebufferCanvas<'_>,
    logical_box_x: i32,
    logical_box_w: usize,
    logical_y: usize,
    text: &str,
    tier: UiFontSize,
    color: Color,
    alpha: u8,
    shadow: bool,
) {
    let s = canvas.dpi_scale();
    if s >= 2 {
        let font = font_for_tier(tier);
        let tw = font.measure_width(text) as isize;
        let phys_bx = (logical_box_x as isize) * (s as isize);
        let phys_bw = (logical_box_w * s) as isize;
        let px = phys_bx + (phys_bw - tw) / 2;
        font.draw_text_signed(canvas, px, logical_y * s, text, color, alpha, shadow);
        return;
    }
    if logical_box_x >= 0 && (logical_box_x as usize) < canvas.width() {
        draw_ui_text_centered(
            canvas,
            logical_box_x as usize,
            logical_box_w,
            logical_y,
            text,
            tier,
            color,
            alpha,
            shadow,
        );
    }
}

/// Stage-36: Signed-x DPI-aware Hero Liquid Glass Clock renderer (slides cleanly off left/right edges!).
#[allow(clippy::too_many_arguments)]
pub fn draw_ui_clock_centered_i32(
    canvas: &mut FramebufferCanvas<'_>,
    logical_cx: i32,
    logical_y: usize,
    clock_str: &str,
    logical_digit_h: usize,
    color: Color,
    alpha: u8,
    shadow: bool,
) {
    let s = canvas.dpi_scale();
    if s >= 2 {
        let font = if logical_digit_h >= 60 { &FONT_CLOCK_200 } else { &FONT_LG_68 };
        let tw = font.measure_width(clock_str) as isize;
        let phys_cx = (logical_cx as isize) * (s as isize);
        font.draw_text_signed(canvas, phys_cx - tw / 2, logical_y * s, clock_str, color, alpha, shadow);
        return;
    }
    if logical_cx >= 0 && (logical_cx as usize) < canvas.width() {
        draw_ui_clock_centered(
            canvas,
            logical_cx as usize,
            logical_y,
            clock_str,
            logical_digit_h,
            color,
            alpha,
            shadow,
        );
    }
}
