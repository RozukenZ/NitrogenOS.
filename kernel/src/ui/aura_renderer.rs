//! Stage-54: Kernel EL1 **Aura UI** Display List Compositor Renderer!
//!
//! Executes compact `n7_abi::AuraDisplayList` frames submitted by native `.app` bundles (built
//! with **N7 Kit / Aura UI**) directly onto NitrogenOS's FHD `1080x1920` (`@3x` DPI)
//! `FramebufferCanvas` with real Live-Refracting Liquid Glass & TrueType 8-bit AA fonts!

use crate::drivers::font_atlas::{draw_ui_text, draw_ui_text_centered, UiFontSize};
use crate::drivers::framebuffer::{Color, FramebufferCanvas};
use n7_abi::{AuraCmdKind, AuraColor, AuraDisplayList, AuraFontSize, N7_KIT_ABI_VERSION};

#[inline]
const fn to_fb_color(c: AuraColor) -> Color {
    Color::rgb(c.r, c.g, c.b)
}

#[inline]
const fn to_ui_font(sz: AuraFontSize) -> UiFontSize {
    match sz {
        AuraFontSize::Small => UiFontSize::Small,
        AuraFontSize::Medium => UiFontSize::Medium,
        AuraFontSize::Large | AuraFontSize::Clock => UiFontSize::Large,
    }
}

/// Renders an entire `AuraDisplayList` submitted by an EL0 `.app` onto `canvas` (supports `360x640` & FHD `1080x1920`!).
/// Returns the number of commands executed (`0` if `abi_version` mismatches `N7_KIT_ABI_VERSION`).
pub fn render_aura_display_list(
    canvas: &mut FramebufferCanvas<'_>,
    dl: &AuraDisplayList,
) -> usize {
    if dl.abi_version != N7_KIT_ABI_VERSION {
        return 0;
    }
    let s = canvas.dpi_scale();
    let mut rendered = 0usize;

    for cmd in dl.as_slice() {
        let x = usize::from(cmd.x);
        let y = usize::from(cmd.y);
        let w = usize::from(cmd.w);
        let h = usize::from(cmd.h);
        let r = usize::from(cmd.radius);
        let col = to_fb_color(cmd.color);
        let sec = to_fb_color(cmd.secondary);

        match cmd.kind {
            AuraCmdKind::Clear => {
                canvas.clear(col);
            }
            AuraCmdKind::FillRoundedRect => {
                if cmd.color.a >= 250 {
                    canvas.fill_rounded_rect(x * s, y * s, w * s, h * s, r * s, col);
                } else {
                    canvas.fill_rounded_rect_alpha(
                        x * s,
                        y * s,
                        w * s,
                        h * s,
                        r * s,
                        col,
                        cmd.color.a,
                    );
                }
            }
            AuraCmdKind::GlassCard => {
                canvas.draw_glass_panel(
                    x * s,
                    y * s,
                    w * s,
                    h * s,
                    r * s,
                    col,
                    cmd.color.a,
                    1,
                );
            }
            AuraCmdKind::Text => {
                let text = cmd.text_str();
                if !text.is_empty() {
                    draw_ui_text(canvas, x, y, text, to_ui_font(cmd.font_size), col, cmd.color.a, false);
                }
            }
            AuraCmdKind::TextCentered => {
                let text = cmd.text_str();
                if !text.is_empty() {
                    draw_ui_text_centered(
                        canvas,
                        x,
                        w,
                        y,
                        text,
                        to_ui_font(cmd.font_size),
                        col,
                        cmd.color.a,
                        false,
                    );
                }
            }
            AuraCmdKind::Button => {
                canvas.fill_rounded_rect(x * s, y * s, w * s, h * s, r * s, col);
                canvas.stroke_rounded_rect_glass(x * s, y * s, w * s, h * s, r * s, 32, 72);
                let text = cmd.text_str();
                if !text.is_empty() {
                    let ty = y + h.saturating_sub(14) / 2;
                    draw_ui_text_centered(
                        canvas,
                        x,
                        w,
                        ty,
                        text,
                        to_ui_font(cmd.font_size),
                        sec,
                        255,
                        false,
                    );
                }
            }
            AuraCmdKind::ProgressBar => {
                canvas.fill_rounded_rect(x * s, y * s, w * s, h * s, r * s, sec);
                let fill_w = ((w * usize::from(cmd.value.min(1000))) / 1000).clamp(if cmd.value > 0 { 4 } else { 0 }, w);
                if fill_w > 0 {
                    canvas.fill_rounded_rect(x * s, y * s, fill_w * s, h * s, r * s, col);
                }
            }
            AuraCmdKind::BlitSurface => {
                // Hybrid `AuraSurface` placeholder frame until EL0 shared surface mapping binds live pixels
                canvas.fill_rounded_rect(x * s, y * s, w * s, h * s, 12 * s, Color::rgb(16, 20, 32));
                canvas.stroke_rounded_rect_glass(x * s, y * s, w * s, h * s, 12 * s, 40, 95);
            }
        }
        rendered += 1;
    }

    // Subtle iOS Home Indicator bar on bottom of every Aura UI app
    let cw = canvas.width();
    let ch = canvas.height();
    if cw >= 160 * s && ch >= 32 * s {
        let bar_w = 132 * s;
        let bar_x = (cw - bar_w) / 2;
        let pill = if dl.dark_mode != 0 {
            Color::rgb(226, 232, 240)
        } else {
            Color::rgb(30, 34, 46)
        };
        canvas.fill_rounded_rect_alpha(bar_x, ch - 10 * s, bar_w, 4 * s, 2 * s, pill, 210);
    }
    rendered
}
