//! Stage-70 **Nitrogen Aura 2.0** — Pure `#![no_std]` Geometric Vector Icons!
//!
//! Replaces all legacy retro ASCII text badges (`"CALC"`, `"WEB"`, `"TIME"`, `"SUN"`, `"N-DB"`, `".APP"`)
//! with razor-sharp anti-aliased geometric icons wrapped inside **iOS Crystal Liquid Glass** squircle
//! halos (`s = canvas.dpi_scale()`, signed-x clipped for butter-smooth horizontal Home swipes!).

use crate::drivers::framebuffer::{Color, FramebufferCanvas};
use crate::ui::ActiveApp;

/// Draws a sleek Crystal-Liquid-Glass wrapped geometric vector icon for any of the 6 Native N7 Kit
/// `.app` apps at logical `(x_dp, y_dp)` inside a `54×54 dp` crystal halo!
pub fn draw_n7_native_vector_icon_i32(
    canvas: &mut FramebufferCanvas<'_>,
    x_dp: i32,
    y_dp: usize,
    app: ActiveApp,
    pressed: bool,
) {
    let s = canvas.dpi_scale();
    let lw = canvas.width() / s;
    if x_dp + 58 <= 0 || x_dp >= lw as i32 {
        return;
    }

    // 1. Translucent Crystal Liquid Glass outer squircle wrapper (`54×54 dp`)
    let (hx_dp, hy_dp, hsz_dp) = if pressed {
        (x_dp + 2, y_dp + 2, 50usize)
    } else {
        (x_dp, y_dp, 54usize)
    };
    canvas.draw_crystal_icon_halo(
        hx_dp * (s as i32),
        hy_dp * s,
        hsz_dp * s,
        16 * s,
        pressed,
    );

    // Inner vibrant icon core (`42×42 dp` centered inside the crystal glass wrapper!)
    let ix_dp = hx_dp + 6;
    let iy_dp = hy_dp + 6;
    let isz_dp = hsz_dp.saturating_sub(12);
    if ix_dp < 0 || ix_dp + (isz_dp as i32) > lw as i32 {
        return;
    }
    let ix = (ix_dp as usize) * s;
    let iy = iy_dp * s;
    let isz = isz_dp * s;
    let irad = 11 * s;

    let white = Color::rgb(255, 255, 255);
    let glass_top = Color::rgb(255, 255, 255);

    match app {
        ActiveApp::Calculator => {
            // Coral-Obsidian Crystal Calculator with 4 sleek rounded operator buttons!
            canvas.fill_rounded_rect(ix, iy, isz, isz, irad, Color::rgb(34, 38, 52));
            canvas.fill_rounded_rect_alpha(ix + 2 * s, iy + 2 * s, isz - 4 * s, isz / 3, 8 * s, glass_top, 26);
            // Display glass bar at top
            canvas.fill_rounded_rect(ix + 6 * s, iy + 6 * s, isz - 12 * s, 9 * s, 4 * s, Color::rgb(18, 22, 32));
            canvas.fill_rounded_rect(ix + isz - 15 * s, iy + 9 * s, 7 * s, 3 * s, s, Color::rgb(125, 211, 252));
            // 2x2 operator gems (`+`, `-`, `x`, and radiant orange `=`!)
            let b = 12 * s;
            canvas.fill_rounded_rect(ix + 7 * s, iy + 18 * s, b, 9 * s, 4 * s, Color::rgb(78, 86, 108));
            canvas.fill_rounded_rect(ix + 22 * s, iy + 18 * s, b, 9 * s, 4 * s, Color::rgb(245, 130, 48));
            canvas.fill_rounded_rect(ix + 7 * s, iy + 29 * s, b, 8 * s, 4 * s, Color::rgb(78, 86, 108));
            canvas.fill_rounded_rect(ix + 22 * s, iy + 29 * s, b, 8 * s, 4 * s, Color::rgb(255, 159, 10));
            // Crisp white `+` & `=` micro glyphs
            canvas.fill_rect(ix + 12 * s, iy + 20 * s, 2 * s, 5 * s, white);
            canvas.fill_rect(ix + 10 * s, iy + 22 * s, 6 * s, 2 * s, white);
            canvas.fill_rect(ix + 25 * s, iy + 31 * s, 6 * s, s, white);
            canvas.fill_rect(ix + 25 * s, iy + 34 * s, 6 * s, s, white);
        }
        ActiveApp::Browser => {
            // Sapphire-Cyan iOS Compass / Globe Browser Icon
            canvas.fill_rounded_rect(ix, iy, isz, isz, irad, Color::rgb(14, 128, 232));
            canvas.fill_rounded_rect_alpha(ix + 2 * s, iy + 2 * s, isz - 4 * s, isz / 2, 9 * s, Color::rgb(125, 220, 255), 72);
            // Outer white compass dial ring
            let cx = ix + isz / 2;
            let cy = iy + isz / 2;
            let ring_d = 28 * s;
            canvas.fill_rounded_rect(cx - ring_d / 2, cy - ring_d / 2, ring_d, ring_d, ring_d / 2, white);
            let in_d = 22 * s;
            canvas.fill_rounded_rect(cx - in_d / 2, cy - in_d / 2, in_d, in_d, in_d / 2, Color::rgb(16, 148, 245));
            // Compass cardinal ticks + red-white diagonal needle
            canvas.fill_rect(cx - s, cy - 9 * s, 2 * s, 3 * s, white);
            canvas.fill_rect(cx - s, cy + 6 * s, 2 * s, 3 * s, white);
            canvas.fill_rect(cx - 9 * s, cy - s, 3 * s, 2 * s, white);
            canvas.fill_rect(cx + 6 * s, cy - s, 3 * s, 2 * s, white);
            // Diagonal compass pointer (crimson NE + pearl SW)
            for k in 0..(7 * s) {
                let off = k as isize;
                canvas.fill_rect((cx as isize + off - s as isize) as usize, (cy as isize - off - s as isize) as usize, 3 * s, 3 * s, Color::rgb(244, 63, 94));
                canvas.fill_rect((cx as isize - off - s as isize) as usize, (cy as isize + off - s as isize) as usize, 3 * s, 3 * s, white);
            }
            canvas.fill_rounded_rect(cx - 2 * s, cy - 2 * s, 4 * s, 4 * s, 2 * s, white);
        }
        ActiveApp::Clock => {
            // Obsidian-Glass Analog Watch Face with luminous hands & amber second pin
            canvas.fill_rounded_rect(ix, iy, isz, isz, irad, Color::rgb(20, 24, 36));
            let cx = ix + isz / 2;
            let cy = iy + isz / 2;
            let dial = 30 * s;
            canvas.fill_rounded_rect(cx - dial / 2, cy - dial / 2, dial, dial, dial / 2, Color::rgb(244, 248, 255));
            // 12 / 3 / 6 / 9 markers
            canvas.fill_rect(cx - s, cy - 12 * s, 2 * s, 3 * s, Color::rgb(30, 36, 52));
            canvas.fill_rect(cx - s, cy + 9 * s, 2 * s, 3 * s, Color::rgb(30, 36, 52));
            canvas.fill_rect(cx - 12 * s, cy - s, 3 * s, 2 * s, Color::rgb(30, 36, 52));
            canvas.fill_rect(cx + 9 * s, cy - s, 3 * s, 2 * s, Color::rgb(30, 36, 52));
            // Hour hand (10 o'clock) & Minute hand (2 o'clock)
            canvas.fill_rounded_rect(cx - 7 * s, cy - 6 * s, 8 * s, 2 * s, s, Color::rgb(24, 28, 40));
            canvas.fill_rounded_rect(cx, cy - 10 * s, 2 * s, 11 * s, s, Color::rgb(24, 28, 40));
            // Radiant orange center pin
            canvas.fill_rounded_rect(cx - 2 * s, cy - 2 * s, 5 * s, 5 * s, 2 * s, Color::rgb(249, 115, 22));
        }
        ActiveApp::Weather => {
            // Azure Sky Gradient + Golden Sun Orb + Soft White Layered Cloud
            canvas.fill_rounded_rect(ix, iy, isz, isz, irad, Color::rgb(37, 136, 246));
            canvas.fill_rounded_rect_alpha(ix + 2 * s, iy + 2 * s, isz - 4 * s, isz / 2, 9 * s, Color::rgb(147, 213, 255), 88);
            // Warm glowing sun disc (top-right)
            canvas.fill_rounded_rect(ix + 19 * s, iy + 7 * s, 15 * s, 15 * s, 7 * s, Color::rgb(253, 224, 71));
            canvas.fill_rounded_rect_alpha(ix + 16 * s, iy + 4 * s, 21 * s, 21 * s, 10 * s, Color::rgb(254, 240, 138), 64);
            // Soft fluffy layered cumulus cloud (bottom-left)
            canvas.fill_rounded_rect(ix + 11 * s, iy + 16 * s, 14 * s, 13 * s, 6 * s, white);
            canvas.fill_rounded_rect(ix + 20 * s, iy + 19 * s, 11 * s, 10 * s, 5 * s, white);
            canvas.fill_rounded_rect(ix + 7 * s, iy + 22 * s, 27 * s, 12 * s, 6 * s, Color::rgb(246, 250, 255));
        }
        ActiveApp::NotesPro => {
            // Emerald-Ivory Modern Notes Pad with crisp ruled lines & emerald header bar
            canvas.fill_rounded_rect(ix, iy, isz, isz, irad, Color::rgb(245, 249, 255));
            canvas.fill_rounded_rect(ix, iy, isz, 13 * s, irad, Color::rgb(16, 185, 129));
            canvas.fill_rect(ix, iy + 8 * s, isz, 5 * s, Color::rgb(16, 185, 129));
            // Subtle glossy highlight on emerald bar + clean ruled text lines
            canvas.fill_rounded_rect_alpha(ix + 4 * s, iy + 3 * s, isz - 8 * s, 3 * s, s, white, 72);
            canvas.fill_rounded_rect(ix + 7 * s, iy + 18 * s, isz - 14 * s, 3 * s, s, Color::rgb(148, 163, 184));
            canvas.fill_rounded_rect(ix + 7 * s, iy + 25 * s, isz - 18 * s, 3 * s, s, Color::rgb(186, 198, 216));
            canvas.fill_rounded_rect(ix + 7 * s, iy + 32 * s, isz - 22 * s, 3 * s, s, Color::rgb(16, 185, 129));
        }
        ActiveApp::Store => {
            // Stage-90: Emerald-Sapphire Crystal Liquid Glass Nitrogen Store Bag + Gem Star!
            canvas.fill_rounded_rect(ix, iy, isz, isz, irad, Color::rgb(14, 152, 128));
            canvas.fill_rounded_rect_alpha(ix + 2 * s, iy + 2 * s, isz - 4 * s, isz / 2, 9 * s, Color::rgb(110, 231, 183), 72);
            // Shopping bag handle arch
            canvas.fill_rounded_rect(ix + 14 * s, iy + 7 * s, 14 * s, 8 * s, 4 * s, white);
            canvas.fill_rounded_rect(ix + 17 * s, iy + 10 * s, 8 * s, 6 * s, 3 * s, Color::rgb(14, 152, 128));
            // Bag body
            canvas.fill_rounded_rect(ix + 9 * s, iy + 14 * s, 24 * s, 21 * s, 6 * s, white);
            // Inner Nitrogen emerald gem diamond
            canvas.fill_rounded_rect(ix + 16 * s, iy + 20 * s, 10 * s, 10 * s, 5 * s, Color::rgb(16, 185, 129));
            canvas.fill_rounded_rect(ix + 19 * s, iy + 23 * s, 4 * s, 4 * s, 2 * s, white);
        }
        ActiveApp::Chat => {
            // Stage-90: Indigo-Violet Crystal Liquid Glass Speech Bubble + Live Online Dot!
            canvas.fill_rounded_rect(ix, iy, isz, isz, irad, Color::rgb(88, 86, 214));
            canvas.fill_rounded_rect_alpha(ix + 2 * s, iy + 2 * s, isz - 4 * s, isz / 2, 9 * s, Color::rgb(196, 181, 253), 76);
            // Speech bubble body + tail
            canvas.fill_rounded_rect(ix + 8 * s, iy + 10 * s, 26 * s, 19 * s, 8 * s, white);
            canvas.fill_rounded_rect(ix + 10 * s, iy + 25 * s, 8 * s, 8 * s, 3 * s, white);
            // 3 crisp indigo typing dots inside bubble
            canvas.fill_rounded_rect(ix + 13 * s, iy + 18 * s, 4 * s, 4 * s, 2 * s, Color::rgb(88, 86, 214));
            canvas.fill_rounded_rect(ix + 19 * s, iy + 18 * s, 4 * s, 4 * s, 2 * s, Color::rgb(88, 86, 214));
            canvas.fill_rounded_rect(ix + 25 * s, iy + 18 * s, 4 * s, 4 * s, 2 * s, Color::rgb(88, 86, 214));
            // Live WebSocket online emerald badge
            canvas.fill_rounded_rect(ix + 29 * s, iy + 8 * s, 7 * s, 7 * s, 3 * s, Color::rgb(16, 185, 129));
        }
        _ => {
            // AppManager: Deep Violet-Indigo Crystal App Grid (2×2 glowing floating mini-app tiles!)
            canvas.fill_rounded_rect(ix, iy, isz, isz, irad, Color::rgb(109, 68, 238));
            canvas.fill_rounded_rect_alpha(ix + 2 * s, iy + 2 * s, isz - 4 * s, isz / 2, 9 * s, Color::rgb(196, 181, 253), 68);
            let c = 11 * s;
            canvas.fill_rounded_rect(ix + 8 * s, iy + 8 * s, c, c, 4 * s, white);
            canvas.fill_rounded_rect(ix + 23 * s, iy + 8 * s, c, c, 4 * s, Color::rgb(125, 211, 252));
            canvas.fill_rounded_rect(ix + 8 * s, iy + 23 * s, c, c, 4 * s, Color::rgb(110, 231, 183));
            canvas.fill_rounded_rect(ix + 23 * s, iy + 23 * s, c, c, 4 * s, Color::rgb(253, 224, 71));
        }
    }

    canvas.stroke_rounded_rect_glass(ix, iy, isz, isz, irad, 44, 118);
}

/// Draws a sleek anti-aliased magnifying glass icon centered at logical `(cx_dp, cy_dp)`.
pub fn draw_search_magnifier_i32(
    canvas: &mut FramebufferCanvas<'_>,
    cx_dp: i32,
    cy_dp: usize,
    color: Color,
) {
    let s = canvas.dpi_scale();
    let lw = canvas.width() / s;
    if cx_dp < 8 || cx_dp + 10 >= lw as i32 {
        return;
    }
    let cx = (cx_dp as usize) * s;
    let cy = cy_dp * s;
    let r_out = (5 * s) as isize;
    let r_in = (3 * s) as isize;
    let ro2 = r_out * r_out;
    let ri2 = r_in * r_in;
    for dy in -r_out..=r_out {
        for dx in -r_out..=r_out {
            let d2 = dx * dx + dy * dy;
            if d2 <= ro2 && d2 >= ri2 {
                canvas.blend_pixel(
                    (cx as isize + dx) as usize,
                    (cy as isize + dy) as usize,
                    color,
                    240,
                );
            }
        }
    }
    // Crisp 45-degree handle toward bottom-right
    for k in (3 * s)..=(7 * s) {
        let px = cx + k;
        let py = cy + k;
        canvas.fill_rect(px, py, (2 * s).max(1), (2 * s).max(1), color);
    }
}

/// Draws a sleek circular `×` clear button inside the Crystal Search Bar.
pub fn draw_clear_pill_x(
    canvas: &mut FramebufferCanvas<'_>,
    cx_dp: usize,
    cy_dp: usize,
    fg: Color,
) {
    let s = canvas.dpi_scale();
    let cx = cx_dp * s;
    let cy = cy_dp * s;
    canvas.fill_rounded_rect_alpha(cx.saturating_sub(9 * s), cy.saturating_sub(9 * s), 18 * s, 18 * s, 9 * s, Color::rgb(255, 255, 255), 54);
    for k in 0..(7 * s) {
        let off = k as isize - (3 * s) as isize;
        canvas.fill_rect((cx as isize + off) as usize, (cy as isize + off) as usize, (2 * s).max(1), (2 * s).max(1), fg);
        canvas.fill_rect((cx as isize + off) as usize, (cy as isize - off) as usize, (2 * s).max(1), (2 * s).max(1), fg);
    }
}
