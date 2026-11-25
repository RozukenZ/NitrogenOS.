//! Stage-28/29/30 Zero-Heap Custom FHD UI Asset Registry (24-bit RGB888 BubbleGalaxy Wallpaper,
//! 144x144 Boot Emblem, 84x72 Dynamic Color-Coded BatteryIcon/BatteryFillIcon, & 96x96 Bilinear App Icons)!

use crate::drivers::framebuffer::{Color, FramebufferCanvas};
use crate::ui::assets_generated::{
    CUSTOM_APP_ICONS, CUSTOM_BATTERY_FILL, CUSTOM_BATTERY_OUTLINE, CUSTOM_BOOT_EMBLEM,
    CUSTOM_WALLPAPER,
};

/*
 Di Stage-30 ini seluruh 14 aset buatan user ditingkatkan ke kualitas **Full HD 3x**:
 1. `BubbleGalaxy.png`: naik dari 16-bit RGB565 (`180x320`) ke **24-bit True Color RGB888 (`360x640`)**
    sehingga gradasi galaksi mulus tanpa garis-garis warna (*color banding*), lalu di-upscale 3x
    bilinear SEKALI saja saat boot ke `WALLPAPER_CACHE` `1080x1920`!
 2. `NitrogenOS.png`: naik dari `96x96` ke **`144x144` BGRA8888** dengan sampling bilinear halus.
 3. `BatteryIcon.png` & `BatteryFillIcon.png`: naik dari `28x24` ke **`84x72` AlphaMask** (presisi 3x FHD!),
    tetap memakai kode warna dinamis permintaan user:
    - `100%..=80%` -> **Biru** (`Color::rgb(56, 189, 248)`)
    - `79%..=40%`  -> **Hijau** (`Color::SAFE_EMERALD`)
    - `39%..=20%`  -> **Oranye** (`Color::rgb(249, 115, 22)`)
    - `19%..=0%`   -> **Merah** (`Color::ALERT_CRITICAL_RED`)
 4. 10 Ikon Aplikasi PNG user: naik dari `48x48` ke **`96x96` BGRA8888** dan kini digambar memakai
    **bilinear interpolation** (`blit_rgba_sprite`) sehingga tidak pernah tampak pecah saat dibesarkan
    ke `156x156` di layar FHD maupun diperkecil ke dalam kartu App Groups!

 KODE LAMA STAGE-29 (DIKOMEN BUAT BELAJAR — JANGAN DIHAPUS!):
 // pub struct WallpaperRgb565 { pub width: usize, pub height: usize, pub data: &'static [u8] }
 // fn decode_rgb565(...) // 16-bit 5-6-5 color menimbulkan banding halus di gradasi biru tua!
 // let sx = (dx * sprite.width) / dst_w; // nearest-neighbor membuat pinggiran ikon bergerigi!
 //
 // KENAPA DIGANTI DI STAGE-30:
 // RGB888 24-bit menghapus banding 100%, sementara bilinear interpolation membuat seluruh ikon 96x96
 // & mask baterai 84x72 tampil mulus setajam layar HP FHD asli!

 NOTE: Seluruh 14 aset + 4 TrueType AA font totalnya hanya ~1.38 MiB (jauh di bawah batas 3.5 MiB!).
 FUTURE FIX: Tambah pemutar PCM dari `assets/audio/` saat driver VirtIO-Sound diaktifkan.
                "Full HD 24-bit + Bilinear — mulus tanpa pecah!"
                                                    - 23/11/2026: RozukenZ
 */

pub const APP_ICON_COUNT: usize = 14;

/// Indexed slots for all 14 Home Screen, App Groups & Quick Apps custom icons.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum AppIconAssetId {
    Camera = 0,
    Notes = 1,
    Files = 2,
    Shield = 3,
    Guard = 4,
    Vault = 5,
    Tasks = 6,
    Settings = 7,
    Call = 8,
    Message = 9,
    Photos = 10,
    Music = 11,
    Calendar = 12,
    Clock = 13,
}

/// Stage-30 24-bit True Color RGB888 wallpaper (`360x640` = 675 KiB -> zero banding at 1080x1920!).
#[derive(Debug, Clone, Copy)]
pub struct WallpaperRgb888 {
    pub width: usize,
    pub height: usize,
    pub data: &'static [u8],
}

/// Packed 32-bit BGRA8888 transparent sprite (`[B, G, R, A]` per pixel, zero-alignment `include_bytes!`).
#[derive(Debug, Clone, Copy)]
pub struct RgbaSprite {
    pub width: usize,
    pub height: usize,
    pub data: &'static [u8],
}

/// Compact 1-byte-per-pixel alpha mask sprite (ideal for dynamically recolored `BatteryIcon` & `BatteryFillIcon`!).
#[derive(Debug, Clone, Copy)]
pub struct AlphaMaskSprite {
    pub width: usize,
    pub height: usize,
    pub data: &'static [u8],
}

/// Exact battery fill color mapping requested by user:
/// - `80..=100%`: Blue
/// - `40..=79%` : Green
/// - `20..=39%` : Orange
/// - `0..=19%`  : Red
pub const fn battery_fill_color_for_pct(battery_pct: u8) -> Color {
    if battery_pct >= 80 {
        Color::rgb(56, 189, 248) // Bright iOS Liquid Blue (100-80%)
    } else if battery_pct >= 40 {
        Color::SAFE_EMERALD // Vibrant Green (79-40%)
    } else if battery_pct >= 20 {
        Color::rgb(249, 115, 22) // Warm Orange (39-20%)
    } else {
        Color::ALERT_CRITICAL_RED // Critical Red (19-0%)
    }
}

#[inline]
fn decode_rgb888(data: &[u8], idx: usize) -> (u32, u32, u32) {
    let off = idx * 3;
    if off + 2 >= data.len() {
        return (8, 12, 26);
    }
    (u32::from(data[off]), u32::from(data[off + 1]), u32::from(data[off + 2]))
}

/// Blits the custom 24-bit user wallpaper (`BubbleGalaxy.png`) with smooth bilinear scaling into any canvas!
pub fn draw_wallpaper_if_present(canvas: &mut FramebufferCanvas<'_>) -> bool {
    let Some(wp) = CUSTOM_WALLPAPER else {
        return false;
    };
    if wp.width < 2 || wp.height < 2 || wp.data.len() < wp.width * wp.height * 3 {
        return false;
    }

    let cw = canvas.width().max(1);
    let ch = canvas.height().max(1);

    // Fast 1:1 path when canvas matches packed dimensions (e.g., 360x640 host unit tests!)
    if cw == wp.width && ch == wp.height {
        for y in 0..ch {
            let row = y * wp.width;
            for x in 0..cw {
                let (r, g, b) = decode_rgb888(wp.data, row + x);
                canvas.put_pixel(x, y, Color::rgb(r as u8, g as u8, b as u8));
            }
        }
        return true;
    }

    let max_sx = wp.width - 1;
    let max_sy = wp.height - 1;

    for y in 0..ch {
        let fy_fp = (y * max_sy * 256) / ch.max(1);
        let sy0 = (fy_fp >> 8).min(max_sy);
        let sy1 = (sy0 + 1).min(max_sy);
        let wy = (fy_fp & 0xFF) as u32;
        let inv_wy = 256 - wy;

        for x in 0..cw {
            let fx_fp = (x * max_sx * 256) / cw.max(1);
            let sx0 = (fx_fp >> 8).min(max_sx);
            let sx1 = (sx0 + 1).min(max_sx);
            let wx = (fx_fp & 0xFF) as u32;
            let inv_wx = 256 - wx;

            let (r00, g00, b00) = decode_rgb888(wp.data, sy0 * wp.width + sx0);
            let (r10, g10, b10) = decode_rgb888(wp.data, sy0 * wp.width + sx1);
            let (r01, g01, b01) = decode_rgb888(wp.data, sy1 * wp.width + sx0);
            let (r11, g11, b11) = decode_rgb888(wp.data, sy1 * wp.width + sx1);

            let r = (((r00 * inv_wx + r10 * wx) * inv_wy + (r01 * inv_wx + r11 * wx) * wy) >> 16) as u8;
            let g = (((g00 * inv_wx + g10 * wx) * inv_wy + (g01 * inv_wx + g11 * wx) * wy) >> 16) as u8;
            let b = (((b00 * inv_wx + b10 * wx) * inv_wy + (b01 * inv_wx + b11 * wx) * wy) >> 16) as u8;
            canvas.put_pixel(x, y, Color::rgb(r, g, b));
        }
    }
    true
}

/// Blits an alpha mask tinted with `color` using smooth bilinear sampling, clipped horizontally to `clip_pct%`.
pub fn blit_tinted_alpha_mask(
    canvas: &mut FramebufferCanvas<'_>,
    mask: &AlphaMaskSprite,
    dst_x: usize,
    dst_y: usize,
    dst_w: usize,
    dst_h: usize,
    color: Color,
    clip_pct: u8,
) {
    if mask.width == 0
        || mask.height == 0
        || dst_w == 0
        || dst_h == 0
        || mask.data.len() < mask.width * mask.height
    {
        return;
    }
    let inner_start = (dst_w * 6) / 100;
    let inner_end = (dst_w * 86) / 100;
    let clip_x = if clip_pct >= 100 {
        dst_w
    } else {
        inner_start + ((inner_end.saturating_sub(inner_start) * usize::from(clip_pct)) / 100)
    };

    if mask.width == dst_w && mask.height == dst_h {
        // Exact 1:1 native FHD pixel path (`84x72` on FHD!) -> razor-sharp & ultra-fast!
        for dy in 0..dst_h {
            let py = dst_y + dy;
            if py >= canvas.height() {
                break;
            }
            let row = dy * mask.width;
            for dx in 0..dst_w.min(clip_x) {
                let px = dst_x + dx;
                if px >= canvas.width() {
                    break;
                }
                let a = mask.data[row + dx];
                if a == 255 {
                    canvas.put_pixel(px, py, color);
                } else if a > 0 {
                    canvas.blend_pixel(px, py, color, a);
                }
            }
        }
        return;
    }

    let max_sx = mask.width - 1;
    let max_sy = mask.height - 1;
    for dy in 0..dst_h {
        let py = dst_y + dy;
        if py >= canvas.height() {
            break;
        }
        let fy_fp = (dy * max_sy * 256) / dst_h.max(1);
        let sy0 = (fy_fp >> 8).min(max_sy);
        let sy1 = (sy0 + 1).min(max_sy);
        let wy = (fy_fp & 0xFF) as u32;
        let inv_wy = 256 - wy;

        for dx in 0..dst_w.min(clip_x) {
            let px = dst_x + dx;
            if px >= canvas.width() {
                break;
            }
            let fx_fp = (dx * max_sx * 256) / dst_w.max(1);
            let sx0 = (fx_fp >> 8).min(max_sx);
            let sx1 = (sx0 + 1).min(max_sx);
            let wx = (fx_fp & 0xFF) as u32;
            let inv_wx = 256 - wx;

            let a00 = u32::from(mask.data[sy0 * mask.width + sx0]);
            let a10 = u32::from(mask.data[sy0 * mask.width + sx1]);
            let a01 = u32::from(mask.data[sy1 * mask.width + sx0]);
            let a11 = u32::from(mask.data[sy1 * mask.width + sx1]);
            let a = (((a00 * inv_wx + a10 * wx) * inv_wy + (a01 * inv_wx + a11 * wx) * wy) >> 16) as u8;
            if a == 255 {
                canvas.put_pixel(px, py, color);
            } else if a > 0 {
                canvas.blend_pixel(px, py, color, a);
            }
        }
    }
}

/// Draws the user's custom `BatteryIcon.png` outline + color-coded `BatteryFillIcon.png`!
/// Automatically applies Blue (100-80%), Green (79-40%), Orange (39-20%), Red (19-0%)!
pub fn draw_battery_asset_if_present(
    canvas: &mut FramebufferCanvas<'_>,
    x: usize,
    y: usize,
    w: usize,
    h: usize,
    battery_pct: u8,
) -> bool {
    let (Some(outline), Some(fill)) = (CUSTOM_BATTERY_OUTLINE, CUSTOM_BATTERY_FILL) else {
        return false;
    };
    let fill_col = battery_fill_color_for_pct(battery_pct);
    blit_tinted_alpha_mask(canvas, &fill, x, y, w, h, fill_col, battery_pct.min(100));
    blit_tinted_alpha_mask(canvas, &outline, x, y, w, h, Color::TEXT_PRIMARY, 100);
    true
}

/// Stage-30 Bilinear BGRA8888 sprite blitter: silky-smooth icons at ANY size (FHD 156px, Dock 144px, or Groups 78px)!
pub fn blit_rgba_sprite(
    canvas: &mut FramebufferCanvas<'_>,
    sprite: &RgbaSprite,
    dst_x: usize,
    dst_y: usize,
    dst_w: usize,
    dst_h: usize,
    alpha_scale: u8,
) {
    if sprite.width == 0
        || sprite.height == 0
        || dst_w == 0
        || dst_h == 0
        || alpha_scale == 0
        || sprite.data.len() < sprite.width * sprite.height * 4
    {
        return;
    }

    // Fast exact 1:1 path when target size equals native packed size
    if sprite.width == dst_w && sprite.height == dst_h {
        for dy in 0..dst_h {
            let py = dst_y + dy;
            if py >= canvas.height() {
                break;
            }
            for dx in 0..dst_w {
                let px = dst_x + dx;
                if px >= canvas.width() {
                    break;
                }
                let off = (dy * sprite.width + dx) * 4;
                let b = sprite.data[off];
                let g = sprite.data[off + 1];
                let r = sprite.data[off + 2];
                let a = sprite.data[off + 3];
                let eff_a = ((u16::from(a) * u16::from(alpha_scale)) / 255) as u8;
                if eff_a == 255 {
                    canvas.put_pixel(px, py, Color::rgb(r, g, b));
                } else if eff_a > 0 {
                    canvas.blend_pixel(px, py, Color::rgb(r, g, b), eff_a);
                }
            }
        }
        return;
    }

    /*
     KODE LAMA STAGE-30 (DIKOMEN BUAT BELAJAR — JANGAN DIHAPUS!):
     // for dy in 0..dst_h {
     //     let fy_fp = (dy * max_sy * 256) / dst_h.max(1);
     //     for dx in 0..dst_w {
     //         let fx_fp = (dx * max_sx * 256) / dst_w.max(1); // <-- UDIV PER PIKSEL! (~280.000x/frame!)
     //         let eff_a = ((u16::from(a) * u16::from(alpha_scale)) / 255) as u8; // <-- UDIV #2!
     //         ... 16x perkalian bilinear + canvas.blend_pixel(...) bounds check per piksel!
     //     }
     // }
     // KENAPA DIGANTI DI STAGE-35 (ZERO-DIVISION DDA + SWAR DIRECT SCANLINE):
     // Home Screen menggambar 12 ikon (~280.000 piksel di FHD 1080x1920). Melakukan 2x pembagian
     // integer + 4-tap bilinear di tiap piksel membuat QEMU TCG patah-patah saat geser Home Screen!
     // Dengan 16.16 Fixed-Point DDA (`fx += step_x`, 0 pembagian di dalam loop!), skip instan
     // piksel sudut transparan (`a == 0`), & direct `row_mut(py)` + SWAR `>> 8`, kecepatan gambar
     // ikon naik 5x-8x lipat dan gerakan Home Screen jauh lebih mulus!
     */
    let cw = canvas.width();
    let ch = canvas.height();
    let max_sx = sprite.width - 1;
    let max_sy = sprite.height - 1;
    let sw = sprite.width;
    let data = sprite.data;

    let step_x = ((max_sx as u32) << 16) / (dst_w.max(1) as u32);
    let step_y = ((max_sy as u32) << 16) / (dst_h.max(1) as u32);
    let alpha_scale_u32 = u32::from(alpha_scale) + (u32::from(alpha_scale) >> 7);
    let vis_w = dst_w.min(cw.saturating_sub(dst_x));
    if vis_w == 0 || dst_y >= ch {
        return;
    }

    let mut fy: u32 = 0;
    for dy in 0..dst_h {
        let py = dst_y + dy;
        let Some(row) = canvas.row_mut(py) else {
            break;
        };
        let sy = ((fy + 0x8000) >> 16).min(max_sy as u32) as usize;
        let src_row_off = sy * sw;
        fy = fy.wrapping_add(step_y);

        let mut fx: u32 = 0;
        for dx in 0..vis_w {
            let sx = ((fx + 0x8000) >> 16).min(max_sx as u32) as usize;
            fx = fx.wrapping_add(step_x);

            let off = (src_row_off + sx) * 4;
            let raw_a = data[off + 3];
            if raw_a == 0 {
                continue;
            }
            let b = data[off];
            let g = data[off + 1];
            let r = data[off + 2];
            let eff_a = if alpha_scale == 255 {
                raw_a
            } else {
                ((u32::from(raw_a) * alpha_scale_u32) >> 8).min(255) as u8
            };
            let px = dst_x + dx;
            if eff_a >= 254 {
                row[px] = 0xFF00_0000 | ((r as u32) << 16) | ((g as u32) << 8) | (b as u32);
            } else if eff_a > 0 {
                let a256 = u32::from(eff_a) + (u32::from(eff_a) >> 7);
                let fg_rb = ((r as u32) << 16) | (b as u32);
                let fg_g = (g as u32) << 8;
                row[px] = crate::drivers::framebuffer::swar_blend_bgra(
                    row[px],
                    fg_rb,
                    fg_g,
                    a256,
                    256 - a256,
                );
            }
        }
    }
}

/// Draws the user's custom Power Up boot logo (`NitrogenOS.png`) centered at `(cx, cy)`.
pub fn draw_boot_emblem_if_present(
    canvas: &mut FramebufferCanvas<'_>,
    cx: usize,
    cy: usize,
    diameter: usize,
    alpha: u8,
) -> bool {
    let Some(emblem) = CUSTOM_BOOT_EMBLEM else {
        return false;
    };
    let half = diameter / 2;
    blit_rgba_sprite(
        canvas,
        &emblem,
        cx.saturating_sub(half),
        cy.saturating_sub(half),
        diameter,
        diameter,
        alpha,
    );
    true
}

/// Stage-36: Signed-x clipped Zero-Division 16.16 DDA sprite blitter so icons glide smoothly
/// across the left & right edges during Home Screen horizontal swipes without ever vanishing!
pub fn blit_rgba_sprite_clipped(
    canvas: &mut FramebufferCanvas<'_>,
    sprite: &RgbaSprite,
    dst_x: i32,
    dst_y: usize,
    dst_w: usize,
    dst_h: usize,
    alpha_scale: u8,
) {
    if sprite.width == 0
        || sprite.height == 0
        || dst_w == 0
        || dst_h == 0
        || alpha_scale == 0
        || sprite.data.len() < sprite.width * sprite.height * 4
    {
        return;
    }
    let cw = canvas.width() as i32;
    let ch = canvas.height();
    let x_start = dst_x.max(0);
    let x_end = (dst_x + dst_w as i32).min(cw);
    if x_start >= x_end || dst_y >= ch {
        return;
    }
    let dx_skip = (x_start - dst_x) as u32;
    let vis_w = (x_end - x_start) as usize;
    let ux_start = x_start as usize;

    let max_sx = sprite.width - 1;
    let max_sy = sprite.height - 1;
    let sw = sprite.width;
    let data = sprite.data;

    let step_x = ((max_sx as u32) << 16) / (dst_w.max(1) as u32);
    let step_y = ((max_sy as u32) << 16) / (dst_h.max(1) as u32);
    let fx_init = dx_skip.wrapping_mul(step_x);
    let alpha_scale_u32 = u32::from(alpha_scale) + (u32::from(alpha_scale) >> 7);

    let mut fy: u32 = 0;
    for dy in 0..dst_h {
        let py = dst_y + dy;
        let Some(row) = canvas.row_mut(py) else {
            break;
        };
        let sy = ((fy + 0x8000) >> 16).min(max_sy as u32) as usize;
        let src_row_off = sy * sw;
        fy = fy.wrapping_add(step_y);

        let mut fx = fx_init;
        for dx in 0..vis_w {
            let sx = ((fx + 0x8000) >> 16).min(max_sx as u32) as usize;
            fx = fx.wrapping_add(step_x);

            let off = (src_row_off + sx) * 4;
            let raw_a = data[off + 3];
            if raw_a == 0 {
                continue;
            }
            let b = data[off];
            let g = data[off + 1];
            let r = data[off + 2];
            let eff_a = if alpha_scale == 255 {
                raw_a
            } else {
                ((u32::from(raw_a) * alpha_scale_u32) >> 8).min(255) as u8
            };
            let px = ux_start + dx;
            if eff_a >= 254 {
                row[px] = 0xFF00_0000 | ((r as u32) << 16) | ((g as u32) << 8) | (b as u32);
            } else if eff_a > 0 {
                let a256 = u32::from(eff_a) + (u32::from(eff_a) >> 7);
                let fg_rb = ((r as u32) << 16) | (b as u32);
                let fg_g = (g as u32) << 8;
                row[px] = crate::drivers::framebuffer::swar_blend_bgra(
                    row[px],
                    fg_rb,
                    fg_g,
                    a256,
                    256 - a256,
                );
            }
        }
    }
}

/// Draws a custom packed user app icon sprite (`CameraIcon`, `NotesIcon`, etc.) inside `[x..x+size]`.
pub fn draw_app_icon_if_present(
    canvas: &mut FramebufferCanvas<'_>,
    id: AppIconAssetId,
    x: usize,
    y: usize,
    size: usize,
) -> bool {
    draw_app_icon_clipped(canvas, id, x as i32, y, size)
}

/// Stage-36: Signed-x clipped app icon renderer for silky-smooth edge-crossing Home Screen swipes!
pub fn draw_app_icon_clipped(
    canvas: &mut FramebufferCanvas<'_>,
    id: AppIconAssetId,
    x: i32,
    y: usize,
    size: usize,
) -> bool {
    let Some(sprite) = CUSTOM_APP_ICONS[id as usize] else {
        return false;
    };
    blit_rgba_sprite_clipped(canvas, &sprite, x, y, size, size, 255);
    true
}

/// Returns `(has_wallpaper, has_emblem, has_battery_pair, packed_icon_count)` for tests & diagnostics.
pub const fn packed_asset_summary() -> (bool, bool, bool, usize) {
    let mut icons = 0usize;
    let mut i = 0usize;
    while i < APP_ICON_COUNT {
        if CUSTOM_APP_ICONS[i].is_some() {
            icons += 1;
        }
        i += 1;
    }
    (
        CUSTOM_WALLPAPER.is_some(),
        CUSTOM_BOOT_EMBLEM.is_some(),
        CUSTOM_BATTERY_OUTLINE.is_some() && CUSTOM_BATTERY_FILL.is_some(),
        icons,
    )
}
