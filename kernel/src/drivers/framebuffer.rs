//! Stage-4 linear framebuffer driver & minimalist NitrogenOS Boot / Security Alert renderer.

use crate::boot::FramebufferInfo;
use crate::drivers::font::{glyph_8x8, GLYPH_HEIGHT, GLYPH_WIDTH};

/*
 Bare-bones visual plumbing (linear framebuffer) before a full compositor joins the party.
 Enough to paint an iOS-clean early-boot splash and slam a panic-red banner across the screen
 the millisecond AI Security Guard vaporizes a shady cracked app.

 NOTE: Currently pushes raw pixels & rects into a 32-bit BGRA/ARGB buffer — no bitmap text yet.
 FUTURE FIX: Add an embedded 8x16 bitmap font + VSync double-buffering so boot animations and
             AI Security Guard pop-ups look crisp without screen tearing.
                "Absolute cinema!"
                                                    - 20/11/2026: RozukenZ
 */

/// 24-bit RGB color packed into 32-bit `0x00RRGGBB` / BGRA framebuffer pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Color {
    pub r: u8,
    pub g: u8,
    pub b: u8,
}

impl Color {
    pub const NITROGEN_BG: Self = Self::rgb(12, 16, 24);
    pub const NITROGEN_ACCENT: Self = Self::rgb(56, 189, 248);
    pub const SAFE_EMERALD: Self = Self::rgb(16, 185, 129);
    pub const ALERT_CRITICAL_RED: Self = Self::rgb(239, 68, 68);
    pub const TEXT_PRIMARY: Self = Self::rgb(241, 245, 249);

    pub const fn rgb(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b }
    }

    /// Encodes as 32-bit little-endian `0xFF_RR_GG_BB` (standard UEFI/QEMU linear BGRA32).
    pub const fn to_bgra_u32(self) -> u32 {
        0xFF00_0000
            | ((self.r as u32) << 16)
            | ((self.g as u32) << 8)
            | (self.b as u32)
    }
}

/// Safe bounds-checked 32-bit pixel surface usable on both real MMIO framebuffers and host tests.
pub struct FramebufferCanvas<'a> {
    pixels: &'a mut [u32],
    width: usize,
    height: usize,
    stride: usize,
    /// Stage-30: Optional pre-blurred FHD wallpaper backdrop cache (`1080x1920`) for O(1) Liquid Glass!
    blur_backdrop: Option<&'a [u32]>,
    /// Stage-43: When `true`, `draw_glass_panel` & alpha primitives encode live-refracting
    /// Liquid Glass (`tag 1..=127`) and live-alpha foreground (`tag 128..=254`) pixels instead
    /// of baking static rest-position wallpaper RGB — enabling REAL moving Liquid Glass!
    glass_mask_mode: bool,
}

impl<'a> FramebufferCanvas<'a> {
    /// Creates a canvas from a pre-existing pixel slice (ideal for double-buffering & tests).
    pub fn from_slice(
        pixels: &'a mut [u32],
        width: usize,
        height: usize,
        stride: usize,
    ) -> Option<Self> {
        if width == 0 || height == 0 || stride < width {
            return None;
        }
        let required = stride.checked_mul(height)?;
        if pixels.len() < required {
            return None;
        }
        Some(Self {
            pixels,
            width,
            height,
            stride,
            blur_backdrop: None,
            glass_mask_mode: false,
        })
    }

    /// Stage-30: Attaches a pre-blurred full-screen wallpaper cache so every Liquid Glass panel
    /// blends frosted glass in O(1) with ZERO per-frame blur lag even at Full HD `1080x1920`!
    pub fn with_blur_backdrop(mut self, backdrop: &'a [u32]) -> Self {
        if backdrop.len() >= self.stride * self.height {
            self.blur_backdrop = Some(backdrop);
        }
        self
    }

    /// Stage-43: Enables live-refracting Liquid Glass mask capture mode for Dual-Layer VRAM pre-rendering!
    pub fn with_glass_mask_mode(mut self, enabled: bool) -> Self {
        self.glass_mask_mode = enabled;
        self
    }

    /// Stage-30: Returns the active integer DPI scale (`1` at 360x640 tests, `3` at 1080x1920 FHD!).
    #[inline]
    pub const fn dpi_scale(&self) -> usize {
        let s = self.width / 360;
        if s == 0 { 1 } else { s }
    }

    /// Stage-30: Returns `true` when an O(1) pre-blurred wallpaper backdrop cache is attached.
    #[inline]
    pub const fn has_blur_backdrop(&self) -> bool {
        self.blur_backdrop.is_some()
    }

    /// Stage-30: Fills the entire canvas directly from the pre-blurred backdrop cache in O(1),
    /// or runs `blur_rect_in_place` fallback when no cache is attached.
    pub fn copy_full_blur_backdrop(&mut self) {
        if let Some(bg) = self.blur_backdrop {
            let count = (self.stride * self.height).min(self.pixels.len()).min(bg.len());
            self.pixels[..count].copy_from_slice(&bg[..count]);
        } else {
            let w = self.width;
            let h = self.height;
            self.blur_rect_in_place(0, 0, w, h, 2);
        }
    }

    /// Creates a canvas directly over a firmware-provided linear framebuffer MMIO address.
    ///
    /// # Safety
    /// `info.base_addr` must point to a valid, exclusively-owned 32-bpp linear framebuffer
    /// spanning at least `info.stride * info.height` 32-bit pixels.
    pub unsafe fn from_boot_info(info: &FramebufferInfo) -> Option<Self> {
        if info.base_addr == 0 || info.bits_per_pixel != 32 {
            return None;
        }
        let width = info.width as usize;
        let height = info.height as usize;
        let stride = info.stride as usize;
        if width == 0 || height == 0 || stride < width {
            return None;
        }
        let len = stride.checked_mul(height)?;

        /*
         RECKLESS CODE KEPT AROUND AS A CAUTIONARY TALE:
         // let pixels = core::slice::from_raw_parts_mut(info.base_addr as *mut u32, width * height);
         //
         // WHY THIS SUMMONS KERNEL UB & RAINBOW PIXEL SOUP:
         // 1. Skipping `bits_per_pixel == 32` & `base_addr != 0` checks = instant null-ptr fireworks!
         // 2. Using `width * height` instead of `stride * height` ignores GPU/UEFI row padding — touch
         //    this stride math and enjoy diagonal pixel soup + out-of-bounds memory corruption!
         */
        let pixels = core::slice::from_raw_parts_mut(info.base_addr as *mut u32, len);
        Some(Self {
            pixels,
            width,
            height,
            stride,
            blur_backdrop: None,
            glass_mask_mode: false,
        })
    }

    /// Draws a single pixel if `(x, y)` lies inside the visible viewport.
    #[inline]
    pub fn put_pixel(&mut self, x: usize, y: usize, color: Color) {
        if x < self.width && y < self.height {
            let idx = y * self.stride + x;
            self.pixels[idx] = color.to_bgra_u32();
        }
    }

    /// Stage-28: Separable pure-integer backdrop blur over `[x..x+w, y..y+h]` directly in `BACK_BUFFER`!
    /// Creates authentic iOS frosted-glass refraction over rich gradient wallpapers with zero FPU.
    pub fn blur_rect_in_place(&mut self, x: usize, y: usize, w: usize, h: usize, passes: usize) {
        let x0 = x.min(self.width);
        let y0 = y.min(self.height);
        let x1 = x.saturating_add(w).min(self.width);
        let y1 = y.saturating_add(h).min(self.height);
        if x1 <= x0 + 2 || y1 <= y0 + 2 || passes == 0 {
            return;
        }

        for _ in 0..passes.min(3) {
            // Horizontal 3-tap box pass (left-to-right + right-to-left symmetric IIR smoothing!)
            for py in y0..y1 {
                let row = py * self.stride;
                let mut prev = self.pixels[row + x0];
                for px in (x0 + 1)..(x1 - 1) {
                    let cur = self.pixels[row + px];
                    let next = self.pixels[row + px + 1];
                    let r = ((((prev >> 16) & 0xFF) + (((cur >> 16) & 0xFF) * 2) + ((next >> 16) & 0xFF)) >> 2) as u8;
                    let g = ((((prev >> 8) & 0xFF) + (((cur >> 8) & 0xFF) * 2) + ((next >> 8) & 0xFF)) >> 2) as u8;
                    let b = (((prev & 0xFF) + ((cur & 0xFF) * 2) + (next & 0xFF)) >> 2) as u8;
                    prev = cur;
                    self.pixels[row + px] = Color::rgb(r, g, b).to_bgra_u32();
                }
            }
            // Vertical 3-tap box pass
            for px in x0..x1 {
                let mut prev = self.pixels[y0 * self.stride + px];
                for py in (y0 + 1)..(y1 - 1) {
                    let idx = py * self.stride + px;
                    let cur = self.pixels[idx];
                    let next = self.pixels[(py + 1) * self.stride + px];
                    let r = ((((prev >> 16) & 0xFF) + (((cur >> 16) & 0xFF) * 2) + ((next >> 16) & 0xFF)) >> 2) as u8;
                    let g = ((((prev >> 8) & 0xFF) + (((cur >> 8) & 0xFF) * 2) + ((next >> 8) & 0xFF)) >> 2) as u8;
                    let b = (((prev & 0xFF) + ((cur & 0xFF) * 2) + (next & 0xFF)) >> 2) as u8;
                    prev = cur;
                    self.pixels[idx] = Color::rgb(r, g, b).to_bgra_u32();
                }
            }
        }
    }

    /// Stage-28/32: Renders a smooth radial light glow orb using ZERO-DIVISION fixed-point reciprocal +
    /// SWAR blending (6x-10x faster on FHD 1080x1920!) for aurora glass wallpapers & Power Up bloom.
    pub fn draw_radial_glow(
        &mut self,
        cx: isize,
        cy: isize,
        radius: isize,
        color: Color,
        peak_alpha: u8,
    ) {
        if radius <= 1 || peak_alpha == 0 {
            return;
        }
        let r_sq = (radius as i64) * (radius as i64);
        // Precompute fixed-point reciprocal ONCE outside the loop -> ZERO divisions per pixel!
        /*
         LEGACY STAGE-28 CODE (KEPT FOR LEARNING — DO NOT DELETE!):
         // let inv = ((r_sq - d2) * 255) / r_sq;
         // let falloff = (inv * inv) / 255;
         // let a = ((falloff * i64::from(peak_alpha)) / 255) as u8;
         // self.blend_pixel(px, py, color, a);
         // WHY REPLACED IN STAGE-32 (FHD RK3588S OPTIMIZATION):
         // Running 64-bit divisions (`/ r_sq`, `/ 255`) inside a 1M-pixel loop turned Power Up & Home
         // animations into a PowerPoint slideshow on QEMU! Fixed-point reciprocal + `>> 8` = ZERO divs!
         */
        let inv_r_sq_fp = (256u64 << 16) / (r_sq as u64);
        let fg_rb = ((u32::from(color.r)) << 16) | u32::from(color.b);
        let fg_g = u32::from(color.g) << 8;
        let peak_u64 = u64::from(peak_alpha);

        let x0 = (cx - radius).max(0) as usize;
        let y0 = (cy - radius).max(0) as usize;
        let x1 = ((cx + radius) as usize).min(self.width);
        let y1 = ((cy + radius) as usize).min(self.height);

        for py in y0..y1 {
            let dy = (py as isize - cy) as i64;
            let dy_sq = dy * dy;
            let row = py * self.stride;
            for px in x0..x1 {
                let dx = (px as isize - cx) as i64;
                let d2 = dx * dx + dy_sq;
                if d2 < r_sq {
                    let inv = (((r_sq - d2) as u64) * inv_r_sq_fp) >> 16;
                    let falloff = (inv * inv) >> 8;
                    let a = ((falloff * peak_u64) >> 8).min(255) as u32;
                    if a > 0 {
                        let a256 = a + (a >> 7);
                        let inv_a = 256 - a256;
                        let bg = self.pixels[row + px];
                        self.pixels[row + px] = swar_blend_bgra(bg, fg_rb, fg_g, a256, inv_a);
                    }
                }
            }
        }
    }

    /// Stage-92: Crisp colored 1-dp perimeter stroke around a rounded rectangle (including all 4 corner arcs!).
    /// Powers N-Cam Cryo-Glass cyan/amber rings, active parameter pills, & vector icon outlines!
    pub fn stroke_rounded_rect(
        &mut self,
        x: usize,
        y: usize,
        w: usize,
        h: usize,
        radius: usize,
        color: Color,
    ) {
        if w < 3 || h < 3 {
            return;
        }
        let s = self.dpi_scale().max(1);
        let t = s;
        let r = radius.min(w / 2).min(h / 2);
        let top_x0 = x + r;
        let top_x1 = (x + w).saturating_sub(r);
        if top_x1 > top_x0 {
            self.fill_rect(top_x0, y, top_x1 - top_x0, t, color);
            if y + h >= t {
                self.fill_rect(top_x0, y + h - t, top_x1 - top_x0, t, color);
            }
        }
        let side_y0 = y + r;
        let side_y1 = (y + h).saturating_sub(r);
        if side_y1 > side_y0 {
            self.fill_rect(x, side_y0, t, side_y1 - side_y0, color);
            if x + w >= t {
                self.fill_rect(x + w - t, side_y0, t, side_y1 - side_y0, color);
            }
        }
        if r > 0 {
            let r_out = r as isize;
            let r_in = (r.saturating_sub(t)) as isize;
            let ro2 = r_out * r_out;
            let ri2 = r_in * r_in;
            for dy in 0..r {
                for dx in 0..r {
                    let ox = r_out - dx as isize;
                    let oy = r_out - dy as isize;
                    let d2 = ox * ox + oy * oy;
                    if d2 <= ro2 && d2 >= ri2 {
                        self.put_pixel(x + dx, y + dy, color);
                        if x + w > dx + 1 {
                            self.put_pixel(x + w - 1 - dx, y + dy, color);
                        }
                        if y + h > dy + 1 {
                            self.put_pixel(x + dx, y + h - 1 - dy, color);
                        }
                        if x + w > dx + 1 && y + h > dy + 1 {
                            self.put_pixel(x + w - 1 - dx, y + h - 1 - dy, color);
                        }
                    }
                }
            }
        }
    }

    /// Stage-28/70: Draws a crisp curved **Crystal Liquid Glass** perimeter rim (including all 4 smooth
    /// rounded corner arcs!) + diagonal top-left specular crescent catchlight!
    pub fn stroke_rounded_rect_glass(
        &mut self,
        x: usize,
        y: usize,
        w: usize,
        h: usize,
        radius: usize,
        rim_alpha: u8,
        top_specular_alpha: u8,
    ) {
        if w < 4 || h < 4 {
            return;
        }
        let s = self.dpi_scale();
        let r = radius.min(w / 2).min(h / 2);
        let white = Color::rgb(255, 255, 255);
        let ice = Color::rgb(212, 234, 255);

        /*
         LEGACY STAGE-28..69 CODE (STRAIGHT EDGES ONLY, NO CURVED CORNERS — KEPT FOR LEARNING!):
         // for px in top_x0..top_x1 { self.blend_pixel(px, y, white, top_specular_alpha); ... }
         // for py in side_y0..side_y1 { self.blend_pixel(x, py, white, rim_alpha); ... }
         // WHY REPLACED IN STAGE-70 (CRYSTAL LIQUID GLASS):
         // Without curved corner arcs, the glass rim broke apart like a sad 2008 Windows dialog.
         // Now the entire perimeter + all 4 rounded corner arcs shine with diagonal specular glow!
         */
        let top_x0 = x + r.max(2);
        let top_x1 = (x + w).saturating_sub(r.max(2));
        let top_span = top_x1.saturating_sub(top_x0).max(1);
        for px in top_x0..top_x1 {
            // Subtle diagonal specular falloff (brightest top-left -> luminous top-right)
            let t = ((px - top_x0) * 64) / top_span;
            let spec = top_specular_alpha.saturating_sub(t as u8).max(rim_alpha);
            self.blend_pixel(px, y, white, spec);
            if y + 1 < self.height {
                self.blend_pixel(px, y + 1, white, spec / 2);
            }
            if s >= 2 && y + 2 < self.height {
                self.blend_pixel(px, y + 2, ice, spec / 5);
            }
            if y + h > 1 {
                self.blend_pixel(px, y + h - 1, ice, (rim_alpha / 2).max(18));
            }
            if s >= 2 && y + h > 2 {
                self.blend_pixel(px, y + h - 2, white, rim_alpha / 4);
            }
        }
        let side_y0 = y + r.max(2);
        let side_y1 = (y + h).saturating_sub(r.max(2));
        let side_span = side_y1.saturating_sub(side_y0).max(1);
        for py in side_y0..side_y1 {
            let fade = (((py - side_y0) * 32) / side_span) as u8;
            let left_a = rim_alpha.saturating_add(16).saturating_sub(fade);
            let right_a = rim_alpha.saturating_sub(fade / 2);
            self.blend_pixel(x, py, white, left_a);
            if s >= 2 && x + 1 < self.width {
                self.blend_pixel(x + 1, py, ice, left_a / 3);
            }
            if x + w > 1 {
                self.blend_pixel(x + w - 1, py, ice, right_a);
            }
        }

        // Stage-70 O(r) Smooth Curved Corner Arcs (`isqrt` span — ~40x faster than O(r^2) box scan!)
        if r >= 3 {
            let thickness = if s >= 2 { 2usize } else { 1usize };
            let r_out = (r * r) as u64;
            let r_inner_rad = r.saturating_sub(thickness);
            let r_in = (r_inner_rad * r_inner_rad) as u64;
            let corners: [(usize, usize, bool, bool); 4] = [
                (x, y, true, true),                           // Top-Left (brightest crystal catchlight!)
                (x + w - r, y, false, true),                  // Top-Right
                (x, y + h - r, true, false),                  // Bottom-Left
                (x + w - r, y + h - r, false, false),         // Bottom-Right
            ];
            for &(bx, by, is_left, is_top) in &corners {
                let c_alpha = match (is_top, is_left) {
                    (true, true) => top_specular_alpha.saturating_add(18).min(210),
                    (true, false) => top_specular_alpha.saturating_sub(14).max(rim_alpha),
                    (false, true) => rim_alpha,
                    (false, false) => ((u16::from(rim_alpha) * 3) / 4) as u8,
                };
                let col = if is_top { white } else { ice };
                for dy in 0..r {
                    let py = by + dy;
                    if py >= self.height {
                        break;
                    }
                    let cy = if is_top { r - 1 - dy } else { dy } as u64;
                    let cy_sq = cy * cy;
                    if cy_sq > r_out {
                        continue;
                    }
                    let cx_hi = (crate::drivers::font_modern::isqrt_u64(r_out - cy_sq) as usize).min(r - 1);
                    let cx_lo = if cy_sq < r_in {
                        (crate::drivers::font_modern::isqrt_u64(r_in - cy_sq) as usize).min(cx_hi)
                    } else {
                        0
                    };
                    for cx in cx_lo..=cx_hi {
                        let dx = if is_left { r - 1 - cx } else { cx };
                        let px = bx + dx;
                        if px < self.width {
                            self.blend_pixel(px, py, col, c_alpha);
                        }
                    }
                }
            }
        }
    }

    /// Stage-70: Renders a floating **Crystal Liquid Glass Squircle Wrapper** around an app icon
    /// (supports signed `x_i32` clipping for butter-smooth horizontal Home swipes!).
    pub fn draw_crystal_icon_halo(
        &mut self,
        x: i32,
        y: usize,
        size: usize,
        radius: usize,
        pressed: bool,
    ) {
        let s = self.dpi_scale();
        if size < 8 || x + (size as i32) <= 0 || x >= (self.width as i32) {
            return;
        }
        let draw_x = x.max(0) as usize;
        let clip_l = (draw_x as i32 - x) as usize;
        let vis_w = ((x + size as i32).min(self.width as i32) - draw_x as i32).max(0) as usize;
        if vis_w < 4 {
            return;
        }
        let eff_rad = radius.min(vis_w / 2).min(size / 2);

        // 1. Soft feathered ambient elevation shadow (2-layer diffused glow, zero hard box!)
        let sh_y = y.saturating_add(3 * s);
        if sh_y < self.height {
            let sh_w = vis_w.saturating_sub(2 * s);
            let sh_x = draw_x.saturating_add(s);
            if sh_w >= 4 {
                self.fill_rounded_rect_alpha(
                    sh_x,
                    sh_y,
                    sh_w,
                    size.saturating_sub(s),
                    eff_rad,
                    Color::rgb(4, 8, 20),
                    if pressed { 26 } else { 42 },
                );
            }
        }

        // 2. Translucent Crystal Liquid Glass squircle halo body (refracts live wallpaper!)
        let (tint, tint_a) = if pressed {
            (Color::rgb(210, 232, 255), 76)
        } else {
            (Color::rgb(238, 246, 255), 48)
        };
        if self.glass_mask_mode || self.blur_backdrop.is_some() {
            // Fast fused glass fill when fully inside viewport, or clipped alpha fill at edges
            if clip_l == 0 && vis_w == size {
                self.draw_glass_panel_no_shadow(draw_x, y, vis_w, size, eff_rad, tint, tint_a);
            } else {
                self.fill_rounded_rect_alpha(draw_x, y, vis_w, size, eff_rad, tint, tint_a);
            }
        } else {
            self.fill_rounded_rect_alpha(draw_x, y, vis_w, size, eff_rad, tint, tint_a);
        }

        // 3. Curved crystal prismatic rim when unclipped
        if clip_l == 0 && vis_w == size {
            self.stroke_rounded_rect_glass(draw_x, y, vis_w, size, eff_rad, 62, 148);
        }
    }

    /// Stage-70 internal helper: Fused single-pass glass interior without adding duplicate panel drop-shadow.
    fn draw_glass_panel_no_shadow(
        &mut self,
        x: usize,
        y: usize,
        w: usize,
        h: usize,
        radius: usize,
        tint: Color,
        tint_alpha: u8,
    ) {
        let r = radius.min(w / 2).min(h / 2);
        let r_outer_sq = (r * r) as isize;
        let y_end = y.saturating_add(h).min(self.height);
        let x_end = x.saturating_add(w).min(self.width);
        let vis_w = x_end.saturating_sub(x);
        let mid_start = r;
        let mid_end = h.saturating_sub(r);

        if self.glass_mask_mode {
            let glass_tag = (u32::from((tint_alpha >> 1).clamp(1, 127)) << 24)
                | (u32::from(tint.r) << 16)
                | (u32::from(tint.g) << 8)
                | u32::from(tint.b);
            for dy in 0..(y_end.saturating_sub(y)) {
                let py = y + dy;
                let row = py * self.stride;
                if dy >= mid_start && dy < mid_end {
                    self.pixels[row + x..row + x + vis_w].fill(glass_tag);
                } else {
                    let cy = if dy < r { (r - 1 - dy) as isize } else { (dy - (h - r)) as isize };
                    let cy_sq = cy * cy;
                    for dx in 0..vis_w {
                        if dx < r {
                            let cx = (r - 1 - dx) as isize;
                            if cx * cx + cy_sq >= r_outer_sq {
                                continue;
                            }
                        } else if dx >= w - r {
                            let cx = (dx - (w - r)) as isize;
                            if cx * cx + cy_sq >= r_outer_sq {
                                continue;
                            }
                        }
                        self.pixels[row + x + dx] = glass_tag;
                    }
                }
            }
        } else if let Some(blur_bg) = self.blur_backdrop {
            let a256 = u32::from(tint_alpha) + (u32::from(tint_alpha) >> 7);
            let inv_a = 256 - a256;
            let fg_rb = (u32::from(tint.r) << 16) | u32::from(tint.b);
            let fg_g = u32::from(tint.g) << 8;
            for dy in 0..(y_end.saturating_sub(y)) {
                let py = y + dy;
                let row = py * self.stride;
                if dy >= mid_start && dy < mid_end {
                    let dst_slice = &mut self.pixels[row + x..row + x + vis_w];
                    let src_slice = &blur_bg[row + x..row + x + vis_w];
                    for i in 0..vis_w {
                        dst_slice[i] = swar_blend_bgra(src_slice[i], fg_rb, fg_g, a256, inv_a);
                    }
                } else {
                    let cy = if dy < r { (r - 1 - dy) as isize } else { (dy - (h - r)) as isize };
                    let cy_sq = cy * cy;
                    for dx in 0..vis_w {
                        if dx < r {
                            let cx = (r - 1 - dx) as isize;
                            if cx * cx + cy_sq >= r_outer_sq {
                                continue;
                            }
                        } else if dx >= w - r {
                            let cx = (dx - (w - r)) as isize;
                            if cx * cx + cy_sq >= r_outer_sq {
                                continue;
                            }
                        }
                        let idx = row + x + dx;
                        self.pixels[idx] = swar_blend_bgra(blur_bg[idx], fg_rb, fg_g, a256, inv_a);
                    }
                }
            }
        }
    }

    /// Stage-28/30/32: Ultra-Fast Fused Single-Pass Liquid Glass Panel!
    /// Combines O(1) Pre-Blurred Backdrop Copy + SWAR Zero-Division Frost Tint into ONE pass with
    /// branchless middle scanlines + rim-only ambient shadow (~10x faster on FHD 1080x1920!).
    #[allow(clippy::too_many_arguments)]
    pub fn draw_glass_panel(
        &mut self,
        x: usize,
        y: usize,
        w: usize,
        h: usize,
        radius: usize,
        tint: Color,
        tint_alpha: u8,
        blur_passes: usize,
    ) {
        if w < 4 || h < 4 {
            return;
        }
        let s = self.dpi_scale();
        /*
         LEGACY STAGE-28/30 CODE (KEPT FOR LEARNING — DO NOT DELETE!):
         // 1. self.fill_rounded_rect_alpha(x + s, y + 4 * s, w, h, radius, Color::rgb(2, 5, 14), 50); // full area shadow!
         // 2. loop copy blur_bg[row + px] -> pixels[row + px] (checked all 4 corners on every single pixel!)
         // 3. self.fill_rounded_rect_alpha(x, y, w, h, radius, tint, tint_alpha); // 3rd pass spamming `/ 255`!
         //
         // WHY REPLACED IN STAGE-32 (FUSED SINGLE-PASS + SWAR ZERO-DIV):
         // Running 3 full passes over an 800K-pixel glass card burned millions of divisions and 3x RAM
         // bandwidth for nothing! Now: (1) feather shadow sits strictly below the card, and (2) blur copy
         // + tint fuse into ONE SWAR `>> 8` pass with zero corner branches across the entire middle band!
         */
        /*
         LEGACY STAGE-32..69 CODE (HARSH 1-BAND BOX SHADOW — KEPT FOR LEARNING!):
         // let shadow_y = y.saturating_add(h);
         // let shadow_h = (4 * s).min(self.height.saturating_sub(shadow_y));
         // self.fill_rect_alpha_fast(sx, shadow_y, sw, shadow_h, Color::rgb(2, 5, 14), 48);
         // WHY REPLACED IN STAGE-70 (CRYSTAL LIQUID GLASS FEATHERED ELEVATION):
         // One blunt `alpha=48` stripe looked like a cardboard cutout. Now 3 soft feathered bands
         // (`alpha 26 -> 15 -> 7`) actually make the glass card levitate!
         */
        let shadow_y = y.saturating_add(h);
        if shadow_y < self.height {
            let base_inset = (radius * 2 / 3).min(w / 3);
            let bands: [(usize, usize, u8); 3] = [
                (0, 2 * s, 26),
                (2 * s, 2 * s, 14),
                (4 * s, 2 * s, 6),
            ];
            for (dy_off, bh, ba) in bands {
                let by = shadow_y.saturating_add(dy_off);
                let vis_bh = bh.min(self.height.saturating_sub(by));
                let inset = base_inset.saturating_add(dy_off / 2);
                let sx = x.saturating_add(inset);
                let sw = w.saturating_sub(inset * 2);
                if vis_bh > 0 && sw > 2 {
                    self.fill_rect_alpha_fast(sx, by, sw, vis_bh, Color::rgb(2, 6, 18), ba);
                }
            }
        }

        if self.glass_mask_mode {
            // Stage-43 LIVE-REFRACTING LIQUID GLASS MATERIAL ENCODING:
            // Writes `tag = (tint_alpha / 2).clamp(1, 127)` + `tint` RGB instead of baking the
            // rest-position blurred wallpaper! At swipe time, the Dual-Layer Compositor refracts
            // `blur_bg[dst_y * W + dst_x]` LIVE through the moving glass panel!
            let r = radius.min(w / 2).min(h / 2);
            let r_outer_sq = (r * r) as isize;
            let glass_tag = (u32::from((tint_alpha >> 1).clamp(1, 127)) << 24)
                | (u32::from(tint.r) << 16)
                | (u32::from(tint.g) << 8)
                | u32::from(tint.b);
            let y_end = y.saturating_add(h).min(self.height);
            let x_end = x.saturating_add(w).min(self.width);
            let vis_w = x_end.saturating_sub(x);
            let mid_start = r;
            let mid_end = h.saturating_sub(r);

            for dy in 0..(y_end.saturating_sub(y)) {
                let py = y + dy;
                let row = py * self.stride;
                if dy >= mid_start && dy < mid_end {
                    self.pixels[row + x..row + x + vis_w].fill(glass_tag);
                } else {
                    let cy = if dy < r {
                        (r - 1 - dy) as isize
                    } else {
                        (dy - (h - r)) as isize
                    };
                    let cy_sq = cy * cy;
                    for dx in 0..vis_w {
                        if dx < r {
                            let cx = (r - 1 - dx) as isize;
                            if cx * cx + cy_sq >= r_outer_sq {
                                continue;
                            }
                        } else if dx >= w - r {
                            let cx = (dx - (w - r)) as isize;
                            if cx * cx + cy_sq >= r_outer_sq {
                                continue;
                            }
                        }
                        self.pixels[row + x + dx] = glass_tag;
                    }
                }
            }
        } else if let Some(blur_bg) = self.blur_backdrop {
            let r = radius.min(w / 2).min(h / 2);
            let r_outer_sq = (r * r) as isize;
            let a256 = u32::from(tint_alpha) + (u32::from(tint_alpha) >> 7);
            let inv_a = 256 - a256;
            let fg_rb = (u32::from(tint.r) << 16) | u32::from(tint.b);
            let fg_g = u32::from(tint.g) << 8;

            let y_end = y.saturating_add(h).min(self.height);
            let x_end = x.saturating_add(w).min(self.width);
            let vis_w = x_end.saturating_sub(x);
            let mid_start = r;
            let mid_end = h.saturating_sub(r);

            for dy in 0..(y_end.saturating_sub(y)) {
                let py = y + dy;
                let row = py * self.stride;
                if dy >= mid_start && dy < mid_end {
                    // Branchless flat interior scanline — LLVM auto-vectorizes this on Cortex-A76!
                    let dst_slice = &mut self.pixels[row + x..row + x + vis_w];
                    let src_slice = &blur_bg[row + x..row + x + vis_w];
                    for i in 0..vis_w {
                        dst_slice[i] = swar_blend_bgra(src_slice[i], fg_rb, fg_g, a256, inv_a);
                    }
                } else {
                    let cy = if dy < r {
                        (r - 1 - dy) as isize
                    } else {
                        (dy - (h - r)) as isize
                    };
                    let cy_sq = cy * cy;
                    for dx in 0..vis_w {
                        if dx < r {
                            let cx = (r - 1 - dx) as isize;
                            if cx * cx + cy_sq >= r_outer_sq {
                                continue;
                            }
                        } else if dx >= w - r {
                            let cx = (dx - (w - r)) as isize;
                            if cx * cx + cy_sq >= r_outer_sq {
                                continue;
                            }
                        }
                        let idx = row + x + dx;
                        self.pixels[idx] = swar_blend_bgra(blur_bg[idx], fg_rb, fg_g, a256, inv_a);
                    }
                }
            }
        } else {
            if blur_passes > 0 {
                self.blur_rect_in_place(x + 2, y + 2, w.saturating_sub(4), h.saturating_sub(4), blur_passes);
            }
            self.fill_rounded_rect_alpha(x, y, w, h, radius, tint, tint_alpha);
        }
        // Stage-70 Crystal Liquid Glass: delicate top inner pearl catchlight + full curved specular rim!
        if h >= 12 * s && w >= 24 * s {
            let gloss_inset = (radius / 2).max(4 * s).min(w / 3);
            let gloss_w = w.saturating_sub(gloss_inset * 2);
            if gloss_w > 4 {
                self.fill_rect_alpha_fast(
                    x + gloss_inset,
                    y + s,
                    gloss_w,
                    (2 * s).min(h / 4),
                    Color::rgb(255, 255, 255),
                    24,
                );
            }
        }
        self.stroke_rounded_rect_glass(x, y, w, h, radius, 58, 138);
    }

    /// Stage-32: Branchless zero-division SWAR alpha-tinted rectangle fill (ideal for scrims & shadows!).
    #[inline]
    pub fn fill_rect_alpha_fast(
        &mut self,
        x: usize,
        y: usize,
        w: usize,
        h: usize,
        color: Color,
        alpha: u8,
    ) {
        if w == 0 || h == 0 || alpha == 0 {
            return;
        }
        let x_end = x.saturating_add(w).min(self.width);
        let y_end = y.saturating_add(h).min(self.height);
        if x >= x_end || y >= y_end {
            return;
        }
        let vis_w = x_end - x;
        if alpha == 255 {
            let raw = color.to_bgra_u32();
            for py in y..y_end {
                let row = py * self.stride;
                self.pixels[row + x..row + x + vis_w].fill(raw);
            }
            return;
        }
        if self.glass_mask_mode {
            for py in y..y_end {
                let row = py * self.stride;
                let dst = &mut self.pixels[row + x..row + x + vis_w];
                for px in dst.iter_mut() {
                    *px = compose_mask_pixel(*px, color, alpha);
                }
            }
            return;
        }
        let a256 = u32::from(alpha) + (u32::from(alpha) >> 7);
        let inv_a = 256 - a256;
        let fg_rb = (u32::from(color.r) << 16) | u32::from(color.b);
        let fg_g = u32::from(color.g) << 8;
        for py in y..y_end {
            let row = py * self.stride;
            let dst = &mut self.pixels[row + x..row + x + vis_w];
            for px in dst.iter_mut() {
                *px = swar_blend_bgra(*px, fg_rb, fg_g, a256, inv_a);
            }
        }
    }

    /// Stage-28: Authentic iOS Circular Glass Button (for Passcode Keypad & Lock Screen Quick Actions).
    pub fn draw_glass_circle(
        &mut self,
        x: usize,
        y: usize,
        diameter: usize,
        tint: Color,
        tint_alpha: u8,
        pressed: bool,
    ) {
        let r = diameter / 2;
        if r < 4 {
            return;
        }
        // O(1) pre-blurred backdrop copy if available, else local 1-pass blur
        if self.blur_backdrop.is_none() {
            self.blur_rect_in_place(x + 3, y + 3, diameter.saturating_sub(6), diameter.saturating_sub(6), 1);
        }
        let eff_alpha = if pressed {
            tint_alpha.saturating_add(72).min(195)
        } else {
            tint_alpha
        };
        self.fill_rounded_rect_alpha(x, y, diameter, diameter, r, tint, eff_alpha);

        // Smooth circular glass rim highlight (1px SDF ring)
        let cx = (x + r) as isize;
        let cy = (y + r) as isize;
        let r_out = (r * r) as isize;
        let r_in = ((r - 1) * (r - 1)) as isize;
        let white = Color::rgb(255, 255, 255);
        for dy in 0..diameter {
            let py = y + dy;
            if py >= self.height {
                break;
            }
            for dx in 0..diameter {
                let px = x + dx;
                if px >= self.width {
                    break;
                }
                let rx = px as isize - cx;
                let ry = py as isize - cy;
                let d2 = rx * rx + ry * ry;
                if d2 <= r_out && d2 >= r_in {
                    // Brighter specular catchlight along the top half of the glass circle!
                    let rim_a = if ry < 0 { 95 } else { 38 };
                    self.blend_pixel(px, py, white, rim_a);
                }
            }
        }
    }

    /// Stage-28: Renders the minimalist geometric **NitrogenOS Power Up Emblem** (luminous frosted ring
    /// + sleek anti-aliased `N` prism strokes + animated light sheen — ZERO boot logs!).
    pub fn draw_nitrogen_boot_emblem(
        &mut self,
        cx: usize,
        cy: usize,
        radius: usize,
        alpha: u8,
        sweep_x: isize,
    ) {
        if radius < 10 || alpha == 0 {
            return;
        }
        let r = radius as isize;
        let x0 = cx.saturating_sub(radius + 4);
        let y0 = cy.saturating_sub(radius + 4);
        let x1 = (cx + radius + 4).min(self.width);
        let y1 = (cy + radius + 4).min(self.height);

        let cyan = Color::rgb(125, 211, 252);
        let pure_white = Color::rgb(248, 250, 252);

        // 1. Luminous glass ring (pure-integer SDF)
        for py in y0..y1 {
            for px in x0..x1 {
                let dx = px as isize - cx as isize;
                let dy = py as isize - cy as isize;
                let dist = crate::drivers::font_modern::isqrt_u64((dx * dx + dy * dy) as u64) as isize;
                let ring_d = (dist - r).abs();
                if ring_d <= 3 {
                    let base_cov = if ring_d <= 1 { 255 } else if ring_d == 2 { 150 } else { 60 };
                    let sheen = if (dx - sweep_x).abs() < 12 { 60 } else { 0 };
                    let a = (((base_cov + sheen).min(255) * i32::from(alpha)) / 255) as u8;
                    let col = if dy < 0 { pure_white } else { cyan };
                    self.blend_pixel(px, py, col, a);
                } else if dist < r {
                    // Subtle frosted inner disc
                    let a = ((26 * i32::from(alpha)) / 255) as u8;
                    self.blend_pixel(px, py, cyan, a);
                }
            }
        }

        // 2. Clean geometric anti-aliased "N" monogram centered inside the glass ring
        let half_w = (radius * 38) / 100;
        let half_h = (radius * 42) / 100;
        let lx = (cx as isize) - (half_w as isize);
        let rx = (cx as isize) + (half_w as isize);
        let ty = (cy as isize) - (half_h as isize);
        let by = (cy as isize) + (half_h as isize);
        let stroke = ((radius as isize) / 11).max(2);

        for py in (cy.saturating_sub(half_h + 4))..((cy + half_h + 4).min(self.height)) {
            for px in (cx.saturating_sub(half_w + 4))..((cx + half_w + 4).min(self.width)) {
                let ipx = px as isize;
                let ipy = py as isize;
                let d_left = seg_dist_px(ipx, ipy, lx, by, lx, ty);
                let d_diag = seg_dist_px(ipx, ipy, lx, ty, rx, by);
                let d_right = seg_dist_px(ipx, ipy, rx, by, rx, ty);
                let d = d_left.min(d_diag).min(d_right);
                if d <= stroke + 1 {
                    let cov = if d < stroke { 255 } else if d == stroke { 190 } else { 75 };
                    let a = ((cov * i32::from(alpha)) / 255) as u8;
                    self.blend_pixel(px, py, pure_white, a);
                }
            }
        }
    }

    /// Reads back the raw 32-bit pixel value at `(x, y)`.
    #[inline]
    pub fn get_pixel(&self, x: usize, y: usize) -> Option<u32> {
        if x < self.width && y < self.height {
            Some(self.pixels[y * self.stride + x])
        } else {
            None
        }
    }

    /// Stage-35: Returns a direct mutable scanline slice for row `y` (`0..width`) so hot blitters
    /// (`blit_rgba_sprite`, `blit_preview_scaled_clipped`) pay ONE bounds check per row instead of per pixel!
    #[inline]
    pub fn row_mut(&mut self, y: usize) -> Option<&mut [u32]> {
        if y < self.height {
            let start = y * self.stride;
            let end = start + self.width;
            if end <= self.pixels.len() {
                return Some(&mut self.pixels[start..end]);
            }
        }
        None
    }

    /// Fills a clipped rectangle efficiently without out-of-bounds panics.
    pub fn fill_rect(&mut self, x: usize, y: usize, w: usize, h: usize, color: Color) {
        let raw = color.to_bgra_u32();
        let x_end = x.saturating_add(w).min(self.width);
        let y_end = y.saturating_add(h).min(self.height);
        for row in y..y_end {
            let row_start = row * self.stride;
            for col in x..x_end {
                self.pixels[row_start + col] = raw;
            }
        }
    }

    /// Clears the entire viewport to `color`.
    pub fn clear(&mut self, color: Color) {
        self.fill_rect(0, 0, self.width, self.height, color);
    }

    /// Alpha-blends `color` (`alpha`: `0..=255`) over the existing pixel at `(x, y)` using
    /// Stage-32 zero-division SWAR (`>> 8`) math!
    #[inline(always)]
    pub fn blend_pixel(&mut self, x: usize, y: usize, color: Color, alpha: u8) {
        if x >= self.width || y >= self.height {
            return;
        }
        /*
         LEGACY STAGE-14..31 CODE (KEPT FOR LEARNING — DO NOT DELETE!):
         // let r = ((u32::from(color.r) * a + bg_r * inv_a) / 255) as u8;
         // let g = ((u32::from(color.g) * a + bg_g * inv_a) / 255) as u8;
         // let b = ((u32::from(color.b) * a + bg_b * inv_a) / 255) as u8;
         // WHY REPLACED IN STAGE-32:
         // Burning 3x `udiv / 255` instructions per pixel was roasting the CPU like a skillet!
         // `swar_blend_bgra` packs RB+G with `>> 8` -> ZERO divisions and 6x-10x faster!
         */
        let idx = y * self.stride + x;
        if self.glass_mask_mode {
            self.pixels[idx] = compose_mask_pixel(self.pixels[idx], color, alpha);
            return;
        }
        let a256 = u32::from(alpha) + (u32::from(alpha) >> 7);
        let fg_rb = (u32::from(color.r) << 16) | u32::from(color.b);
        let fg_g = u32::from(color.g) << 8;
        self.pixels[idx] = swar_blend_bgra(self.pixels[idx], fg_rb, fg_g, a256, 256 - a256);
    }

    /// Fills a smooth rounded rectangle (squircle/pill aesthetic) using pure integer corner math.
    pub fn fill_rounded_rect(
        &mut self,
        x: usize,
        y: usize,
        w: usize,
        h: usize,
        radius: usize,
        color: Color,
    ) {
        self.fill_rounded_rect_alpha(x, y, w, h, radius, color, 255);
    }

    /// Fills a smooth anti-aliased rounded rectangle with Stage-32 3-Band Branchless Interior + SWAR blending!
    pub fn fill_rounded_rect_alpha(
        &mut self,
        x: usize,
        y: usize,
        w: usize,
        h: usize,
        radius: usize,
        color: Color,
        alpha: u8,
    ) {
        if w == 0 || h == 0 || alpha == 0 {
            return;
        }
        let r = radius.min(w / 2).min(h / 2);
        if r == 0 {
            self.fill_rect_alpha_fast(x, y, w, h, color, alpha);
            return;
        }
        let r_outer_sq = (r * r) as isize;
        let r_inner = r.saturating_sub(1);
        let r_inner_sq = (r_inner * r_inner) as isize;
        let rim_span = (r_outer_sq - r_inner_sq).max(1);
        let raw = color.to_bgra_u32();
        let a256 = u32::from(alpha) + (u32::from(alpha) >> 7);
        let inv_a = 256 - a256;
        let fg_rb = (u32::from(color.r) << 16) | u32::from(color.b);
        let fg_g = u32::from(color.g) << 8;

        let y_end = y.saturating_add(h).min(self.height);
        let x_end = x.saturating_add(w).min(self.width);
        let vis_w = x_end.saturating_sub(x);
        let vis_h = y_end.saturating_sub(y);
        let mid_start = r;
        let mid_end = h.saturating_sub(r);

        for dy in 0..vis_h {
            let py = y + dy;
            let row = py * self.stride;
            if dy >= mid_start && dy < mid_end {
                // Fast branchless middle band (zero corner tests -> auto-vectorized by LLVM!)
                let dst = &mut self.pixels[row + x..row + x + vis_w];
                if alpha == 255 {
                    dst.fill(raw);
                } else if self.glass_mask_mode {
                    for px in dst.iter_mut() {
                        *px = compose_mask_pixel(*px, color, alpha);
                    }
                } else {
                    for px in dst.iter_mut() {
                        *px = swar_blend_bgra(*px, fg_rb, fg_g, a256, inv_a);
                    }
                }
                continue;
            }
            let cy = if dy < r {
                (r - 1 - dy) as isize
            } else {
                (dy - (h - r)) as isize
            };
            let cy_sq = cy * cy;
            for dx in 0..vis_w {
                let dist_sq: Option<isize> = if dx < r {
                    let cx = (r - 1 - dx) as isize;
                    Some(cx * cx + cy_sq)
                } else if dx >= w - r {
                    let cx = (dx - (w - r)) as isize;
                    Some(cx * cx + cy_sq)
                } else {
                    None
                };
                let idx = row + x + dx;
                match dist_sq {
                    Some(d2) if d2 >= r_outer_sq => continue,
                    Some(d2) if d2 > r_inner_sq => {
                        let cov = ((r_outer_sq - d2) * isize::from(alpha)) / rim_span;
                        let ea = cov.clamp(0, 255) as u32;
                        if ea > 0 {
                            if self.glass_mask_mode {
                                self.pixels[idx] = compose_mask_pixel(self.pixels[idx], color, ea as u8);
                            } else {
                                let ea256 = ea + (ea >> 7);
                                self.pixels[idx] =
                                    swar_blend_bgra(self.pixels[idx], fg_rb, fg_g, ea256, 256 - ea256);
                            }
                        }
                    }
                    _ => {
                        if alpha == 255 {
                            self.pixels[idx] = raw;
                        } else if self.glass_mask_mode {
                            self.pixels[idx] = compose_mask_pixel(self.pixels[idx], color, alpha);
                        } else {
                            self.pixels[idx] =
                                swar_blend_bgra(self.pixels[idx], fg_rb, fg_g, a256, inv_a);
                        }
                    }
                }
            }
        }
    }

    /// Samples an 8x8 glyph with pure-integer bilinear supersampling + smooth S-curve edge ramp!
    #[inline]
    pub fn sample_glyph_smooth_alpha(bitmap: &[u8; 8], ox: usize, oy: usize, scale: usize) -> u8 {
        let s = scale.max(1) as i32;
        // Map output pixel center into 8.8 fixed-point glyph coordinate space
        let gx_fp = ((ox as i32 * 2 + 1) * 128) / s - 128;
        let gy_fp = ((oy as i32 * 2 + 1) * 128) / s - 128;

        let x0 = gx_fp.div_euclid(256);
        let y0 = gy_fp.div_euclid(256);
        let fx = gx_fp.rem_euclid(256);
        let fy = gy_fp.rem_euclid(256);

        let bit = |ix: i32, iy: i32| -> i32 {
            if ix < 0 || ix >= (GLYPH_WIDTH as i32) || iy < 0 || iy >= (GLYPH_HEIGHT as i32) {
                return 0;
            }
            if (bitmap[iy as usize] & (0x80 >> (ix as usize))) != 0 {
                255
            } else {
                0
            }
        };

        let c00 = bit(x0, y0);
        let c10 = bit(x0 + 1, y0);
        let c01 = bit(x0, y0 + 1);
        let c11 = bit(x0 + 1, y0 + 1);

        let top = c00 * (256 - fx) + c10 * fx;
        let bot = c01 * (256 - fx) + c11 * fx;
        let raw = (top * (256 - fy) + bot * fy) >> 16;

        // Smooth contrast ramp: keeps stems razor-sharp while anti-aliasing curves & diagonals!
        if raw <= 88 {
            0
        } else if raw >= 168 {
            255
        } else {
            (((raw - 88) * 255) / 80).clamp(0, 255) as u8
        }
    }

    /// Draws an anti-aliased scaled glyph (`scale >= 2` uses smooth bilinear AA; `scale == 1` crisp 1:1).
    pub fn draw_char_scaled(&mut self, x: usize, y: usize, ch: char, scale: usize, fg_color: Color) {
        let s = scale.max(1);
        if s == 1 {
            self.draw_char(x, y, ch, fg_color);
            return;
        }
        let bitmap = glyph_8x8(ch);
        let out_w = GLYPH_WIDTH * s;
        let out_h = GLYPH_HEIGHT * s;
        for oy in 0..out_h {
            let py = y.saturating_add(oy);
            if py >= self.height {
                break;
            }
            for ox in 0..out_w {
                let px = x.saturating_add(ox);
                if px >= self.width {
                    break;
                }
                let alpha = Self::sample_glyph_smooth_alpha(&bitmap, ox, oy, s);
                if alpha == 255 {
                    self.put_pixel(px, py, fg_color);
                } else if alpha > 0 {
                    self.blend_pixel(px, py, fg_color, alpha);
                }
            }
        }
    }

    /// Draws an ASCII string horizontally at smooth anti-aliased `scale` (`scale = 4` = sleek 32px clock!).
    pub fn draw_text_scaled(
        &mut self,
        x: usize,
        y: usize,
        text: &str,
        scale: usize,
        fg_color: Color,
    ) {
        let s = scale.max(1);
        let advance = (GLYPH_WIDTH + 1) * s;
        let mut cursor_x = x;
        for ch in text.chars() {
            if cursor_x + GLYPH_WIDTH * s > self.width {
                break;
            }
            self.draw_char_scaled(cursor_x, y, ch, s, fg_color);
            cursor_x = cursor_x.saturating_add(advance);
        }
    }

    /// Draws smooth anti-aliased scaled text with a subtle translucent drop shadow for high contrast.
    pub fn draw_text_scaled_shadow(
        &mut self,
        x: usize,
        y: usize,
        text: &str,
        scale: usize,
        fg_color: Color,
    ) {
        let s = scale.max(1);
        let shadow = Color::rgb(4, 8, 18);
        let advance = (GLYPH_WIDTH + 1) * s;
        let mut cursor_x = x;
        for ch in text.chars() {
            if cursor_x + GLYPH_WIDTH * s > self.width {
                break;
            }
            let bitmap = glyph_8x8(ch);
            let out_w = GLYPH_WIDTH * s;
            let out_h = GLYPH_HEIGHT * s;
            for oy in 0..out_h {
                let py = y.saturating_add(oy + 2);
                if py >= self.height {
                    break;
                }
                for ox in 0..out_w {
                    let px = cursor_x.saturating_add(ox + 1);
                    if px >= self.width {
                        break;
                    }
                    let a = Self::sample_glyph_smooth_alpha(&bitmap, ox, oy, s);
                    if a > 0 {
                        self.blend_pixel(px, py, shadow, (u16::from(a) * 110 / 255) as u8);
                    }
                }
            }
            self.draw_char_scaled(cursor_x, y, ch, s, fg_color);
            cursor_x = cursor_x.saturating_add(advance);
        }
    }

    /// Draws a single 8x8 monochrome glyph at `(x, y)` in `fg_color`.
    pub fn draw_char(&mut self, x: usize, y: usize, ch: char, fg_color: Color) {
        let bitmap = glyph_8x8(ch);
        for (row_idx, &row_bits) in bitmap.iter().enumerate() {
            for col_idx in 0..GLYPH_WIDTH {
                if (row_bits & (0x80 >> col_idx)) != 0 {
                    self.put_pixel(x + col_idx, y + row_idx, fg_color);
                }
            }
        }
    }

    /// Draws an ASCII string horizontally starting at `(x, y)` with 1px character spacing.
    pub fn draw_text(&mut self, x: usize, y: usize, text: &str, fg_color: Color) {
        let mut cursor_x = x;
        for ch in text.chars() {
            if cursor_x + GLYPH_WIDTH > self.width {
                break;
            }
            self.draw_char(cursor_x, y, ch, fg_color);
            cursor_x = cursor_x.saturating_add(GLYPH_WIDTH + 1);
        }
    }

    /// Renders a clean, minimalist dark NitrogenOS Stage-5 boot splash with accent bar & title.
    pub fn draw_boot_splash(&mut self) {
        self.clear(Color::NITROGEN_BG);
        let bar_h = (self.height / 16).max(2);
        self.fill_rect(0, 0, self.width, bar_h, Color::NITROGEN_ACCENT);
        /*
         LEGACY STAGE-4 CODE (KEPT FOR LEARNING):
         // Used to draw just a lonely cyan top bar because we didn't have a bitmap font yet.
         // Starting Stage-5, if there's vertical room (`height >= bar_h + 12`), we stamp
         // "NITROGENOS" directly via `font::glyph_8x8` — zero external crates needed!
         */
        if self.height >= bar_h + GLYPH_HEIGHT + 4 {
            self.draw_text(4, bar_h + 4, "NITROGENOS", Color::TEXT_PRIMARY);
        }
    }

    /// Renders a high-visibility top alert banner after AI Security Guard halts & purges malware.
    ///
    /// Draws a critical red alert strip with text and, if user files were rescued via CoW
    /// rollback, adds an emerald recovery indicator bar directly underneath.
    pub fn draw_security_purge_banner(&mut self, restored_files: usize) {
        let alert_h = (self.height / 10).max(4);
        self.fill_rect(0, 0, self.width, alert_h, Color::ALERT_CRITICAL_RED);
        if alert_h >= GLYPH_HEIGHT + 2 {
            self.draw_text(4, 2, "THREAT HALTED & PURGED!", Color::TEXT_PRIMARY);
        }
        if restored_files > 0 {
            let emerald_h = (alert_h / 2).max(2);
            self.fill_rect(0, alert_h, self.width, emerald_h, Color::SAFE_EMERALD);
            if emerald_h >= GLYPH_HEIGHT + 2 {
                self.draw_text(4, alert_h + 2, "DATA RESTORED", Color::NITROGEN_BG);
            }
        }
    }

    /// Renders a sleek, minimalist smartphone status bar at the top of a portrait display,
    /// including an emerald AI Security Guard shield dot and battery state indicator.
    pub fn draw_mobile_status_bar(&mut self, battery_pct: u8, guard_active: bool) {
        let bar_h = (GLYPH_HEIGHT + 6).min(self.height);
        self.fill_rect(0, 0, self.width, bar_h, Color::NITROGEN_BG);

        if bar_h >= GLYPH_HEIGHT + 2 {
            self.draw_text(4, 3, "N-OS", Color::TEXT_PRIMARY);
        }

        // Top-right AI Security Guard live indicator pill (emerald when active, red if off).
        if self.width >= 16 && bar_h >= 6 {
            let indicator_color = if guard_active {
                Color::SAFE_EMERALD
            } else {
                Color::ALERT_CRITICAL_RED
            };
            self.fill_rect(self.width - 10, 3, 6, 6, indicator_color);

            // Compact battery level bar directly left of the AI Guard pill.
            if self.width >= 32 {
                let fill_w = (usize::from(battery_pct.min(100)) * 12) / 100;
                self.fill_rect(self.width - 26, 4, fill_w.max(1), 4, Color::NITROGEN_ACCENT);
            }
        }
    }

    pub const fn width(&self) -> usize {
        self.width
    }

    pub const fn height(&self) -> usize {
        self.height
    }
}

#[inline(always)]
/// Stage-32 Zero-Division SWAR (SIMD-Within-A-Register) BGRA32 Alpha Blender (`0..=256` alpha scale).
/// Blends R+B together in one 32-bit lane and G in the second lane with ZERO hardware divisions!
pub fn swar_blend_bgra(bg: u32, fg_rb: u32, fg_g: u32, a256: u32, inv_a256: u32) -> u32 {
    let bg_rb = bg & 0x00FF_00FF;
    let bg_g = bg & 0x0000_FF00;
    let rb = ((fg_rb * a256 + bg_rb * inv_a256) >> 8) & 0x00FF_00FF;
    let g = ((fg_g * a256 + bg_g * inv_a256) >> 8) & 0x0000_FF00;
    0xFF00_0000 | rb | g
}

/// Stage-43: Porter-Duff `SRC_OVER` pixel composer for Dual-Layer Live-Refracting Liquid Glass!
/// Top-byte material tags:
/// - `0x00`: Transparent background gap
/// - `0x01..=0x7F`: Live-refracting Liquid Glass (`tint_alpha = tag * 2`) over destination `blur_bg`
/// - `0x80..=0xFE`: Live-alpha foreground (`fg_alpha = (tag - 127) * 2`) over destination `dst`
/// - `0xFF`: Solid opaque foreground pixel
#[inline]
pub fn compose_mask_pixel(cur: u32, color: Color, alpha: u8) -> u32 {
    if alpha == 0 {
        return cur;
    }
    if alpha == 255 {
        return color.to_bgra_u32();
    }
    let cur_tag = (cur >> 24) as u8;
    let fg_rb = (u32::from(color.r) << 16) | u32::from(color.b);
    let fg_g = u32::from(color.g) << 8;
    if cur_tag == 0xFF {
        let a256 = u32::from(alpha) + (u32::from(alpha) >> 7);
        return swar_blend_bgra(cur, fg_rb, fg_g, a256, 256 - a256);
    }
    if cur_tag == 0x00 {
        let tag = 127u32 + u32::from((alpha >> 1).clamp(1, 127));
        return (tag << 24) | fg_rb | fg_g;
    }
    let is_glass = cur_tag <= 0x7F;
    let g_a = if is_glass {
        u32::from(cur_tag) * 2
    } else {
        u32::from(cur_tag - 127) * 2
    };
    let f_a = u32::from(alpha);
    let out_a = (f_a + ((g_a * (255 - f_a)) >> 8)).min(255);
    let w_fg = ((f_a << 8) / out_a.max(1)).min(256);
    let blended = swar_blend_bgra(cur, fg_rb, fg_g, w_fg, 256 - w_fg) & 0x00FF_FFFF;
    if out_a >= 248 {
        0xFF00_0000 | blended
    } else if is_glass {
        let tag = (out_a >> 1).clamp(1, 127);
        (tag << 24) | blended
    } else {
        let tag = 127 + (out_a >> 1).clamp(1, 127);
        (tag << 24) | blended
    }
}

#[inline]
fn seg_dist_px(px: isize, py: isize, ax: isize, ay: isize, bx: isize, by: isize) -> isize {
    let vx = bx - ax;
    let vy = by - ay;
    let wx = px - ax;
    let wy = py - ay;
    let len_sq = vx * vx + vy * vy;
    if len_sq == 0 {
        return crate::drivers::font_modern::isqrt_u64((wx * wx + wy * wy) as u64) as isize;
    }
    let t = (((wx * vx + wy * vy) * 256) / len_sq).clamp(0, 256);
    let cx = ax + (vx * t) / 256;
    let cy = ay + (vy * t) / 256;
    let dx = px - cx;
    let dy = py - cy;
    crate::drivers::font_modern::isqrt_u64((dx * dx + dy * dy) as u64) as isize
}
