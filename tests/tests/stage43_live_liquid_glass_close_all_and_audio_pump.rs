//! Stage-43 Integration Tests:
//! 1. True Live-Refracting Liquid Glass (`glass_mask_mode` + `composite_live_glass_layer_xy`):
//!    Proves that moving a Liquid Glass panel across distinct left/right blurred wallpaper zones
//!    REFRACTS the live destination wallpaper (`blur_bg[dst_x]`) instead of carrying a cutout!
//! 2. `TX_RING_SLOTS = 5` x `PCM_PERIOD_FRAMES = 3072` (`348 ms` anti-underrun buffer, safely `< QUEUE_SIZE`).
//! 3. `MusicState` closed/reset collapses Dynamic Island (`show_in_dynamic_island() == false`).

use nitrogen_kernel::audio::MusicState;
use nitrogen_kernel::drivers::framebuffer::{Color, FramebufferCanvas};
use nitrogen_kernel::drivers::ramfb::{
    composite_live_glass_layer_xy, extract_row_spans, RowSpanEntry,
};
use nitrogen_kernel::drivers::virtio::QUEUE_SIZE;
use nitrogen_kernel::drivers::virtio_snd::{PCM_PERIOD_FRAMES, TX_RING_SLOTS};

#[test]
fn live_liquid_glass_panel_refracts_live_destination_blur_instead_of_cutout_background() {
    let w = 40usize;
    let h = 20usize;
    // Left half of blurred wallpaper is DEEP BLUE (0, 20, 220); Right half is WARM RED (220, 20, 0)!
    let mut wp = vec![0xFF00_0000u32; w * h];
    let mut blur = vec![0xFF00_0000u32; w * h];
    for y in 0..h {
        for x in 0..w {
            let col = if x < 20 {
                Color::rgb(0, 20, 220).to_bgra_u32()
            } else {
                Color::rgb(220, 20, 0).to_bgra_u32()
            };
            wp[y * w + x] = col;
            blur[y * w + x] = col;
        }
    }

    // Pre-render a Liquid Glass panel at REST on the LEFT (`x = 2..14`, `y = 4..16`) with `glass_mask_mode(true)`!
    let mut fg_mask = vec![0u32; w * h];
    {
        let mut canvas = FramebufferCanvas::from_slice(&mut fg_mask, w, h, w)
            .unwrap()
            .with_glass_mask_mode(true);
        canvas.draw_glass_panel(2, 4, 12, 12, 3, Color::rgb(240, 244, 255), 40, 1);
    }

    let mut spans = vec![RowSpanEntry::empty(); h];
    extract_row_spans(&fg_mask, w, h, &mut spans);
    // Glass interior pixel MUST have a live-glass material tag (`1..=127`), NOT opaque cutout `0xFF`!
    let sample_tag = (fg_mask[10 * w + 8] >> 24) as u8;
    assert!((1..=0x7F).contains(&sample_tag), "Glass interior must encode live-refraction tag 1..=127");

    // Slide the glass panel +22 px to the RIGHT (now sitting over RED half `x = 24..36`)!
    let mut dst = wp.clone();
    composite_live_glass_layer_xy(&mut dst, Some(&blur), &fg_mask, &spans, w, h, 0, h, 22, 0);

    // Check interior of moved glass panel at `(x = 30, y = 10)`!
    // Because it refracts LIVE `blur[30]` (RED), its Red channel MUST be MUCH stronger than Blue!
    let moved_px = dst[10 * w + 30];
    let r = ((moved_px >> 16) & 0xFF) as u8;
    let b = (moved_px & 0xFF) as u8;
    assert!(
        r > 180 && b < 70,
        "Moved Liquid Glass must refract LIVE red destination blur (got R={}, B={}) — NOT old blue cutout!",
        r,
        b
    );

    // And the vacated original slot `(x = 8, y = 10)` must show 100% intact static blue wallpaper!
    assert_eq!(dst[10 * w + 8], wp[10 * w + 8]);
}

#[test]
fn virtio_snd_ring_capacity_stays_within_virtqueue_and_provides_over_300ms_anti_stutter_buffer() {
    assert!(
        TX_RING_SLOTS * 3 <= QUEUE_SIZE,
        "TX descriptor chains must fit strictly inside QUEUE_SIZE"
    );
    let total_frames = TX_RING_SLOTS * PCM_PERIOD_FRAMES;
    let buffer_ms = (total_frames * 1000) / 44_100;
    assert!(
        buffer_ms >= 300,
        "Audio DMA cushion must be >= 300 ms to prevent swipe stutter (got {} ms)",
        buffer_ms
    );

    // Verify closing/resetting Music collapses Dynamic Island immediately
    let mut m = MusicState::default_library();
    m.play_track(0, None);
    assert!(m.show_in_dynamic_island());
    m.playing = false;
    m.session_active = false;
    m.elapsed_ms = 0;
    m.spectrum_bars = [0; 5];
    assert!(!m.show_in_dynamic_island());
}
