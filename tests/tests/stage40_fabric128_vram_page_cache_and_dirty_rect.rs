//! Stage-40 Integration Tests (Option 1):
//! 1. "Nitrogen Fabric v3" — 128 On-Demand Dynamic Workers (1 Big Admin + 7 Divisions),
//!    strict `MAX_HW_ACTIVE_CORES = 8` concurrency ceiling, & Big Admin auto-reap to `DormantOff` (`0% CPU`, `0 KiB` stack!).
//! 2. Dedicated 24 MiB 3-Page VRAM Home Layer Cache layout (`0x44A0_0000..0x4620_0000`) & O(1) scanline side-by-side stitcher!
//! 3. Dirty-Rect Top-Bar Dynamic Island partial renderer (`y = 0..44 dp` ONLY = 6.8% of FHD screen, leaves lower screen untouched!).

use nitrogen_kernel::audio::MusicState;
use nitrogen_kernel::drivers::framebuffer::{Color, FramebufferCanvas};
use nitrogen_kernel::drivers::ramfb::{
    stitch_side_by_side_rows, FHD_HEIGHT, FHD_PAGE_CACHE_BASE, FHD_PAGE_CACHE_MAIN_ADDR,
    FHD_PAGE_CACHE_SIZE_BYTES, FHD_PAGE_CACHE_TAB2_ADDR, FHD_PAGE_CACHE_WIDGETS_ADDR, FHD_PIXELS,
    FHD_SURFACE_STRIDE_BYTES, FHD_VRAM_BASE, FHD_VRAM_SIZE_BYTES, FHD_WIDTH,
};
use nitrogen_kernel::sched::fabric128::{
    NitrogenFabric128, WorkerDivision, FABRIC128_TOTAL_WORKERS, MAX_HW_ACTIVE_CORES,
};
use nitrogen_kernel::sched::workers::QosClass;
use nitrogen_kernel::ui::{render_home_status_bar_only, SystemQuickState};

#[test]
fn nitrogen_fabric_v3_128_dynamic_workers_wake_on_demand_cap_8_hw_cores_and_reap_to_dormant() {
    let mut f = NitrogenFabric128::new();
    assert_eq!(f.total_slots(), 128);
    assert_eq!(FABRIC128_TOTAL_WORKERS, 128);
    // At rest, ALL 128 workers are completely DormantOff (`0% CPU`, `0 KiB` dynamic stack!)
    assert_eq!(f.active_worker_count(), 0);
    assert_eq!(f.dormant_worker_count(), 128);
    assert_eq!(f.active_ram_kib(), 0);

    // Sum of all 8 division capacities (1 Admin + 7 Divisions) == 128
    let sum: usize = WorkerDivision::ALL.iter().map(|d| d.capacity()).sum();
    assert_eq!(sum, 128);

    // Dispatch bursts across all 7 divisions + extra graphics/audio bursts (12 total dispatches!)
    for div in [
        WorkerDivision::GraphicsCompositor,
        WorkerDivision::TouchAndMotion,
        WorkerDivision::AudioMediaDsp,
        WorkerDivision::SchedulerLifecycle,
        WorkerDivision::AiSecurityGuard,
        WorkerDivision::AsyncStorageNetIo,
        WorkerDivision::HiddenKernelSmp,
        WorkerDivision::GraphicsCompositor,
        WorkerDivision::AudioMediaDsp,
        WorkerDivision::GraphicsCompositor,
    ] {
        let r = f.dispatch(div, QosClass::Q0Interactive);
        assert!(r.hw_core_lane < MAX_HW_ACTIVE_CORES as u8);
        assert!(
            r.active_workers_now <= MAX_HW_ACTIVE_CORES,
            "Active concurrent workers must NEVER exceed 8 physical RK3588S cores!"
        );
    }
    assert_eq!(f.active_worker_count(), MAX_HW_ACTIVE_CORES);
    assert_eq!(f.dormant_worker_count(), 128 - MAX_HW_ACTIVE_CORES);

    // Big Admin Supervisor reaps ALL idle workers back to DormantOff (0% CPU, 0 KiB active stack!)
    let rep = f.admin_reap_idle_cycle();
    assert_eq!(rep.total_slots, 128);
    assert_eq!(rep.active_workers_before_reap, MAX_HW_ACTIVE_CORES);
    assert_eq!(rep.dormant_workers_after_reap, 128);
    assert_eq!(rep.active_ram_kib, 0);
    assert_eq!(f.active_worker_count(), 0);
    assert_eq!(f.dormant_worker_count(), 128);
}

#[test]
fn vram_page_cache_geometry_and_o1_scanline_side_by_side_stitcher_are_exact() {
    // 24 MiB 3-Page Cache sits cleanly right after the 42 MiB base VRAM pool (zero overlap, 2 MiB aligned!)
    assert_eq!(FHD_PAGE_CACHE_BASE, FHD_VRAM_BASE + FHD_VRAM_SIZE_BYTES);
    assert_eq!(FHD_PAGE_CACHE_BASE % (2 * 1024 * 1024), 0);
    assert_eq!(FHD_PAGE_CACHE_SIZE_BYTES, 24 * 1024 * 1024);
    assert_eq!(FHD_PAGE_CACHE_TAB2_ADDR - FHD_PAGE_CACHE_MAIN_ADDR, FHD_SURFACE_STRIDE_BYTES);
    assert_eq!(FHD_PAGE_CACHE_WIDGETS_ADDR - FHD_PAGE_CACHE_TAB2_ADDR, FHD_SURFACE_STRIDE_BYTES);

    // Verify exact pixel-level side-by-side scanline stitching across middle swipeable band!
    let w = 20usize;
    let h = 10usize;
    let left_page = vec![0xAA00_1122u32; w * h];
    let right_page = vec![0xBB00_3344u32; w * h];
    let mut dst = vec![0xFF00_0000u32; w * h];

    stitch_side_by_side_rows(&mut dst, &left_page, &right_page, w, 2, 8, 7);

    // Top rows (0..2) and bottom rows (8..10) MUST remain untouched (Status Bar & Dock stay static!)
    assert!(dst[0..2 * w].iter().all(|&p| p == 0xFF00_0000));
    assert!(dst[8 * w..10 * w].iter().all(|&p| p == 0xFF00_0000));
    // Middle rows (2..8): x=0..7 from left_page, x=7..20 from right_page!
    for y in 2..8 {
        for x in 0..7 {
            assert_eq!(dst[y * w + x], 0xAA00_1122);
        }
        for x in 7..w {
            assert_eq!(dst[y * w + x], 0xBB00_3344);
        }
    }
}

#[test]
fn dirty_rect_status_bar_only_redraws_top_44dp_leaving_lower_fhd_screen_untouched() {
    let sentinel = Color::rgb(12, 34, 56).to_bgra_u32();
    let mut fb = vec![sentinel; FHD_PIXELS];
    let quick = SystemQuickState::default_nominal();
    let mut music = MusicState::default_library();
    music.toggle_play_pause();
    music.advance_ms(600);

    {
        let mut c = FramebufferCanvas::from_slice(&mut fb, FHD_WIDTH, FHD_HEIGHT, FHD_WIDTH).unwrap();
        render_home_status_bar_only(&mut c, true, 120_000, &quick, 0, Some(&music));
    }

    // Top 44 dp (`y = 0..132 px`) MUST contain drawn Jet-Black Dynamic Island & Red-Orange equalizer bars!
    let top_changed = (0..132 * FHD_WIDTH).filter(|&i| fb[i] != sentinel).count();
    assert!(top_changed > 5_000, "Top Dynamic Island strip must be rendered cleanly (changed={})", top_changed);

    // Everything below `y = 48 dp` (`144..1920 px`) MUST be 100% untouched (zero wasted redraw!)
    let lower_untouched = fb[144 * FHD_WIDTH..].iter().all(|&p| p == sentinel);
    assert!(lower_untouched, "Dirty-Rect top bar redraw must NOT touch lower 93% of FHD framebuffer!");
}
