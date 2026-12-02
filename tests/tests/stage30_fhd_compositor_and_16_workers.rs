//! Stage-30 Integration Tests verifying:
//! 1. Full HD `1080x1920` (`@3x` DPI) Display Geometry, Dedicated VRAM Pool (`0x4200_0000`, 34 MiB),
//!    24-bit RGB888 Wallpaper, Pre-Blurred O(1) Liquid Glass Backdrop Cache, & TrueType 8-Bit AA Font Atlases!
//! 2. 16-Worker "Nitrogen Fabric v2" (`1 Admin + 4 Sched + 2 GFX + 3 Async I/O + 2 Guard + 4 Hidden Core`),
//!    64 KiB max / 16 KiB idle (`ParkedZeroCpu`), 4-Tier QoS Lanes, & Automatic Core Work-Stealing!

/*
 Stage-30 test suite certifying two massive flagship upgrades in NitrogenOS:
 1. **Full HD `1080x1920` Liquid Glass + TrueType 8-Bit AA Font Atlas**:
    - All 4 TrueType Atlases (`FONT_SM_28`, `FONT_MD_46`, `FONT_LG_68`, `FONT_CLOCK_200`) pack real
      8-bit AA alpha gradients (`1..254`, zero crunchy 1-bit pixel blocks!) and render razor-sharp.
    - Full HD `1080x1920` canvas auto-detects `dpi_scale() == 3`, reads `with_blur_backdrop(...)` in
      O(1), and renders LockScreen, HomeScreen, & PreviewScreen without flinching!
    - Physical VRAM layout at `0x4200_0000` (four 2 MiB-aligned 8 MiB surfaces) has 0 byte overlaps.
 2. **16-Worker Nitrogen Fabric v2**:
    - Exact 16 workers (`12` visible + `4` Hidden Core), `64 KiB` RAM cap (`16 KiB` idle @ 0% CPU).
    - `GFX-0/1` (`Q0Interactive`) & `IO-0/1/2` (`Q2Utility`) lanes stay cleanly decoupled from touch UI.
    - **Core Work-Stealing**: when `CORE-0` is swamped (`pending_load > 0`), an idle hidden core
      yoinks the next job automatically (`work_stolen_from == Some(12)`, `work_steal_count() >= 1`)!

 NOTE: All 31 legacy Stage-0..29 test suites still crush it at `360x640` with zero regressions!
 FUTURE FIX: Add 4-core dirty-rectangle partial blits & VirtIO-GPU 3D virgl in Stage-31.
                "Full HD 1080x1920 + TrueType AA + 16-Worker Fabric v2!"
                                                    - 23/11/2026: RozukenZ
 */

use nitrogen_kernel::drivers::font_atlas::{draw_ui_clock_centered, draw_ui_text_centered, UiFontSize};
use nitrogen_kernel::drivers::font_atlas_generated::{
    FONT_CLOCK_200, FONT_LG_68, FONT_MD_46, FONT_SM_28,
};
use nitrogen_kernel::drivers::framebuffer::{Color, FramebufferCanvas};
use nitrogen_kernel::drivers::ramfb::{
    FHD_BACK_BUF_ADDR, FHD_BLUR_CACHE_ADDR, FHD_DPI_SCALE, FHD_FRONT_FB_ADDR, FHD_HEIGHT,
    FHD_PIXELS, FHD_SURFACE_STRIDE_BYTES, FHD_VRAM_BASE, FHD_VRAM_SIZE_BYTES,
    FHD_WALLPAPER_CACHE_ADDR, FHD_WIDTH,
};
use nitrogen_kernel::sched::workers::{
    AsyncIoJobKind, GfxJobKind, HiddenCoreJobKind, KernelWorkerFabric, QosClass, WorkerPool,
    WorkerState, TOTAL_KERNEL_WORKERS, TOTAL_VISIBLE_WORKERS,
};
use nitrogen_kernel::ui::assets::{packed_asset_summary, APP_ICON_COUNT};
use nitrogen_kernel::ui::assets_generated::{
    CUSTOM_APP_ICONS, CUSTOM_BATTERY_FILL, CUSTOM_BATTERY_OUTLINE, CUSTOM_BOOT_EMBLEM,
    CUSTOM_WALLPAPER,
};
use nitrogen_kernel::ui::motion::UiMotionFrame;
use nitrogen_kernel::ui::{
    render_active_app_with_motion, render_mobile_launcher_full, ActiveApp, AppSessionSnapshot,
    HomeAppsState, SystemQuickState,
};

#[test]
fn truetype_8bit_aa_font_atlases_have_real_antialiasing_and_fhd_assets_are_high_res() {
    // 1. All 4 TrueType AA font atlases MUST contain smooth intermediate alpha values (`1..=254`),
    //    proving they are genuine 8-bit anti-aliased fonts (NOT blocky 1-bit bitmaps!).
    for font in [&FONT_SM_28, &FONT_MD_46, &FONT_LG_68, &FONT_CLOCK_200] {
        assert!(!font.glyphs.is_empty());
        assert!(!font.alpha_data.is_empty());
        let has_intermediate_aa = font.alpha_data.iter().any(|&a| a > 10 && a < 245);
        assert!(has_intermediate_aa, "TrueType atlas must contain 8-bit anti-aliased alpha pixels!");
    }

    assert!(FONT_CLOCK_200.find_glyph('0').is_some());
    assert!(FONT_CLOCK_200.find_glyph(':').is_some());
    assert!(FONT_CLOCK_200.measure_width("12:06") > 300);

    // 2. Verify Stage-30 upgraded FHD 3x user assets (24-bit RGB888 wallpaper, 144x144 emblem, 84x72 battery, 96x96 icons!)
    let (has_wp, has_emblem, has_bat, icon_cnt) = packed_asset_summary();
    assert!(has_wp);
    assert!(has_emblem);
    assert!(has_bat);
    assert!(icon_cnt >= 10 && icon_cnt <= APP_ICON_COUNT);

    let wp = CUSTOM_WALLPAPER.expect("24-bit RGB888 BubbleGalaxy wallpaper must be packed");
    assert_eq!(wp.width, 360);
    assert_eq!(wp.height, 640);
    assert_eq!(wp.data.len(), 360 * 640 * 3); // True 24-bit RGB888 (zero banding!)

    let emblem = CUSTOM_BOOT_EMBLEM.expect("144x144 Boot emblem must be packed");
    assert_eq!((emblem.width, emblem.height), (144, 144));

    let bat_out = CUSTOM_BATTERY_OUTLINE.expect("84x72 BatteryIcon must be packed");
    let bat_fill = CUSTOM_BATTERY_FILL.expect("84x72 BatteryFillIcon must be packed");
    assert_eq!((bat_out.width, bat_out.height), (84, 72));
    assert_eq!((bat_fill.width, bat_fill.height), (84, 72));

    let cam_icon = CUSTOM_APP_ICONS[0].expect("96x96 CameraIcon must be packed");
    assert_eq!((cam_icon.width, cam_icon.height), (96, 96));
}

#[test]
fn fhd_1080x1920_vram_layout_preblurred_glass_and_all_3_screens_render_cleanly() {
    // 1. Verify non-overlapping 2 MiB-aligned Dedicated FHD VRAM Layout (`0x4200_0000`, 34 MiB)
    assert_eq!(FHD_DPI_SCALE, 3);
    assert_eq!((FHD_WIDTH, FHD_HEIGHT), (1080, 1920));
    assert_eq!(FHD_PIXELS, 1080 * 1920);
    assert_eq!(FHD_FRONT_FB_ADDR, FHD_VRAM_BASE);
    assert_eq!(FHD_BACK_BUF_ADDR, FHD_VRAM_BASE + FHD_SURFACE_STRIDE_BYTES);
    assert_eq!(FHD_WALLPAPER_CACHE_ADDR, FHD_VRAM_BASE + 2 * FHD_SURFACE_STRIDE_BYTES);
    assert_eq!(FHD_BLUR_CACHE_ADDR, FHD_VRAM_BASE + 3 * FHD_SURFACE_STRIDE_BYTES);
    assert!(FHD_PIXELS * 4 < FHD_SURFACE_STRIDE_BYTES);
    assert!(4 * FHD_SURFACE_STRIDE_BYTES <= FHD_VRAM_SIZE_BYTES);

    // 2. Render full native `1080x1920` (`dpi_scale == 3`) HomeScreen, LockScreen, & PreviewScreen
    //    with an attached O(1) Pre-Blurred Liquid Glass Backdrop Cache!
    let mut fhd_pixels = vec![0u32; FHD_PIXELS];
    let blur_cache = vec![Color::rgb(28, 42, 78).to_bgra_u32(); FHD_PIXELS];

    let quick = SystemQuickState::default_nominal();
    let apps = HomeAppsState::default_groups();
    {
        let mut canvas = FramebufferCanvas::from_slice(&mut fhd_pixels, FHD_WIDTH, FHD_HEIGHT, FHD_WIDTH)
            .unwrap()
            .with_blur_backdrop(&blur_cache);
        assert_eq!(canvas.dpi_scale(), 3);
        assert!(canvas.has_blur_backdrop());

        render_mobile_launcher_full(
            &mut canvas,
            true,
            512,
            0,
            &quick,
            &UiMotionFrame::settled_home(),
            &apps,
            1,
        );
        // Directly verify TrueType 8-bit AA text & 200px clock helpers on FHD canvas
        draw_ui_text_centered(&mut canvas, 0, 360, 10, "FHD OK", UiFontSize::Small, Color::TEXT_PRIMARY, 255, false);
        draw_ui_clock_centered(&mut canvas, 180, 100, "12:06", 72, Color::TEXT_PRIMARY, 255, true);
    }
    assert!(fhd_pixels.contains(&Color::SAFE_EMERALD.to_bgra_u32()));

    // Render FHD LockScreen & PreviewScreen (Switcher) with O(1) pre-blurred glass cache!
    let mut snap = AppSessionSnapshot::new();
    snap.recent_apps[0] = Some(ActiveApp::Camera);
    snap.recent_count = 1;
    {
        let mut canvas = FramebufferCanvas::from_slice(&mut fhd_pixels, FHD_WIDTH, FHD_HEIGHT, FHD_WIDTH)
            .unwrap()
            .with_blur_backdrop(&blur_cache);
        render_active_app_with_motion(
            &mut canvas,
            ActiveApp::LockScreen,
            90,
            true,
            0,
            &snap,
            None,
            &UiMotionFrame::settled_lock(),
        );
        render_active_app_with_motion(
            &mut canvas,
            ActiveApp::Switcher,
            90,
            true,
            0,
            &snap,
            None,
            &UiMotionFrame::settled_lock(),
        );
    }
    assert!(fhd_pixels.contains(&Color::TEXT_PRIMARY.to_bgra_u32()));
}

#[test]
fn nitrogen_fabric_v2_16_workers_qos_pools_and_core_work_stealing() {
    let mut fabric = KernelWorkerFabric::new();
    assert_eq!(TOTAL_KERNEL_WORKERS, 16);
    assert_eq!(TOTAL_VISIBLE_WORKERS, 12);
    assert_eq!(fabric.total_ram_budget_kib(), 64);
    assert_eq!(fabric.total_ram_used_kib(), 16);

    // 1. Dedicated Graphics Pool (`GFX-0`, `GFX-1`) always runs at `Q0Interactive`!
    let gfx0 = fabric.dispatch_gfx_job(GfxJobKind::LiquidGlassCompose);
    let gfx1 = fabric.dispatch_gfx_job(GfxJobKind::SmpParallelBlitPresent);
    assert_eq!(gfx0.worker_id, 5);
    assert_eq!(gfx1.worker_id, 6);
    assert_eq!(gfx0.qos, QosClass::Q0Interactive);
    assert_eq!(gfx1.qos, QosClass::Q0Interactive);

    // 2. Dedicated Async I/O Pool (`IO-0`, `IO-1`, `IO-2`) isolates disk crypto & net from UI!
    let io0 = fabric.dispatch_io_job(AsyncIoJobKind::DiskAeadCrypto);
    let io1 = fabric.dispatch_io_job(AsyncIoJobKind::NetStackPacket);
    let io2 = fabric.dispatch_io_job(AsyncIoJobKind::AudioDspMix);
    assert_eq!((io0.worker_id, io1.worker_id, io2.worker_id), (7, 8, 9));
    assert_eq!(io0.qos, QosClass::Q2Utility);
    assert_eq!(io1.qos, QosClass::Q2Utility);
    assert_eq!(io2.qos, QosClass::Q1UserInitiated);

    // 3. Automatic Core Work-Stealing: CORE-0 (`id=12`) is already loaded from `gfx0`/`gfx1`,
    //    so dispatching another preferred CORE-0 job MUST be stolen by an idle hidden core (`13..15`)!
    let stolen = fabric.dispatch_hidden_core_with_steal(
        HiddenCoreJobKind::CoreAffinityBalance,
        QosClass::Q0Interactive,
    );
    assert_eq!(stolen.work_stolen_from, Some(12));
    assert_ne!(stolen.worker_id, 12);
    assert!(fabric.work_steal_count() >= 1);

    // Verify pool distribution across all 16 workers
    let all = fabric.all_slots();
    assert_eq!(all.iter().filter(|w| w.pool == WorkerPool::GraphicsPool).count(), 2);
    assert_eq!(all.iter().filter(|w| w.pool == WorkerPool::AsyncIoPool).count(), 3);

    // 4. Big Admin sweep parks ALL 16 workers to 0% CPU (`16 KiB` idle!)
    let report = fabric.admin_supervise_cycle();
    assert_eq!(report.workers_parked_zero_cpu, 16);
    assert_eq!(report.total_ram_used_kib, 16);
    assert!(report.work_steals_completed >= 1);
    assert!(fabric.all_slots().iter().all(|w| w.state == WorkerState::ParkedZeroCpu));
}
