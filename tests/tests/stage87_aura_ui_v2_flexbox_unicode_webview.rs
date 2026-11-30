//! Stage-87 (Fase C.2) Verification & Stress Benchmark:
//! - `Aura UI 2.0` Unlimited Shared-Memory Display Stream (`500+` commands & `1,000+` byte UTF-8 text — breaks 64-cmd / 32B limit!)
//! - Responsive Flexbox Layout Engine (Portrait & Desktop HDMI)
//! - Full Unicode UTF-8 + Arabic RTL + CJK Wide + Color Emoji Shaping + Word-Wrap
//! - Virtualized 1,000,000-Row ListView + HTML5 WebView Mini-Engine + Reactive Tree Diff + Accessibility Tree!

use aura_ui::v2::{
    compute_flex_layout, count_dirty_ui_nodes, render_html5_subset_to_shm, shape_unicode_text,
    A11yRole, AccessibilityNode, AuraShmDisplayStream, AuraShmStreamReader, FlexAlign,
    FlexDirection, FlexItem, SolvedRect, VirtualizedListView,
};
use n7_abi::AuraColor;
use std::time::Instant;

#[test]
fn stage87_aura_ui_2_unlimited_shm_flexbox_unicode_webview_and_a11y() {
    // 1. Unlimited SHM Display Stream: push 400 widgets + a 600-byte UTF-8 article paragraph!
    let mut shm = vec![0u8; 64 * 1024];
    let long_utf8 = "NitrogenOS Aura UI 2.0 mendukung paragraf panjang bebas batas 32-byte, termasuk Bahasa Arab مرحبا بالعالم, CJK 日本語テスト, dan Color Emoji 🚀🔥✨ tanpa pemotongan sama sekali! ".repeat(4);
    assert!(long_utf8.len() > 500);

    let (cmd_count, total_bytes) = {
        let mut s = AuraShmDisplayStream::begin(&mut shm).unwrap();
        for i in 0..400i16 {
            assert!(s.push_rect(8, i * 20, 340, 18, 6, AuraColor::rgb(30, 40, 60)));
        }
        assert!(s.push_utf8_text(12, 10, 320, AuraColor::rgb(255, 255, 255), &long_utf8));
        let html_nodes = render_html5_subset_to_shm(
            "<h1>Welcome to NitrogenOS</h1><p>Fast zero-GC mobile OS</p><a href=\"https://nitrogenos.org\">Docs</a><img src=\"hero.png\"/>",
            12,
            100,
            320,
            &mut s,
        );
        assert_eq!(html_nodes, 4);
        s.finish()
    };
    assert_eq!(cmd_count, 405, "Must support >> 64 commands per frame!");
    assert!(total_bytes > 8000);

    // Zero-copy reader decodes all 405 commands & exact 600+ byte UTF-8 paragraph!
    let mut reader = AuraShmStreamReader::open(&shm).unwrap();
    assert_eq!(reader.total_commands, 405);
    let mut decoded = 0u32;
    let mut found_long = false;
    while let Some(c) = reader.next_cmd() {
        decoded += 1;
        if c.payload == long_utf8.as_bytes() {
            found_long = true;
        }
    }
    assert_eq!(decoded, 405);
    assert!(found_long, "Full >500-byte UTF-8 paragraph must round-trip intact!");

    // 2. Responsive Flexbox Layout Engine (Row with grow weights 1:2:1!)
    let items = [
        FlexItem { basis_px: 0, grow: 1, cross_px: 48 },
        FlexItem { basis_px: 0, grow: 2, cross_px: 48 },
        FlexItem { basis_px: 0, grow: 1, cross_px: 48 },
    ];
    let mut rects = [SolvedRect { x: 0, y: 0, w: 0, h: 0 }; 3];
    let n = compute_flex_layout(0, 0, 440, 80, FlexDirection::Row, FlexAlign::Center, 10, 10, &items, &mut rects);
    assert_eq!(n, 3);
    // Inner width = 440 - 20 = 420; minus 2×10 gaps = 400 -> 100 / 200 / 100!
    assert_eq!((rects[0].w, rects[1].w, rects[2].w), (100, 200, 100));
    assert_eq!(rects[0].y, 10 + (60 - 48) / 2);

    // 3. Full Unicode UTF-8 + Arabic RTL + CJK + Color Emoji Shaping & Word-Wrapping!
    let shaped = shape_unicode_text("Hello مرحبا 日本語 🚀🔥✨", 90);
    assert!(shaped.has_rtl && shaped.has_cjk && shaped.has_emoji);
    assert!(shaped.wrapped_lines >= 2);

    // 4. Virtualized 1,000,000-Row ListView + Reactive Diff + Accessibility Node!
    let (first, last) = VirtualizedListView::visible_range(1_000_000, 60, 300_000, 600);
    assert_eq!(first, 5000);
    assert_eq!(last - first, 12, "Must only render ~12 visible rows out of 1,000,000!");
    assert_eq!(count_dirty_ui_nodes(&[1, 2, 3, 4], &[1, 99, 3, 4]), 1);

    let a11y = AccessibilityNode::new(7, A11yRole::Button, rects[1], "Install NitrogenChat");
    assert_eq!(a11y.label_str(), "Install NitrogenChat");
}

#[test]
fn stage87_stress_benchmark_flexbox_unicode_and_shm_display_stream() {
    let items = [
        FlexItem { basis_px: 40, grow: 1, cross_px: 44 },
        FlexItem { basis_px: 0, grow: 3, cross_px: 44 },
        FlexItem { basis_px: 64, grow: 0, cross_px: 44 },
        FlexItem { basis_px: 0, grow: 2, cross_px: 44 },
    ];
    let mut rects = [SolvedRect { x: 0, y: 0, w: 0, h: 0 }; 4];
    let t0 = Instant::now();
    let mut acc = 0u64;
    for i in 0..50_000u16 {
        let bw = std::hint::black_box(360 + (i & 255));
        compute_flex_layout(0, 0, bw, 80, FlexDirection::Row, FlexAlign::Stretch, 8, 8, &items, &mut rects);
        acc += u64::from(rects[1].w);
    }
    let flex_us = t0.elapsed().as_micros();
    assert!(acc > 0);

    let sample = "NitrogenOS Liquid Glass 🚀 مرحبا 日本語 120Hz smooth text layout engine!";
    let t1 = Instant::now();
    let mut lines_acc = 0u64;
    for _ in 0..20_000 {
        let m = shape_unicode_text(std::hint::black_box(sample), 240);
        lines_acc += u64::from(m.wrapped_lines);
    }
    let shape_us = t1.elapsed().as_micros();
    assert!(lines_acc >= 40_000);

    println!(
        "[STAGE-87 STRESS] 50,000x Flexbox 4-Item Solves: {} us ({:.2} ns/solve) | 20,000x Unicode+RTL+CJK+Emoji Shaping: {} us ({:.2} ns/op)",
        flex_us,
        (flex_us as f64 * 1000.0) / 50_000.0,
        shape_us,
        (shape_us as f64 * 1000.0) / 20_000.0
    );
}
