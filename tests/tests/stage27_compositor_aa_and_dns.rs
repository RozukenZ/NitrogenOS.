use nitrogen_kernel::boot::{BootArch, BootInfo};
use nitrogen_kernel::drivers::font::glyph_8x8;
use nitrogen_kernel::drivers::framebuffer::{Color, FramebufferCanvas};
use nitrogen_kernel::drivers::ramfb;
use nitrogen_kernel::net::dns::{build_dns_a_query, parse_dns_a_response, DNS_PORT};
use nitrogen_kernel::net::firewall::{FirewallVerdict, NetworkFirewall};
use nitrogen_kernel::net::{build_ipv4_udp_frame, parse_inbound_udp, Ipv4Addr};
use nitrogen_kernel::shell::{dispatch_command, ShellAction};

/*
 Suite Uji Integrasi Stage-27 (Double-Buffered AA UI Compositor + RFC-1035 DNS Client):
 Memastikan:
 1. Supersampling bilinear anti-aliasing (`sample_glyph_smooth_alpha`) menghasilkan nilai alpha
    gradasi halus (`1..=254`, bukan sekadar blok kasar 0/255!) pada huruf melengkung seperti `'O'`,
    dan `draw_text_scaled_shadow` + sudut `fill_rounded_rect_alpha` ter-anti-aliasing mulus.
 2. `ramfb::compositor_stats()` melaporkan Double-Buffering aktif (`900 KiB` back buffer).
 3. Encoder & parser DNS RFC-1035 (`build_dns_a_query` / `parse_dns_a_response` dengan compression
    pointer `0xC0 0x0C`) + `parse_inbound_udp` berfungsi 100% akurat.
 4. AI Spyware DNS Reputation Filter memblokir domain C2/OTP-stealer (`steal-otp.xyz`, `evil-c2`)
    sambil mengizinkan domain normal (`google.com`), dan `ui-stats` / `dns` bekerja di `NitrogenSH`.

 NOTE: Resolve domain internet sungguhan (`dns google.com`) diuji live di QEMU ARM64!
 FUTURE FIX: Tambah uji TCP 3-way handshake & TLS client di tahap jaringan lanjutan.
                "Visual flagship mulus + DNS live siap tempur!"
                                                    - 21/11/2026: RozukenZ
 */

#[test]
fn smooth_aa_glyph_and_rounded_corners_produce_intermediate_edge_blending() {
    let o_glyph = glyph_8x8('O');
    let mut saw_partial_alpha = false;
    let mut saw_solid_alpha = false;
    for oy in 0..(8 * 4) {
        for ox in 0..(8 * 4) {
            let a = FramebufferCanvas::sample_glyph_smooth_alpha(&o_glyph, ox, oy, 4);
            if a > 0 && a < 255 {
                saw_partial_alpha = true;
            }
            if a == 255 {
                saw_solid_alpha = true;
            }
        }
    }
    assert!(saw_solid_alpha, "scaled glyph core must stay razor-sharp solid");
    assert!(
        saw_partial_alpha,
        "curved 'O' edges must produce smooth anti-aliased intermediate alpha values"
    );

    // Verify shadowed AA scaled clock + AA rounded squircle render without out-of-bounds
    let mut fb = vec![Color::NITROGEN_BG.to_bgra_u32(); 180 * 80];
    let mut canvas = FramebufferCanvas::from_slice(&mut fb, 180, 80, 180).unwrap();
    canvas.fill_rounded_rect(4, 4, 60, 60, 14, Color::NITROGEN_ACCENT);
    canvas.draw_text_scaled_shadow(72, 16, "12:06", 3, Color::TEXT_PRIMARY);

    // Check that anti-aliased rounded corner blended intermediate pixels between BG and ACCENT
    let bg_px = Color::NITROGEN_BG.to_bgra_u32();
    let fg_px = Color::NITROGEN_ACCENT.to_bgra_u32();
    let mut corner_aa_pixels = 0usize;
    for y in 4..18 {
        for x in 4..18 {
            let px = canvas.get_pixel(x, y).unwrap();
            if px != bg_px && px != fg_px {
                corner_aa_pixels += 1;
            }
        }
    }
    assert!(
        corner_aa_pixels > 0,
        "rounded squircle corner must have smooth anti-aliased rim pixels"
    );

    let stats = ramfb::compositor_stats();
    assert!(stats.double_buffered);
    assert!(stats.aa_typography_and_corners);
    assert_eq!(stats.back_buffer_kib, 900);
}

#[test]
fn dns_rfc1035_query_compression_reply_and_inbound_udp_roundtrip() {
    let txid = 0x27AB;
    let mut query = [0u8; 128];
    let qlen = build_dns_a_query(txid, "google.com", &mut query).expect("DNS query must encode");

    // Verify QNAME encoding: \x06google\x03com\x00
    assert_eq!(query[12], 6);
    assert_eq!(&query[13..19], b"google");
    assert_eq!(query[19], 3);
    assert_eq!(&query[20..23], b"com");
    assert_eq!(query[23], 0);

    // Build a realistic RFC-1035 DNS Answer reusing the question + `0xC0 0x0C` compression pointer!
    let mut reply = [0u8; 256];
    reply[..qlen].copy_from_slice(&query[..qlen]);
    reply[2..4].copy_from_slice(&0x8180u16.to_be_bytes()); // QR=1, RD=1, RA=1, RCODE=0
    reply[6..8].copy_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
    let mut p = qlen;
    reply[p..p + 2].copy_from_slice(&[0xC0, 0x0C]); // Name pointer -> offset 12 ("google.com")
    reply[p + 2..p + 4].copy_from_slice(&1u16.to_be_bytes()); // TYPE=A
    reply[p + 4..p + 6].copy_from_slice(&1u16.to_be_bytes()); // CLASS=IN
    reply[p + 6..p + 10].copy_from_slice(&300u32.to_be_bytes()); // TTL=300s
    reply[p + 10..p + 12].copy_from_slice(&4u16.to_be_bytes()); // RDLENGTH=4
    reply[p + 12..p + 16].copy_from_slice(&[142, 250, 190, 78]); // Resolved IPv4!
    p += 16;

    // Wrap DNS response inside a full Ethernet II + IPv4 + UDP frame and verify `parse_inbound_udp`!
    let mut eth = [0u8; 512];
    let eth_len = build_ipv4_udp_frame(
        [0x52, 0x55, 0x0A, 0x00, 0x02, 0x02],
        [0x52, 0x54, 0x00, 0x4E, 0x4F, 0x53],
        Ipv4Addr::QEMU_DNS,
        Ipv4Addr::PHONE_DEFAULT,
        DNS_PORT,
        54123,
        &reply[..p],
        &mut eth,
    )
    .unwrap();

    let udp_body = parse_inbound_udp(&eth[..eth_len], 54123).expect("inbound UDP must extract");
    let resolved = parse_dns_a_response(udp_body, txid).expect("DNS A record must parse");
    assert_eq!(resolved, Ipv4Addr([142, 250, 190, 78]));
    assert!(parse_dns_a_response(udp_body, 0x9999).is_none());
}

#[test]
fn ai_dns_firewall_and_stage27_shell_commands_work_cleanly() {
    let mut fw = NetworkFirewall::new();
    assert_eq!(fw.inspect_dns_query("google.com"), FirewallVerdict::Allow);
    assert_eq!(fw.inspect_dns_query("example.com"), FirewallVerdict::Allow);
    assert!(matches!(
        fw.inspect_dns_query("api.steal-otp.xyz"),
        FirewallVerdict::HaltAndQuarantineSpyware { .. }
    ));
    assert!(matches!(
        fw.inspect_dns_query("bot.EVIL-C2.test"),
        FirewallVerdict::HaltAndQuarantineSpyware { .. }
    ));
    assert_eq!(fw.spyware_quarantined, 2);

    fw.radio_enabled = false;
    assert_eq!(
        fw.inspect_dns_query("google.com"),
        FirewallVerdict::BlockRadioOff
    );

    let boot = BootInfo::minimal(BootArch::AArch64);
    assert_eq!(dispatch_command("ui-stats", &boot, 0), ShellAction::Continue);
    assert_eq!(
        dispatch_command("dns google.com", &boot, 0),
        ShellAction::Continue
    );
    assert_eq!(
        dispatch_command("dns steal-otp.xyz", &boot, 0),
        ShellAction::Continue
    );
}
