use nitrogen_kernel::boot::{BootArch, BootInfo};
use nitrogen_kernel::net::firewall::{FirewallVerdict, NetAppContext, NetworkFirewall};
use nitrogen_kernel::net::{
    build_arp_request, build_ipv4_udp_frame, ipv4_checksum, parse_arp_reply,
    parse_outbound_metadata, Ipv4Addr, ETHERTYPE_ARP, ETHERTYPE_IPV4, ETH_HDR_LEN, IPV4_HDR_LEN,
    IP_PROTO_UDP,
};
use nitrogen_kernel::security::policy::{BinaryOrigin, ProcessId};
use nitrogen_kernel::shell::{dispatch_command, ShellAction};

/*
 Suite Uji Integrasi Stage-25 (VirtIO-Net Stack + AI Spyware Network Firewall):
 Memastikan frame Ethernet II / ARP / IPv4 (checksum RFC-1071) / UDP terbentuk secara presisi
 byte-demi-byte, seluruh aturan AI Spyware Firewall (Radio Kill-Switch, Sideload Foreground Allow,
 Background Exfil Block, & Spyware C2 Port/Payload Quarantine) bekerja akurat, dan perintah
 `net`, `arp-ping`, serta `demo-firewall` berjalan bersih di `NitrogenSH`!

 NOTE: Pengujian hardware live ARP Reply ke router 10.0.2.2 dilakukan langsung di QEMU ARM64.
 FUTURE FIX: Tambah uji TCP 3-way handshake & DNS parser saat Stage-27+ hadir.
                "Paket valid 100%, spyware C2 langsung ketangkap!"
                                                    - 21/11/2026: RozukenZ
 */

#[test]
fn arp_request_build_and_reply_parse_roundtrip() {
    let phone_mac = [0x52, 0x54, 0x00, 0x4E, 0x4F, 0x53];
    let gw_mac = [0x52, 0x55, 0x0A, 0x00, 0x02, 0x02];
    let mut buf = [0u8; 64];

    let len = build_arp_request(
        phone_mac,
        Ipv4Addr::PHONE_DEFAULT,
        Ipv4Addr::QEMU_GATEWAY,
        &mut buf,
    )
    .expect("42-byte ARP request must build cleanly");
    assert_eq!(len, 42);
    assert_eq!(&buf[0..6], &[0xFF; 6]);
    assert_eq!(&buf[6..12], &phone_mac);
    assert_eq!(u16::from_be_bytes([buf[12], buf[13]]), ETHERTYPE_ARP);
    // Request (OPER=1) must NOT parse as an ARP Reply
    assert!(parse_arp_reply(&buf[..len]).is_none());

    // Forge a valid Gateway ARP Reply (OPER=2) and verify exact extraction
    let mut reply = [0u8; 42];
    reply[0..6].copy_from_slice(&phone_mac);
    reply[6..12].copy_from_slice(&gw_mac);
    reply[12..14].copy_from_slice(&ETHERTYPE_ARP.to_be_bytes());
    let a = ETH_HDR_LEN;
    reply[a..a + 2].copy_from_slice(&1u16.to_be_bytes());
    reply[a + 2..a + 4].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
    reply[a + 4] = 6;
    reply[a + 5] = 4;
    reply[a + 6..a + 8].copy_from_slice(&2u16.to_be_bytes()); // Reply
    reply[a + 8..a + 14].copy_from_slice(&gw_mac);
    reply[a + 14..a + 18].copy_from_slice(&Ipv4Addr::QEMU_GATEWAY.0);
    reply[a + 18..a + 24].copy_from_slice(&phone_mac);
    reply[a + 24..a + 28].copy_from_slice(&Ipv4Addr::PHONE_DEFAULT.0);

    let (parsed_mac, parsed_ip) = parse_arp_reply(&reply).expect("valid ARP reply must parse");
    assert_eq!(parsed_mac, gw_mac);
    assert_eq!(parsed_ip, Ipv4Addr::QEMU_GATEWAY);
}

#[test]
fn ipv4_udp_frame_has_valid_rfc1071_checksum_and_metadata() {
    let src_mac = [0x52, 0x54, 0x00, 0x4E, 0x4F, 0x53];
    let dst_mac = [0x52, 0x55, 0x0A, 0x00, 0x02, 0x02];
    let payload = b"NITROGENOS_STAGE25_PACKET";
    let mut frame = [0u8; 128];

    let len = build_ipv4_udp_frame(
        src_mac,
        dst_mac,
        Ipv4Addr::PHONE_DEFAULT,
        Ipv4Addr::QEMU_DNS,
        49152,
        53,
        payload,
        &mut frame,
    )
    .expect("IPv4/UDP frame must build");

    assert_eq!(len, ETH_HDR_LEN + IPV4_HDR_LEN + 8 + payload.len());
    // RFC-1071 property: recomputing checksum over a complete valid IPv4 header yields 0!
    assert_eq!(
        ipv4_checksum(&frame[ETH_HDR_LEN..ETH_HDR_LEN + IPV4_HDR_LEN]),
        0
    );

    let meta = parse_outbound_metadata(&frame[..len]).expect("metadata must parse");
    assert_eq!(meta.ethertype, ETHERTYPE_IPV4);
    assert_eq!(meta.proto, IP_PROTO_UDP);
    assert_eq!(meta.src_ip, Ipv4Addr::PHONE_DEFAULT);
    assert_eq!(meta.dst_ip, Ipv4Addr::QEMU_DNS);
    assert_eq!(meta.src_port, 49152);
    assert_eq!(meta.dst_port, 53);
    assert_eq!(meta.payload_len, payload.len());
}

#[test]
fn ai_network_firewall_enforces_freedom_privacy_and_spyware_halt() {
    let src_mac = [0x52, 0x54, 0x00, 0x4E, 0x4F, 0x53];
    let dst_mac = [0x52, 0x55, 0x0A, 0x00, 0x02, 0x02];
    let mut buf = [0u8; 512];
    let mut fw = NetworkFirewall::new();

    // 1. Sideloaded app in foreground -> HTTPS :443 MUST be allowed (Android freedom!)
    let n1 = build_ipv4_udp_frame(
        src_mac,
        dst_mac,
        Ipv4Addr::PHONE_DEFAULT,
        Ipv4Addr::QEMU_GATEWAY,
        50000,
        443,
        b"HELLO_HTTPS",
        &mut buf,
    )
    .unwrap();
    let m1 = parse_outbound_metadata(&buf[..n1]).unwrap();
    let fg_sideload = NetAppContext {
        pid: ProcessId(101),
        origin: BinaryOrigin::Sideloaded,
        background_mode: false,
        bg_net_permitted: false,
    };
    assert_eq!(fw.inspect_outbound(&fg_sideload, &m1), FirewallVerdict::Allow);

    // 2. Background app without opt-in permission -> blocked cleanly
    let bg_denied = NetAppContext {
        pid: ProcessId(202),
        origin: BinaryOrigin::Sideloaded,
        background_mode: true,
        bg_net_permitted: false,
    };
    assert_eq!(
        fw.inspect_outbound(&bg_denied, &m1),
        FirewallVerdict::BlockBackgroundExfiltration
    );

    // 3. Background app WITH opt-in permission on standard port -> allowed!
    let bg_allowed = NetAppContext {
        pid: ProcessId(203),
        origin: BinaryOrigin::Sideloaded,
        background_mode: true,
        bg_net_permitted: true,
    };
    assert_eq!(fw.inspect_outbound(&bg_allowed, &m1), FirewallVerdict::Allow);

    // 4. Spyware phoning home to C2 reverse-shell port :4444 -> Halt & Quarantine!
    let n_c2 = build_ipv4_udp_frame(
        src_mac,
        dst_mac,
        Ipv4Addr::PHONE_DEFAULT,
        Ipv4Addr([198, 51, 100, 77]),
        51111,
        4444,
        b"OTP_STEAL",
        &mut buf,
    )
    .unwrap();
    let m_c2 = parse_outbound_metadata(&buf[..n_c2]).unwrap();
    assert!(matches!(
        fw.inspect_outbound(&fg_sideload, &m_c2),
        FirewallVerdict::HaltAndQuarantineSpyware { .. }
    ));

    // 5. Unsigned background app sending large (>=256B) payload to non-standard port -> Quarantine!
    let big_payload = [0xAAu8; 300];
    let n_exfil = build_ipv4_udp_frame(
        src_mac,
        dst_mac,
        Ipv4Addr::PHONE_DEFAULT,
        Ipv4Addr([198, 51, 100, 88]),
        52222,
        9001,
        &big_payload,
        &mut buf,
    )
    .unwrap();
    let m_exfil = parse_outbound_metadata(&buf[..n_exfil]).unwrap();
    let unsigned_bg = NetAppContext {
        pid: ProcessId(303),
        origin: BinaryOrigin::UnknownUnsigned,
        background_mode: true,
        bg_net_permitted: false,
    };
    assert!(matches!(
        fw.inspect_outbound(&unsigned_bg, &m_exfil),
        FirewallVerdict::HaltAndQuarantineSpyware { .. }
    ));

    // 6. Radio kill switch (Airplane mode) blocks EVERYTHING including foreground HTTPS
    fw.radio_enabled = false;
    assert_eq!(
        fw.inspect_outbound(&fg_sideload, &m1),
        FirewallVerdict::BlockRadioOff
    );
    assert_eq!(fw.packets_allowed, 2);
    assert_eq!(fw.packets_blocked, 4);
    assert_eq!(fw.spyware_quarantined, 2);
}

#[test]
fn shell_dispatches_stage25_network_and_firewall_commands() {
    let boot = BootInfo::minimal(BootArch::AArch64);
    assert_eq!(dispatch_command("net", &boot, 0), ShellAction::Continue);
    assert_eq!(dispatch_command("arp-ping", &boot, 0), ShellAction::Continue);
    assert_eq!(
        dispatch_command("demo-firewall", &boot, 0),
        ShellAction::Continue
    );
}
