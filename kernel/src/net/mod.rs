//! Stage-25 Minimal Zero-Heap Network Stack (Ethernet II, ARP, IPv4, UDP) + AI Spyware Firewall!

pub mod dns;
pub mod firewall;
pub mod https;
pub mod tcp;
pub mod tls13;
pub mod virtio_tls_bridge;
pub mod websocket;
pub mod wifi;

/*
 Akhirnya NitrogenOS punya stack jaringan murni `#![no_std]` tanpa heap (`Ethernet II -> ARP ->
 IPv4 -> UDP`) yang langsung terhubung ke driver hardware `virtio_net` dan dijaga oleh **AI Spyware
 Network Firewall**!
 Dengan stack ringan ini kita bisa:
 1. Mengirim paket **ARP Request** nyata ke gateway QEMU (`10.0.2.2`) & menerima **ARP Reply**!
 2. Membangun & memverifikasi header **IPv4 + Checksum RFC-1071 + UDP** secara presisi!
 3. Memeriksa setiap paket keluar di level kernel untuk menangkap **spyware / pencuri OTP / C2**!

 NOTE: Default subnet QEMU user-mode NAT: HP = `10.0.2.15`, Gateway = `10.0.2.2`, DNS = `10.0.2.3`.
 FUTURE FIX: Tambah state machine TCP + TLS 1.3 ringan & DNS resolver asinkron di tahap berikutnya.
                "Jaringan nyata + firewall anti-spyware di kernel!"
                                                    - 21/11/2026: RozukenZ
 */

pub const ETH_HDR_LEN: usize = 14;
pub const ARP_PKT_LEN: usize = 28;
pub const IPV4_HDR_LEN: usize = 20;
pub const UDP_HDR_LEN: usize = 8;

pub const ETHERTYPE_IPV4: u16 = 0x0800;
pub const ETHERTYPE_ARP: u16 = 0x0806;
pub const IP_PROTO_UDP: u8 = 17;
pub const IP_PROTO_TCP: u8 = 6;

pub const BROADCAST_MAC: [u8; 6] = [0xFF; 6];

/// Strongly-typed IPv4 address (`a.b.c.d`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Addr(pub [u8; 4]);

impl Ipv4Addr {
    pub const PHONE_DEFAULT: Self = Self([10, 0, 2, 15]);
    pub const QEMU_GATEWAY: Self = Self([10, 0, 2, 2]);
    pub const QEMU_DNS: Self = Self([10, 0, 2, 3]);
}

/// Parsed summary of an IPv4 + UDP/TCP Ethernet frame used by the AI Network Firewall.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutboundPacketMeta {
    pub ethertype: u16,
    pub proto: u8,
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub src_port: u16,
    pub dst_port: u16,
    pub payload_len: usize,
}

/// Computes standard RFC-1071 16-bit Internet one's-complement checksum for IPv4 headers.
pub fn ipv4_checksum(header: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut i = 0usize;
    while i + 1 < header.len() {
        let word = u16::from_be_bytes([header[i], header[i + 1]]);
        sum += u32::from(word);
        i += 2;
    }
    if i < header.len() {
        sum += u32::from(header[i]) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Builds a 42-byte Ethernet II + ARP Request frame asking `Who has target_ip? Tell src_ip`.
pub fn build_arp_request(
    src_mac: [u8; 6],
    src_ip: Ipv4Addr,
    target_ip: Ipv4Addr,
    out: &mut [u8],
) -> Option<usize> {
    let total = ETH_HDR_LEN + ARP_PKT_LEN; // 42 bytes
    if out.len() < total {
        return None;
    }
    // Ethernet II header
    out[0..6].copy_from_slice(&BROADCAST_MAC);
    out[6..12].copy_from_slice(&src_mac);
    out[12..14].copy_from_slice(&ETHERTYPE_ARP.to_be_bytes());

    // ARP payload (HTYPE=1 Ethernet, PTYPE=0x0800 IPv4, HLEN=6, PLEN=4, OPER=1 Request)
    let a = ETH_HDR_LEN;
    out[a..a + 2].copy_from_slice(&1u16.to_be_bytes());
    out[a + 2..a + 4].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
    out[a + 4] = 6;
    out[a + 5] = 4;
    out[a + 6..a + 8].copy_from_slice(&1u16.to_be_bytes());
    out[a + 8..a + 14].copy_from_slice(&src_mac);
    out[a + 14..a + 18].copy_from_slice(&src_ip.0);
    out[a + 18..a + 24].copy_from_slice(&[0u8; 6]);
    out[a + 24..a + 28].copy_from_slice(&target_ip.0);
    Some(total)
}

/// Parses an Ethernet II ARP Reply frame, returning `(sender_mac, sender_ip)` if valid!
pub fn parse_arp_reply(frame: &[u8]) -> Option<([u8; 6], Ipv4Addr)> {
    if frame.len() < ETH_HDR_LEN + ARP_PKT_LEN {
        return None;
    }
    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    if ethertype != ETHERTYPE_ARP {
        return None;
    }
    let a = ETH_HDR_LEN;
    let oper = u16::from_be_bytes([frame[a + 6], frame[a + 7]]);
    if oper != 2 {
        return None; // Not an ARP Reply
    }
    let mut mac = [0u8; 6];
    mac.copy_from_slice(&frame[a + 8..a + 14]);
    let ip = Ipv4Addr([frame[a + 14], frame[a + 15], frame[a + 16], frame[a + 17]]);
    Some((mac, ip))
}

/// Builds a complete Ethernet II + IPv4 + UDP frame ready for firewall inspection & VirtIO-Net TX!
#[allow(clippy::too_many_arguments)]
pub fn build_ipv4_udp_frame(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
    out: &mut [u8],
) -> Option<usize> {
    let total = ETH_HDR_LEN + IPV4_HDR_LEN + UDP_HDR_LEN + payload.len();
    if out.len() < total || total > 1514 {
        return None;
    }
    out[0..6].copy_from_slice(&dst_mac);
    out[6..12].copy_from_slice(&src_mac);
    out[12..14].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());

    let ip_off = ETH_HDR_LEN;
    let ip_total_len = (IPV4_HDR_LEN + UDP_HDR_LEN + payload.len()) as u16;
    out[ip_off..ip_off + IPV4_HDR_LEN].fill(0);
    out[ip_off] = 0x45; // IPv4, IHL=5 (20 bytes)
    out[ip_off + 2..ip_off + 4].copy_from_slice(&ip_total_len.to_be_bytes());
    out[ip_off + 8] = 64; // TTL
    out[ip_off + 9] = IP_PROTO_UDP;
    out[ip_off + 12..ip_off + 16].copy_from_slice(&src_ip.0);
    out[ip_off + 16..ip_off + 20].copy_from_slice(&dst_ip.0);
    let csum = ipv4_checksum(&out[ip_off..ip_off + IPV4_HDR_LEN]);
    out[ip_off + 10..ip_off + 12].copy_from_slice(&csum.to_be_bytes());

    let udp_off = ip_off + IPV4_HDR_LEN;
    let udp_len = (UDP_HDR_LEN + payload.len()) as u16;
    out[udp_off..udp_off + 2].copy_from_slice(&src_port.to_be_bytes());
    out[udp_off + 2..udp_off + 4].copy_from_slice(&dst_port.to_be_bytes());
    out[udp_off + 4..udp_off + 6].copy_from_slice(&udp_len.to_be_bytes());
    out[udp_off + 6..udp_off + 8].copy_from_slice(&0u16.to_be_bytes()); // IPv4 UDP checksum optional
    out[udp_off + UDP_HDR_LEN..total].copy_from_slice(payload);
    Some(total)
}

/// Extracts metadata from a raw outbound Ethernet frame in O(1) for the AI Network Firewall!
pub fn parse_outbound_metadata(frame: &[u8]) -> Option<OutboundPacketMeta> {
    if frame.len() < ETH_HDR_LEN {
        return None;
    }
    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    if ethertype == ETHERTYPE_ARP {
        return Some(OutboundPacketMeta {
            ethertype,
            proto: 0,
            src_ip: Ipv4Addr::PHONE_DEFAULT,
            dst_ip: Ipv4Addr::QEMU_GATEWAY,
            src_port: 0,
            dst_port: 0,
            payload_len: 0,
        });
    }
    if ethertype != ETHERTYPE_IPV4 || frame.len() < ETH_HDR_LEN + IPV4_HDR_LEN + UDP_HDR_LEN {
        return None;
    }
    let ip = ETH_HDR_LEN;
    let proto = frame[ip + 9];
    let src_ip = Ipv4Addr([frame[ip + 12], frame[ip + 13], frame[ip + 14], frame[ip + 15]]);
    let dst_ip = Ipv4Addr([frame[ip + 16], frame[ip + 17], frame[ip + 18], frame[ip + 19]]);
    let l4 = ip + IPV4_HDR_LEN;
    let src_port = u16::from_be_bytes([frame[l4], frame[l4 + 1]]);
    let dst_port = u16::from_be_bytes([frame[l4 + 2], frame[l4 + 3]]);
    let payload_len = frame.len().saturating_sub(l4 + UDP_HDR_LEN);

    Some(OutboundPacketMeta {
        ethertype,
        proto,
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        payload_len,
    })
}

/// Stage-27: Extracts the UDP payload slice from an inbound Ethernet II + IPv4 + UDP frame
/// matching `expected_dst_port` (handling variable IPv4 `IHL >= 5` headers safely!).
pub fn parse_inbound_udp(frame: &[u8], expected_dst_port: u16) -> Option<&[u8]> {
    if frame.len() < ETH_HDR_LEN + IPV4_HDR_LEN + UDP_HDR_LEN {
        return None;
    }
    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    if ethertype != ETHERTYPE_IPV4 {
        return None;
    }
    let ip = ETH_HDR_LEN;
    let ihl_bytes = usize::from(frame[ip] & 0x0F) * 4;
    if ihl_bytes < IPV4_HDR_LEN || frame[ip + 9] != IP_PROTO_UDP {
        return None;
    }
    let udp_off = ip + ihl_bytes;
    if frame.len() < udp_off + UDP_HDR_LEN {
        return None;
    }
    let dst_port = u16::from_be_bytes([frame[udp_off + 2], frame[udp_off + 3]]);
    if dst_port != expected_dst_port {
        return None;
    }
    let udp_len = usize::from(u16::from_be_bytes([frame[udp_off + 4], frame[udp_off + 5]]));
    if udp_len < UDP_HDR_LEN || udp_off + udp_len > frame.len() {
        return None;
    }
    Some(&frame[udp_off + UDP_HDR_LEN..udp_off + udp_len])
}
