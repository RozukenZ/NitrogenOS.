//! Stage-57: Real Zero-Heap RFC-793 **TCP 3-Way Handshake** & **HTTP/1.1 Client**!
//!
//! Runs directly over NitrogenOS `VirtIO-Net` Ethernet II + IPv4 frames (`#![no_std]`, ZERO heap):
//! - RFC-1071 IPv4 + TCP Pseudo-Header 16-bit checksum
//! - Full client state machine: `Closed -> SynSent -> Established -> FinWait -> Closed`
//! - Builds `SYN`, validates `SYN+ACK`, transmits `ACK`, sends HTTP/1.1 `GET` (`PSH+ACK`),
//!   parses HTTP status code (`200`, `301`, `404`, etc.) + response body snippet, and sends `FIN+ACK`!

use crate::net::{
    ipv4_checksum, Ipv4Addr, ETHERTYPE_IPV4, ETH_HDR_LEN, IPV4_HDR_LEN, IP_PROTO_TCP,
};

pub const TCP_HDR_LEN: usize = 20;
pub const HTTP_PORT: u16 = 80;

pub const TCP_FLAG_FIN: u8 = 0x01;
pub const TCP_FLAG_SYN: u8 = 0x02;
pub const TCP_FLAG_RST: u8 = 0x04;
pub const TCP_FLAG_PSH: u8 = 0x08;
pub const TCP_FLAG_ACK: u8 = 0x10;

/// RFC-793 client connection state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpConnState {
    Closed,
    SynSent,
    Established,
    FinWait,
}

/// Decoded inbound TCP segment view (zero-copy slice into RX Ethernet buffer!).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedTcpSegment<'a> {
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub src_port: u16,
    pub dst_port: u16,
    pub seq_num: u32,
    pub ack_num: u32,
    pub flags: u8,
    pub window: u16,
    pub payload: &'a [u8],
}

/// Parsed HTTP/1.1 response header & body preview (zero-heap fixed buffer).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttpResponsePreview {
    pub status_code: u16,
    pub total_bytes_received: usize,
    pub body_len: usize,
    pub body_preview: [u8; 128],
}

impl HttpResponsePreview {
    pub const fn empty() -> Self {
        Self {
            status_code: 0,
            total_bytes_received: 0,
            body_len: 0,
            body_preview: [0u8; 128],
        }
    }

    pub fn body_str(&self) -> &str {
        core::str::from_utf8(&self.body_preview[..self.body_len]).unwrap_or("")
    }
}

/// Computes RFC-793/RFC-1071 TCP checksum including the 12-byte IPv4 pseudo-header.
pub fn tcp_ipv4_checksum(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    tcp_segment: &[u8],
) -> u16 {
    let mut sum = 0u32;
    // IPv4 Pseudo-Header: src_ip (4), dst_ip (4), zero+proto (2), tcp_len (2)
    sum += u32::from(u16::from_be_bytes([src_ip.0[0], src_ip.0[1]]));
    sum += u32::from(u16::from_be_bytes([src_ip.0[2], src_ip.0[3]]));
    sum += u32::from(u16::from_be_bytes([dst_ip.0[0], dst_ip.0[1]]));
    sum += u32::from(u16::from_be_bytes([dst_ip.0[2], dst_ip.0[3]]));
    sum += u32::from(IP_PROTO_TCP);
    sum += tcp_segment.len() as u32;

    let mut i = 0usize;
    while i + 1 < tcp_segment.len() {
        let word = u16::from_be_bytes([tcp_segment[i], tcp_segment[i + 1]]);
        sum += u32::from(word);
        i += 2;
    }
    if i < tcp_segment.len() {
        sum += u32::from(tcp_segment[i]) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Builds a complete Ethernet II + IPv4 + TCP frame into `out`, returning total frame bytes.
#[allow(clippy::too_many_arguments)]
pub fn build_ipv4_tcp_frame(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    seq_num: u32,
    ack_num: u32,
    flags: u8,
    window: u16,
    payload: &[u8],
    out: &mut [u8],
) -> Option<usize> {
    let tcp_len = TCP_HDR_LEN.checked_add(payload.len())?;
    let ip_total_len = IPV4_HDR_LEN.checked_add(tcp_len)?;
    let eth_total_len = ETH_HDR_LEN.checked_add(ip_total_len)?;
    if eth_total_len > out.len() || ip_total_len > u16::MAX as usize {
        return None;
    }

    // 1. Ethernet II Header (14 bytes)
    out[0..6].copy_from_slice(&dst_mac);
    out[6..12].copy_from_slice(&src_mac);
    out[12..14].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());

    // 2. IPv4 Header (20 bytes)
    let ip = ETH_HDR_LEN;
    out[ip] = 0x45; // IPv4, IHL=5 (20B)
    out[ip + 1] = 0;
    out[ip + 2..ip + 4].copy_from_slice(&(ip_total_len as u16).to_be_bytes());
    out[ip + 4..ip + 6].copy_from_slice(&(seq_num as u16).to_be_bytes());
    out[ip + 6..ip + 8].copy_from_slice(&0x4000u16.to_be_bytes()); // Don't Fragment
    out[ip + 8] = 64; // TTL
    out[ip + 9] = IP_PROTO_TCP;
    out[ip + 10..ip + 12].copy_from_slice(&[0, 0]);
    out[ip + 12..ip + 16].copy_from_slice(&src_ip.0);
    out[ip + 16..ip + 20].copy_from_slice(&dst_ip.0);
    let ip_cksum = ipv4_checksum(&out[ip..ip + IPV4_HDR_LEN]);
    out[ip + 10..ip + 12].copy_from_slice(&ip_cksum.to_be_bytes());

    // 3. TCP Header (20 bytes) + Payload
    let t = ip + IPV4_HDR_LEN;
    out[t..t + 2].copy_from_slice(&src_port.to_be_bytes());
    out[t + 2..t + 4].copy_from_slice(&dst_port.to_be_bytes());
    out[t + 4..t + 8].copy_from_slice(&seq_num.to_be_bytes());
    out[t + 8..t + 12].copy_from_slice(&ack_num.to_be_bytes());
    out[t + 12] = 0x50; // Data Offset = 5 words (20B)
    out[t + 13] = flags;
    out[t + 14..t + 16].copy_from_slice(&window.to_be_bytes());
    out[t + 16..t + 18].copy_from_slice(&[0, 0]); // checksum placeholder
    out[t + 18..t + 20].copy_from_slice(&[0, 0]); // urgent ptr
    out[t + TCP_HDR_LEN..t + tcp_len].copy_from_slice(payload);

    let tcp_cksum = tcp_ipv4_checksum(src_ip, dst_ip, &out[t..t + tcp_len]);
    out[t + 16..t + 18].copy_from_slice(&tcp_cksum.to_be_bytes());
    Some(eth_total_len)
}

/// Parses an inbound Ethernet II + IPv4 + TCP frame and verifies its destination port & checksum!
pub fn parse_inbound_tcp<'a>(
    frame: &'a [u8],
    expected_dst_port: u16,
) -> Option<ParsedTcpSegment<'a>> {
    if frame.len() < ETH_HDR_LEN + IPV4_HDR_LEN + TCP_HDR_LEN {
        return None;
    }
    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    if ethertype != ETHERTYPE_IPV4 {
        return None;
    }
    let ip = ETH_HDR_LEN;
    if (frame[ip] >> 4) != 4 || frame[ip + 9] != IP_PROTO_TCP {
        return None;
    }
    let ihl = usize::from(frame[ip] & 0x0F) * 4;
    let ip_total_len = usize::from(u16::from_be_bytes([frame[ip + 2], frame[ip + 3]]));
    if ihl < IPV4_HDR_LEN || ip_total_len < ihl + TCP_HDR_LEN {
        return None;
    }
    let ip_end = ip.checked_add(ip_total_len)?;
    if ip_end > frame.len() {
        return None;
    }

    let src_ip = Ipv4Addr([frame[ip + 12], frame[ip + 13], frame[ip + 14], frame[ip + 15]]);
    let dst_ip = Ipv4Addr([frame[ip + 16], frame[ip + 17], frame[ip + 18], frame[ip + 19]]);
    let t = ip + ihl;
    let tcp_slice = &frame[t..ip_end];
    if tcp_slice.len() < TCP_HDR_LEN {
        return None;
    }

    let src_port = u16::from_be_bytes([tcp_slice[0], tcp_slice[1]]);
    let dst_port = u16::from_be_bytes([tcp_slice[2], tcp_slice[3]]);
    if dst_port != expected_dst_port {
        return None;
    }
    let data_offset = usize::from(tcp_slice[12] >> 4) * 4;
    if data_offset < TCP_HDR_LEN || data_offset > tcp_slice.len() {
        return None;
    }
    // Verify RFC-1071 TCP checksum == 0 (when summed over entire segment including checksum field)
    if tcp_ipv4_checksum(src_ip, dst_ip, tcp_slice) != 0 {
        return None;
    }

    Some(ParsedTcpSegment {
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        seq_num: u32::from_be_bytes([tcp_slice[4], tcp_slice[5], tcp_slice[6], tcp_slice[7]]),
        ack_num: u32::from_be_bytes([tcp_slice[8], tcp_slice[9], tcp_slice[10], tcp_slice[11]]),
        flags: tcp_slice[13],
        window: u16::from_be_bytes([tcp_slice[14], tcp_slice[15]]),
        payload: &tcp_slice[data_offset..],
    })
}

/// Zero-heap RFC-793 TCP Client State Machine driving 3-way handshake + HTTP/1.1 request/response.
pub struct TcpClientState {
    pub state: TcpConnState,
    pub src_mac: [u8; 6],
    pub dst_mac: [u8; 6],
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub src_port: u16,
    pub dst_port: u16,
    pub local_seq: u32,
    pub remote_seq: u32,
    pub window: u16,
}

impl TcpClientState {
    pub const fn new(
        src_mac: [u8; 6],
        dst_mac: [u8; 6],
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        isn: u32,
    ) -> Self {
        Self {
            state: TcpConnState::Closed,
            src_mac,
            dst_mac,
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            local_seq: isn,
            remote_seq: 0,
            window: 8192,
        }
    }

    /// Step 1 of 3-Way Handshake: builds `SYN` frame and transitions `Closed -> SynSent`.
    pub fn build_syn(&mut self, out: &mut [u8]) -> Option<usize> {
        if self.state != TcpConnState::Closed {
            return None;
        }
        let len = build_ipv4_tcp_frame(
            self.src_mac,
            self.dst_mac,
            self.src_ip,
            self.dst_ip,
            self.src_port,
            self.dst_port,
            self.local_seq,
            0,
            TCP_FLAG_SYN,
            self.window,
            &[],
            out,
        )?;
        self.local_seq = self.local_seq.wrapping_add(1);
        self.state = TcpConnState::SynSent;
        Some(len)
    }

    /// Step 2 & 3 of 3-Way Handshake: validates incoming `SYN+ACK` and builds final `ACK` (`-> Established`).
    pub fn on_syn_ack_build_ack(
        &mut self,
        seg: &ParsedTcpSegment<'_>,
        out: &mut [u8],
    ) -> Option<usize> {
        if self.state != TcpConnState::SynSent {
            return None;
        }
        let is_syn_ack = (seg.flags & (TCP_FLAG_SYN | TCP_FLAG_ACK)) == (TCP_FLAG_SYN | TCP_FLAG_ACK);
        if !is_syn_ack || seg.ack_num != self.local_seq || seg.src_port != self.dst_port {
            return None;
        }
        self.remote_seq = seg.seq_num.wrapping_add(1);
        let len = build_ipv4_tcp_frame(
            self.src_mac,
            self.dst_mac,
            self.src_ip,
            self.dst_ip,
            self.src_port,
            self.dst_port,
            self.local_seq,
            self.remote_seq,
            TCP_FLAG_ACK,
            self.window,
            &[],
            out,
        )?;
        self.state = TcpConnState::Established;
        Some(len)
    }

    /// Sends application data (`PSH+ACK`) once `Established`.
    pub fn build_data(&mut self, payload: &[u8], out: &mut [u8]) -> Option<usize> {
        if self.state != TcpConnState::Established {
            return None;
        }
        let len = build_ipv4_tcp_frame(
            self.src_mac,
            self.dst_mac,
            self.src_ip,
            self.dst_ip,
            self.src_port,
            self.dst_port,
            self.local_seq,
            self.remote_seq,
            TCP_FLAG_PSH | TCP_FLAG_ACK,
            self.window,
            payload,
            out,
        )?;
        self.local_seq = self.local_seq.wrapping_add(payload.len() as u32);
        Some(len)
    }

    /// Processes inbound server payload & builds an `ACK` (plus transitions on server `FIN`).
    pub fn on_data_build_ack(
        &mut self,
        seg: &ParsedTcpSegment<'_>,
        out: &mut [u8],
    ) -> Option<usize> {
        if self.state != TcpConnState::Established && self.state != TcpConnState::FinWait {
            return None;
        }
        if seg.src_port != self.dst_port {
            return None;
        }
        let advance = (seg.payload.len() as u32) + u32::from((seg.flags & TCP_FLAG_FIN) != 0);
        if advance == 0 {
            return None;
        }
        self.remote_seq = seg.seq_num.wrapping_add(advance);
        if (seg.flags & TCP_FLAG_FIN) != 0 {
            self.state = TcpConnState::Closed;
        }
        build_ipv4_tcp_frame(
            self.src_mac,
            self.dst_mac,
            self.src_ip,
            self.dst_ip,
            self.src_port,
            self.dst_port,
            self.local_seq,
            self.remote_seq,
            TCP_FLAG_ACK,
            self.window,
            &[],
            out,
        )
    }

    /// Sends graceful `FIN+ACK` closing the connection.
    pub fn build_fin(&mut self, out: &mut [u8]) -> Option<usize> {
        if self.state != TcpConnState::Established {
            return None;
        }
        let len = build_ipv4_tcp_frame(
            self.src_mac,
            self.dst_mac,
            self.src_ip,
            self.dst_ip,
            self.src_port,
            self.dst_port,
            self.local_seq,
            self.remote_seq,
            TCP_FLAG_FIN | TCP_FLAG_ACK,
            self.window,
            &[],
            out,
        )?;
        self.local_seq = self.local_seq.wrapping_add(1);
        self.state = TcpConnState::FinWait;
        Some(len)
    }
}

/// Builds a minimal RFC-9112 HTTP/1.1 `GET` request into `out`.
pub fn build_http_get_request(host: &str, path: &str, out: &mut [u8]) -> Option<usize> {
    if host.is_empty() || path.is_empty() {
        return None;
    }
    let parts = [
        b"GET ".as_slice(),
        path.as_bytes(),
        b" HTTP/1.1\r\nHost: ".as_slice(),
        host.as_bytes(),
        b"\r\nUser-Agent: NitrogenOS/N7Kit-1.0\r\nConnection: close\r\n\r\n".as_slice(),
    ];
    let mut pos = 0usize;
    for part in parts {
        if pos + part.len() > out.len() {
            return None;
        }
        out[pos..pos + part.len()].copy_from_slice(part);
        pos += part.len();
    }
    Some(pos)
}

/// Parses an HTTP/1.1 response buffer into status code (`200`, `301`, etc.) and clean body preview.
pub fn parse_http_response(raw: &[u8]) -> Option<HttpResponsePreview> {
    if raw.len() < 12 || !raw.starts_with(b"HTTP/1.") {
        return None;
    }
    // Parse 3-digit status code after first space (`HTTP/1.1 200 OK`)
    let sp = raw.iter().position(|&b| b == b' ')?;
    if sp + 4 > raw.len() {
        return None;
    }
    let d0 = raw[sp + 1].checked_sub(b'0')?;
    let d1 = raw[sp + 2].checked_sub(b'0')?;
    let d2 = raw[sp + 3].checked_sub(b'0')?;
    if d0 > 9 || d1 > 9 || d2 > 9 {
        return None;
    }
    let status_code = u16::from(d0) * 100 + u16::from(d1) * 10 + u16::from(d2);

    let mut preview = HttpResponsePreview::empty();
    preview.status_code = status_code;
    preview.total_bytes_received = raw.len();

    // Locate `\r\n\r\n` header/body separator
    let mut body_start = raw.len();
    for i in 0..raw.len().saturating_sub(3) {
        if &raw[i..i + 4] == b"\r\n\r\n" {
            body_start = i + 4;
            break;
        }
    }
    let body = &raw[body_start..];
    let n = body.len().min(preview.body_preview.len());
    preview.body_preview[..n].copy_from_slice(&body[..n]);
    preview.body_len = n;
    Some(preview)
}
