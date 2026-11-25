//! Stage-27 Zero-Heap RFC-1035 UDP DNS Resolver (`dns <domain>` -> `10.0.2.3:53`)!

use crate::net::Ipv4Addr;

/*
 Biar kartu jaringan `VirtIO-Net` kita gak cuma bisa `arp-ping` ke gateway, modul `net::dns` ini
 adalah klien **DNS RFC-1035 murni `#![no_std]` tanpa heap** yang langsung menerjemahkan nama
 domain internet nyata (contoh: `dns google.com` atau `dns example.com`) ke alamat IPv4 lewat
 DNS forwarder QEMU (`10.0.2.3:53`)!
 Mendukung:
 - Encoding QNAME berlabel panjang (`google.com` -> `\x06google\x03com\x00`), `QTYPE=A (1)`, `QCLASS=IN (1)`
 - Parsing paket DNS Answer lengkap dengan **pointer kompresi RFC-1035 (`0xC0..`)**!
 - Terhubung langsung ke **AI Spyware DNS Reputation Filter** di `NetworkFirewall` sebelum TX!

 NOTE: Batas aman label <= 63 byte dan total domain <= 253 byte sesuai standar RFC-1035.
 FUTURE FIX: Tambah dukungan record `AAAA` (IPv6) dan cache DNS TTL kecil di RAM (16 entri).
                "Resolve domain internet sungguhan dari kernel bare-metal!"
                                                    - 21/11/2026: RozukenZ
 */

pub const DNS_PORT: u16 = 53;
const DNS_HDR_LEN: usize = 12;
const DNS_TYPE_A: u16 = 1;
const DNS_CLASS_IN: u16 = 1;

/// Encodes a standard RFC-1035 recursive IPv4 (`A`) DNS query packet into `out`.
pub fn build_dns_a_query(txid: u16, domain: &str, out: &mut [u8]) -> Option<usize> {
    let trimmed = domain.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 || out.len() < DNS_HDR_LEN + 6 {
        return None;
    }

    // 12-byte DNS Header: TXID, Flags=0x0100 (RD=1), QDCOUNT=1, AN/NS/AR=0
    out[0..2].copy_from_slice(&txid.to_be_bytes());
    out[2..4].copy_from_slice(&0x0100u16.to_be_bytes());
    out[4..6].copy_from_slice(&1u16.to_be_bytes());
    out[6..12].fill(0);

    let mut pos = DNS_HDR_LEN;
    for label in trimmed.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            return None;
        }
        if pos + 1 + bytes.len() + 5 > out.len() {
            return None;
        }
        out[pos] = bytes.len() as u8;
        pos += 1;
        out[pos..pos + bytes.len()].copy_from_slice(bytes);
        pos += bytes.len();
    }

    // Root terminator + QTYPE=A (1) + QCLASS=IN (1)
    out[pos] = 0;
    pos += 1;
    out[pos..pos + 2].copy_from_slice(&DNS_TYPE_A.to_be_bytes());
    out[pos + 2..pos + 4].copy_from_slice(&DNS_CLASS_IN.to_be_bytes());
    Some(pos + 4)
}

/// Skips an RFC-1035 domain name (handling both plain labels and `0xC0` compression pointers).
fn skip_dns_name(pkt: &[u8], mut offset: usize) -> Option<usize> {
    let mut jumps = 0usize;
    while offset < pkt.len() && jumps < 64 {
        let len = pkt[offset];
        if len == 0 {
            return Some(offset + 1);
        }
        if (len & 0xC0) == 0xC0 {
            // 2-byte compression pointer terminates the inline name sequence
            if offset + 2 > pkt.len() {
                return None;
            }
            return Some(offset + 2);
        }
        let next = offset.checked_add(1 + usize::from(len))?;
        if next > pkt.len() {
            return None;
        }
        offset = next;
        jumps += 1;
    }
    None
}

/// Parses an RFC-1035 DNS UDP response packet and extracts the first IPv4 (`A`) answer record!
pub fn parse_dns_a_response(pkt: &[u8], expected_txid: u16) -> Option<Ipv4Addr> {
    if pkt.len() < DNS_HDR_LEN {
        return None;
    }
    let txid = u16::from_be_bytes([pkt[0], pkt[1]]);
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);

    // Must match TXID, have QR=1 (response), RCODE=0 (NoError), and at least 1 answer
    if txid != expected_txid || (flags & 0x8000) == 0 || (flags & 0x000F) != 0 || ancount == 0 {
        return None;
    }

    let mut pos = DNS_HDR_LEN;
    for _ in 0..qdcount {
        pos = skip_dns_name(pkt, pos)?;
        pos = pos.checked_add(4)?; // QTYPE + QCLASS
        if pos > pkt.len() {
            return None;
        }
    }

    for _ in 0..ancount {
        pos = skip_dns_name(pkt, pos)?;
        if pos + 10 > pkt.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rclass = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
        let rdlength = usize::from(u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]));
        pos += 10;
        if pos + rdlength > pkt.len() {
            return None;
        }
        if rtype == DNS_TYPE_A && rclass == DNS_CLASS_IN && rdlength == 4 {
            return Some(Ipv4Addr([
                pkt[pos],
                pkt[pos + 1],
                pkt[pos + 2],
                pkt[pos + 3],
            ]));
        }
        pos += rdlength;
    }

    None
}
