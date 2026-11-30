//! Stage-75: **Pure `#![no_std]` Live HTTPS (`TLS 1.3`) Client Layer (`net::https`)**!
//!
//! Combines `net::tls13::Tls13ClientSession` (`X25519` + `HKDF-SHA256` + `ChaCha20-Poly1305` AEAD),
//! HTTP/1.1 request/response framing, and `NetworkFirewall` DNS reputation gating into a clean
//! zero-heap HTTPS transport for **Nitrogen App Store**, **Browser.app**, and **Nitrogen Chat**!

use crate::net::firewall::{FirewallVerdict, NetworkFirewall};
use crate::net::tls13::{Sha256, Tls13ClientSession, TlsError};
use crate::security::crypto_std::{verify_x509_chain_and_pin, ParsedX509Cert, X509Error};
use crate::security::ed25519::ED25519_PUBKEY_LEN;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpsError {
    FirewallBlocked,
    InvalidUrl,
    BufferTooSmall,
    Tls(TlsError),
    X509(X509Error),
    MalformedResponse,
}

impl From<X509Error> for HttpsError {
    fn from(e: X509Error) -> Self {
        Self::X509(e)
    }
}

impl From<TlsError> for HttpsError {
    fn from(e: TlsError) -> Self {
        Self::Tls(e)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedHttpsResponse {
    pub status_code: u16,
    pub body_offset: usize,
    pub body_len: usize,
}

/// Builds an HTTP/1.1 `GET` request with `Host`, `User-Agent: NitrogenOS/1.0`, & `Connection: close`.
pub fn build_http11_get(host: &str, path: &str, out: &mut [u8]) -> Result<usize, HttpsError> {
    if host.is_empty() || path.is_empty() || !path.starts_with('/') {
        return Err(HttpsError::InvalidUrl);
    }
    let parts: [&[u8]; 5] = [
        b"GET ",
        path.as_bytes(),
        b" HTTP/1.1\r\nHost: ",
        host.as_bytes(),
        b"\r\nUser-Agent: NitrogenOS-Store/1.0\r\nAccept: */*\r\nConnection: close\r\n\r\n",
    ];
    let mut total = 0usize;
    for p in parts {
        total += p.len();
    }
    if total > out.len() {
        return Err(HttpsError::BufferTooSmall);
    }
    let mut pos = 0usize;
    for p in parts {
        out[pos..pos + p.len()].copy_from_slice(p);
        pos += p.len();
    }
    Ok(pos)
}

/// Parses an HTTP/1.1 response header (`HTTP/1.1 200 OK\r\n...\r\n\r\n<body>`).
pub fn parse_http11_response(raw: &[u8]) -> Result<ParsedHttpsResponse, HttpsError> {
    if raw.len() < 16 || !raw.starts_with(b"HTTP/1.") {
        return Err(HttpsError::MalformedResponse);
    }
    let s0 = raw[9].checked_sub(b'0').ok_or(HttpsError::MalformedResponse)?;
    let s1 = raw[10].checked_sub(b'0').ok_or(HttpsError::MalformedResponse)?;
    let s2 = raw[11].checked_sub(b'0').ok_or(HttpsError::MalformedResponse)?;
    if s0 > 9 || s1 > 9 || s2 > 9 {
        return Err(HttpsError::MalformedResponse);
    }
    let status_code = u16::from(s0) * 100 + u16::from(s1) * 10 + u16::from(s2);

    // Find `\r\n\r\n` separator
    let mut body_offset = None;
    let mut i = 12usize;
    while i + 3 < raw.len() {
        if &raw[i..i + 4] == b"\r\n\r\n" {
            body_offset = Some(i + 4);
            break;
        }
        i += 1;
    }
    let off = body_offset.ok_or(HttpsError::MalformedResponse)?;
    Ok(ParsedHttpsResponse {
        status_code,
        body_offset: off,
        body_len: raw.len() - off,
    })
}

/// Complete Zero-Heap HTTPS (`TLS 1.3`) Client Session wrapper!
pub struct HttpsTls13Channel {
    pub tls: Tls13ClientSession,
    pub total_requests: u64,
    pub total_bytes_decrypted: u64,
}

impl HttpsTls13Channel {
    /// Initiates a TLS 1.3 HTTPS channel after checking `host` against AI Network Firewall!
    pub fn initiate(
        host: &str,
        client_priv: [u8; 32],
        client_random: &[u8; 32],
        firewall: &mut NetworkFirewall,
        out_client_hello: &mut [u8],
    ) -> Result<(Self, usize), HttpsError> {
        if firewall.inspect_dns_query(host) != FirewallVerdict::Allow {
            return Err(HttpsError::FirewallBlocked);
        }
        let tls = Tls13ClientSession::new(client_priv);
        let ch_len = tls.build_client_hello(host, client_random, out_client_hello)?;
        Ok((
            Self {
                tls,
                total_requests: 0,
                total_bytes_decrypted: 0,
            },
            ch_len,
        ))
    }

    /*
     CATATAN AUDIT STAGE-81 (CELAH S12 — JANGAN ULANGI PADA PRODUKSI!):
     `complete_handshake()` versi Stage-75 menerima `server_x25519_pub` langsung tanpa verifikasi
     rantai sertifikat X.509v3 Root CA -> rentan serangan MITM di Wi-Fi publik!
     Tetap dipertahankan hanya untuk kompatibilitas backward test Stage-75; seluruh jalur HTTPS
     produksi WAJIB memakai `complete_handshake_verified()` di bawah ini!
     */
    /// Completes X25519 + HKDF-SHA256 key schedule using the handshake transcript bytes!
    pub fn complete_handshake(
        &mut self,
        server_x25519_pub: &[u8; 32],
        transcript_bytes: &[u8],
    ) -> Result<[u8; 32], HttpsError> {
        let mut h = Sha256::new();
        h.update(transcript_bytes);
        let digest = h.finalize();
        Ok(self.tls.complete_key_schedule(server_x25519_pub, &digest, true)?)
    }

    /// Stage-81 (Closes S12 MITM!): Completes TLS 1.3 handshake ONLY AFTER verifying the server's
    /// **ASN.1 DER X.509v3 Certificate Chain + SAN Hostname + RTC Expiry + Root CA Ed25519 + Optional SPKI Pin**!
    #[allow(clippy::too_many_arguments)]
    pub fn complete_handshake_verified(
        &mut self,
        expected_hostname: &str,
        leaf_cert_der: &[u8],
        root_ca_pubkey: &[u8; ED25519_PUBKEY_LEN],
        now_unix_secs: u64,
        expected_spki_pin: Option<&[u8; 32]>,
        server_x25519_pub: &[u8; 32],
        transcript_bytes: &[u8],
    ) -> Result<([u8; 32], ParsedX509Cert), HttpsError> {
        let cert = verify_x509_chain_and_pin(
            leaf_cert_der,
            root_ca_pubkey,
            expected_hostname,
            now_unix_secs,
            expected_spki_pin,
        )?;
        let secret = self.complete_handshake(server_x25519_pub, transcript_bytes)?;
        Ok((secret, cert))
    }

    /// Seals an HTTP/1.1 `GET` request inside a TLS 1.3 ChaCha20-Poly1305 `ApplicationData (0x17)` record!
    pub fn seal_https_get(
        &mut self,
        host: &str,
        path: &str,
        out_tls_record: &mut [u8],
    ) -> Result<usize, HttpsError> {
        let mut plain = [0u8; 256];
        let plen = build_http11_get(host, path, &mut plain)?;
        let rlen = self.tls.seal_record(&plain[..plen], out_tls_record)?;
        self.total_requests = self.total_requests.saturating_add(1);
        Ok(rlen)
    }

    /// Opens & authenticates a TLS 1.3 response record and parses the HTTP/1.1 status + body!
    pub fn open_https_response(
        &mut self,
        tls_record: &[u8],
        out_plain: &mut [u8],
    ) -> Result<ParsedHttpsResponse, HttpsError> {
        let plen = self.tls.open_record(tls_record, out_plain)?;
        self.total_bytes_decrypted = self.total_bytes_decrypted.saturating_add(plen as u64);
        parse_http11_response(&out_plain[..plen])
    }
}
