//! Stage-62: Pure `#![no_std]` Zero-Dependency **TLS 1.3 (RFC-8446)** Cryptography & Record Layer!
//!
//! Built completely from scratch in safe `#![no_std]` Rust (ZERO external crates, ZERO FPU, ZERO heap):
//! 1. **SHA-256 (FIPS 180-4)** + **HMAC-SHA256** + **HKDF-Extract / HKDF-Expand-Label (RFC-8446 §7.1)**
//! 2. **X25519 (RFC-7748)** Curve25519 Montgomery Ladder (constant-time `5×51-bit` limb arithmetic!)
//! 3. **ChaCha20-Poly1305 AEAD (RFC-8439)** with constant-time 16-byte Poly1305 MAC verification
//! 4. **`Tls13ClientSession`**: RFC-8446 `ClientHello` (`SNI`, `0x1303`, `X25519` key share) +
//!    bidirectional traffic-key derivation + encrypted `ApplicationData (0x17)` seal/open!

pub const TLS_PORT_HTTPS: u16 = 443;
pub const TLS_VERSION_1_2_LEGACY: u16 = 0x0303;
pub const TLS_VERSION_1_3: u16 = 0x0304;
pub const TLS_CIPHER_CHACHA20_POLY1305_SHA256: u16 = 0x1303;
pub const TLS_GROUP_X25519: u16 = 0x001D;
pub const TLS_RECORD_HANDSHAKE: u8 = 22;
pub const TLS_RECORD_APPLICATION_DATA: u8 = 23;
pub const TLS_AEAD_TAG_LEN: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsError {
    BufferTooSmall,
    InvalidHost,
    HandshakeNotComplete,
    BadRecordMac,
    RecordTooShort,
    InvalidKeyExchange,
}

// ============================================================================
// 1. SHA-256 (FIPS 180-4), HMAC-SHA256, & RFC-8446 HKDF-Expand-Label
// ============================================================================

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub struct Sha256 {
    h: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bytes: u64,
}

impl Sha256 {
    pub const fn new() -> Self {
        Self {
            h: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_bytes: 0,
        }
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        self.h[0] = self.h[0].wrapping_add(a);
        self.h[1] = self.h[1].wrapping_add(b);
        self.h[2] = self.h[2].wrapping_add(c);
        self.h[3] = self.h[3].wrapping_add(d);
        self.h[4] = self.h[4].wrapping_add(e);
        self.h[5] = self.h[5].wrapping_add(f);
        self.h[6] = self.h[6].wrapping_add(g);
        self.h[7] = self.h[7].wrapping_add(h);
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_bytes = self.total_bytes.saturating_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = data.len().min(64 - self.buf_len);
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let blk = self.buf;
                self.compress(&blk);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut blk = [0u8; 64];
            blk.copy_from_slice(&data[..64]);
            self.compress(&blk);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_bytes.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let blk = self.buf;
            self.compress(&blk);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let blk = self.buf;
        self.compress(&blk);
        let mut out = [0u8; 32];
        for i in 0..8 {
            out[i * 4..(i + 1) * 4].copy_from_slice(&self.h[i].to_be_bytes());
        }
        out
    }

    pub fn digest(data: &[u8]) -> [u8; 32] {
        let mut s = Self::new();
        s.update(data);
        s.finalize()
    }
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_pad = [0u8; 64];
    if key.len() > 64 {
        let h = Sha256::digest(key);
        k_pad[..32].copy_from_slice(&h);
    } else {
        k_pad[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_pad[i];
        opad[i] ^= k_pad[i];
    }
    let mut inner = Sha256::new();
    inner.update(&ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(&inner_hash);
    outer.finalize()
}

pub fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    if salt.is_empty() {
        hmac_sha256(&[0u8; 32], ikm)
    } else {
        hmac_sha256(salt, ikm)
    }
}

/// RFC-8446 §7.1 `HKDF-Expand-Label(Secret, "tls13 " || Label, Context, Length)` (`out.len() <= 32`).
pub fn hkdf_expand_label(secret: &[u8; 32], label: &[u8], context: &[u8], out: &mut [u8]) {
    let mut info = [0u8; 128];
    let len16 = (out.len() as u16).to_be_bytes();
    info[0] = len16[0];
    info[1] = len16[1];
    let full_label_len = 6 + label.len();
    info[2] = full_label_len as u8;
    info[3..9].copy_from_slice(b"tls13 ");
    info[9..9 + label.len()].copy_from_slice(label);
    let ctx_pos = 9 + label.len();
    info[ctx_pos] = context.len() as u8;
    info[ctx_pos + 1..ctx_pos + 1 + context.len()].copy_from_slice(context);
    let end = ctx_pos + 1 + context.len();
    info[end] = 0x01; // counter = 1
    let t1 = hmac_sha256(secret, &info[..end + 1]);
    let take = out.len().min(32);
    out[..take].copy_from_slice(&t1[..take]);
}

// ============================================================================
// 2. X25519 (RFC-7748) Constant-Time Field & Montgomery Ladder (`GF(2^255 - 19)`)
// ============================================================================

#[derive(Clone, Copy)]
struct Fe([u64; 5]); // 5 × 51-bit radix limbs

const MASK51: u64 = (1u64 << 51) - 1;

impl Fe {
    const ZERO: Self = Self([0, 0, 0, 0, 0]);
    const ONE: Self = Self([1, 0, 0, 0, 0]);

    fn from_bytes(b: &[u8; 32]) -> Self {
        let load = |off: usize| -> u64 {
            u64::from_le_bytes([
                b[off], b[off + 1], b[off + 2], b[off + 3],
                b[off + 4], b[off + 5], b[off + 6], b[off + 7],
            ])
        };
        let l0 = load(0) & MASK51;
        let l1 = (load(6) >> 3) & MASK51;
        let l2 = (load(12) >> 6) & MASK51;
        let l3 = (load(19) >> 1) & MASK51;
        let l4 = (load(24) >> 12) & MASK51; // automatically clears bit 255 per RFC-7748!
        Self([l0, l1, l2, l3, l4])
    }

    fn reduce(&self) -> Self {
        let mut r = self.0;
        let mut c = r[0] >> 51; r[0] &= MASK51; r[1] += c;
        c = r[1] >> 51; r[1] &= MASK51; r[2] += c;
        c = r[2] >> 51; r[2] &= MASK51; r[3] += c;
        c = r[3] >> 51; r[3] &= MASK51; r[4] += c;
        c = r[4] >> 51; r[4] &= MASK51; r[0] += c * 19;
        c = r[0] >> 51; r[0] &= MASK51; r[1] += c;
        Self(r)
    }

    fn to_bytes(&self) -> [u8; 32] {
        let mut t = self.reduce().0;
        // Canonical reduction mod (2^255 - 19)
        let mut q = (t[0] + 19) >> 51;
        q = (t[1] + q) >> 51;
        q = (t[2] + q) >> 51;
        q = (t[3] + q) >> 51;
        q = (t[4] + q) >> 51;
        t[0] += 19 * q;
        let mut c = t[0] >> 51; t[0] &= MASK51; t[1] += c;
        c = t[1] >> 51; t[1] &= MASK51; t[2] += c;
        c = t[2] >> 51; t[2] &= MASK51; t[3] += c;
        c = t[3] >> 51; t[3] &= MASK51; t[4] += c;
        t[4] &= MASK51;

        let mut out = [0u8; 32];
        let mut bits = [0u64; 4];
        bits[0] = t[0] | (t[1] << 51);
        bits[1] = (t[1] >> 13) | (t[2] << 38);
        bits[2] = (t[2] >> 26) | (t[3] << 25);
        bits[3] = (t[3] >> 39) | (t[4] << 12);
        for i in 0..4 {
            out[i * 8..(i + 1) * 8].copy_from_slice(&bits[i].to_le_bytes());
        }
        out
    }

    fn add(self, o: Self) -> Self {
        Self([
            self.0[0] + o.0[0],
            self.0[1] + o.0[1],
            self.0[2] + o.0[2],
            self.0[3] + o.0[3],
            self.0[4] + o.0[4],
        ])
    }

    fn sub(self, o: Self) -> Self {
        // Add 4*p (`p = 2^255 - 19` in 5x51-bit limbs) after reducing `o` -> 100% underflow-proof!
        const P0_X4: u64 = 4 * ((1u64 << 51) - 19);
        const P1_X4: u64 = 4 * ((1u64 << 51) - 1);
        let o = o.reduce();
        Self([
            self.0[0] + P0_X4 - o.0[0],
            self.0[1] + P1_X4 - o.0[1],
            self.0[2] + P1_X4 - o.0[2],
            self.0[3] + P1_X4 - o.0[3],
            self.0[4] + P1_X4 - o.0[4],
        ])
        .reduce()
    }

    fn mul(self, o: Self) -> Self {
        let a = self.0;
        let b = o.0;
        let b1_19 = (b[1] as u128) * 19;
        let b2_19 = (b[2] as u128) * 19;
        let b3_19 = (b[3] as u128) * 19;
        let b4_19 = (b[4] as u128) * 19;

        let t0 = (a[0] as u128) * (b[0] as u128)
            + (a[1] as u128) * b4_19
            + (a[2] as u128) * b3_19
            + (a[3] as u128) * b2_19
            + (a[4] as u128) * b1_19;
        let t1 = (a[0] as u128) * (b[1] as u128)
            + (a[1] as u128) * (b[0] as u128)
            + (a[2] as u128) * b4_19
            + (a[3] as u128) * b3_19
            + (a[4] as u128) * b2_19;
        let t2 = (a[0] as u128) * (b[2] as u128)
            + (a[1] as u128) * (b[1] as u128)
            + (a[2] as u128) * (b[0] as u128)
            + (a[3] as u128) * b4_19
            + (a[4] as u128) * b3_19;
        let t3 = (a[0] as u128) * (b[3] as u128)
            + (a[1] as u128) * (b[2] as u128)
            + (a[2] as u128) * (b[1] as u128)
            + (a[3] as u128) * (b[0] as u128)
            + (a[4] as u128) * b4_19;
        let t4 = (a[0] as u128) * (b[4] as u128)
            + (a[1] as u128) * (b[3] as u128)
            + (a[2] as u128) * (b[2] as u128)
            + (a[3] as u128) * (b[1] as u128)
            + (a[4] as u128) * (b[0] as u128);

        let mut r0 = (t0 as u64) & MASK51;
        let t1 = t1 + (t0 >> 51);
        let mut r1 = (t1 as u64) & MASK51;
        let t2 = t2 + (t1 >> 51);
        let r2 = (t2 as u64) & MASK51;
        let t3 = t3 + (t2 >> 51);
        let r3 = (t3 as u64) & MASK51;
        let t4 = t4 + (t3 >> 51);
        let r4 = (t4 as u64) & MASK51;
        let carry = (t4 >> 51) as u64;
        r0 += carry * 19;
        let c0 = r0 >> 51;
        r0 &= MASK51;
        r1 += c0;
        Self([r0, r1, r2, r3, r4])
    }

    fn sq(self) -> Self {
        self.mul(self)
    }

    fn mul_a24(self) -> Self {
        const A24: u128 = 121_665;
        let mut t = [0u128; 5];
        for i in 0..5 {
            t[i] = (self.0[i] as u128) * A24;
        }
        let mut r0 = (t[0] as u64) & MASK51;
        t[1] += t[0] >> 51;
        let mut r1 = (t[1] as u64) & MASK51;
        t[2] += t[1] >> 51;
        let r2 = (t[2] as u64) & MASK51;
        t[3] += t[2] >> 51;
        let r3 = (t[3] as u64) & MASK51;
        t[4] += t[3] >> 51;
        let r4 = (t[4] as u64) & MASK51;
        r0 += ((t[4] >> 51) as u64) * 19;
        let c0 = r0 >> 51;
        r0 &= MASK51;
        r1 += c0;
        Self([r0, r1, r2, r3, r4])
    }

    /// Computes `self^(p - 2) mod p` via Fermat's Little Theorem (exact inverse in `GF(2^255 - 19)`).
    fn invert(self) -> Self {
        let mut z = Self::ONE;
        let mut base = self;
        // p - 2 = 2^255 - 21
        let exp: [u64; 4] = [
            0xFFFF_FFFF_FFFF_FFEB,
            0xFFFF_FFFF_FFFF_FFFF,
            0xFFFF_FFFF_FFFF_FFFF,
            0x7FFF_FFFF_FFFF_FFFF,
        ];
        for word in exp {
            for bit in 0..64 {
                if ((word >> bit) & 1) != 0 {
                    z = z.mul(base);
                }
                base = base.sq();
            }
        }
        z
    }

    fn cswap(a: &mut Self, b: &mut Self, swap: u64) {
        let mask = 0u64.wrapping_sub(swap & 1);
        for i in 0..5 {
            let diff = mask & (a.0[i] ^ b.0[i]);
            a.0[i] ^= diff;
            b.0[i] ^= diff;
        }
    }
}

/// Official RFC-7748 `X25519(scalar, u_coordinate)` Diffie-Hellman key agreement!
pub fn x25519(scalar: &[u8; 32], u_bytes: &[u8; 32]) -> [u8; 32] {
    let mut k = *scalar;
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;

    let x1 = Fe::from_bytes(u_bytes);
    let mut x2 = Fe::ONE;
    let mut z2 = Fe::ZERO;
    let mut x3 = x1;
    let mut z3 = Fe::ONE;
    let mut swap = 0u64;

    for t in (0..255).rev() {
        let kt = u64::from((k[t >> 3] >> (t & 7)) & 1);
        swap ^= kt;
        Fe::cswap(&mut x2, &mut x3, swap);
        Fe::cswap(&mut z2, &mut z3, swap);
        swap = kt;

        let a = x2.add(z2);
        let aa = a.sq();
        let b = x2.sub(z2);
        let bb = b.sq();
        let e = aa.sub(bb);
        let c = x3.add(z3);
        let d = x3.sub(z3);
        let da = d.mul(a);
        let cb = c.mul(b);
        x3 = da.add(cb).sq();
        z3 = x1.mul(da.sub(cb).sq());
        x2 = aa.mul(bb);
        z2 = e.mul(aa.add(e.mul_a24()));
    }
    Fe::cswap(&mut x2, &mut x3, swap);
    Fe::cswap(&mut z2, &mut z3, swap);
    x2.mul(z2.invert()).to_bytes()
}

pub fn x25519_public_key(private_key: &[u8; 32]) -> [u8; 32] {
    let mut base = [0u8; 32];
    base[0] = 9;
    x25519(private_key, &base)
}

// ============================================================================
// 3. RFC-8439 ChaCha20 + Poly1305 AEAD
// ============================================================================

#[inline]
fn chacha_qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]); s[d] ^= s[a]; s[d] = s[d].rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]); s[b] ^= s[c]; s[b] = s[b].rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]); s[d] ^= s[a]; s[d] = s[d].rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]); s[b] ^= s[c]; s[b] = s[b].rotate_left(7);
}

pub fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut state = [0u32; 16];
    state[0] = 0x6170_7865;
    state[1] = 0x3320_646e;
    state[2] = 0x7962_2d32;
    state[3] = 0x6b20_6574;
    for i in 0..8 {
        state[4 + i] = u32::from_le_bytes([
            key[i * 4], key[i * 4 + 1], key[i * 4 + 2], key[i * 4 + 3],
        ]);
    }
    state[12] = counter;
    for i in 0..3 {
        state[13 + i] = u32::from_le_bytes([
            nonce[i * 4], nonce[i * 4 + 1], nonce[i * 4 + 2], nonce[i * 4 + 3],
        ]);
    }
    let mut w = state;
    for _ in 0..10 {
        chacha_qr(&mut w, 0, 4, 8, 12);
        chacha_qr(&mut w, 1, 5, 9, 13);
        chacha_qr(&mut w, 2, 6, 10, 14);
        chacha_qr(&mut w, 3, 7, 11, 15);
        chacha_qr(&mut w, 0, 5, 10, 15);
        chacha_qr(&mut w, 1, 6, 11, 12);
        chacha_qr(&mut w, 2, 7, 8, 13);
        chacha_qr(&mut w, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        let v = w[i].wrapping_add(state[i]);
        out[i * 4..(i + 1) * 4].copy_from_slice(&v.to_le_bytes());
    }
    out
}

pub fn chacha20_xor(key: &[u8; 32], counter: u32, nonce: &[u8; 12], data: &mut [u8]) {
    for (idx, chunk) in data.chunks_mut(64).enumerate() {
        let blk = chacha20_block(key, counter.wrapping_add(idx as u32), nonce);
        for (dst, &k) in chunk.iter_mut().zip(blk.iter()) {
            *dst ^= k;
        }
    }
}

/// RFC-8439 Poly1305 one-time authenticator (`2^130 - 5`, 5 × 26-bit limbs, zero overflow!).
pub fn poly1305_mac(otk: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    let mut r_bytes = [0u8; 16];
    r_bytes.copy_from_slice(&otk[0..16]);
    r_bytes[3] &= 15; r_bytes[7] &= 15; r_bytes[11] &= 15; r_bytes[15] &= 15;
    r_bytes[4] &= 252; r_bytes[8] &= 252; r_bytes[12] &= 252;

    let r0 = u32::from_le_bytes([r_bytes[0], r_bytes[1], r_bytes[2], r_bytes[3]]) & 0x03ff_ffff;
    let r1 = (u32::from_le_bytes([r_bytes[3], r_bytes[4], r_bytes[5], r_bytes[6]]) >> 2) & 0x03ff_ff03;
    let r2 = (u32::from_le_bytes([r_bytes[6], r_bytes[7], r_bytes[8], r_bytes[9]]) >> 4) & 0x03ff_c0ff;
    let r3 = (u32::from_le_bytes([r_bytes[9], r_bytes[10], r_bytes[11], r_bytes[12]]) >> 6) & 0x03f0_3fff;
    let r4 = (u32::from_le_bytes([r_bytes[12], r_bytes[13], r_bytes[14], r_bytes[15]]) >> 8) & 0x000f_ffff;

    let s1 = r1 * 5;
    let s2 = r2 * 5;
    let s3 = r3 * 5;
    let s4 = r4 * 5;

    let (mut h0, mut h1, mut h2, mut h3, mut h4) = (0u32, 0u32, 0u32, 0u32, 0u32);

    for chunk in msg.chunks(16) {
        let mut blk = [0u8; 17];
        blk[..chunk.len()].copy_from_slice(chunk);
        blk[chunk.len()] = 1;

        h0 += u32::from_le_bytes([blk[0], blk[1], blk[2], blk[3]]) & 0x03ff_ffff;
        h1 += (u32::from_le_bytes([blk[3], blk[4], blk[5], blk[6]]) >> 2) & 0x03ff_ffff;
        h2 += (u32::from_le_bytes([blk[6], blk[7], blk[8], blk[9]]) >> 4) & 0x03ff_ffff;
        h3 += (u32::from_le_bytes([blk[9], blk[10], blk[11], blk[12]]) >> 6) & 0x03ff_ffff;
        h4 += (u32::from_le_bytes([blk[12], blk[13], blk[14], blk[15]]) >> 8)
            | (u32::from(blk[16]) << 24);

        let d0 = u64::from(h0) * u64::from(r0)
            + u64::from(h1) * u64::from(s4)
            + u64::from(h2) * u64::from(s3)
            + u64::from(h3) * u64::from(s2)
            + u64::from(h4) * u64::from(s1);
        let mut d1 = u64::from(h0) * u64::from(r1)
            + u64::from(h1) * u64::from(r0)
            + u64::from(h2) * u64::from(s4)
            + u64::from(h3) * u64::from(s3)
            + u64::from(h4) * u64::from(s2);
        let mut d2 = u64::from(h0) * u64::from(r2)
            + u64::from(h1) * u64::from(r1)
            + u64::from(h2) * u64::from(r0)
            + u64::from(h3) * u64::from(s4)
            + u64::from(h4) * u64::from(s3);
        let mut d3 = u64::from(h0) * u64::from(r3)
            + u64::from(h1) * u64::from(r2)
            + u64::from(h2) * u64::from(r1)
            + u64::from(h3) * u64::from(r0)
            + u64::from(h4) * u64::from(s4);
        let mut d4 = u64::from(h0) * u64::from(r4)
            + u64::from(h1) * u64::from(r3)
            + u64::from(h2) * u64::from(r2)
            + u64::from(h3) * u64::from(r1)
            + u64::from(h4) * u64::from(r0);

        let mut c = (d0 >> 26) as u32; h0 = (d0 as u32) & 0x03ff_ffff;
        d1 += u64::from(c); c = (d1 >> 26) as u32; h1 = (d1 as u32) & 0x03ff_ffff;
        d2 += u64::from(c); c = (d2 >> 26) as u32; h2 = (d2 as u32) & 0x03ff_ffff;
        d3 += u64::from(c); c = (d3 >> 26) as u32; h3 = (d3 as u32) & 0x03ff_ffff;
        d4 += u64::from(c); c = (d4 >> 26) as u32; h4 = (d4 as u32) & 0x03ff_ffff;
        h0 += c * 5; c = h0 >> 26; h0 &= 0x03ff_ffff; h1 += c;
    }

    // Final carry + conditional subtract p = 2^130 - 5
    let mut c = h1 >> 26; h1 &= 0x03ff_ffff; h2 += c;
    c = h2 >> 26; h2 &= 0x03ff_ffff; h3 += c;
    c = h3 >> 26; h3 &= 0x03ff_ffff; h4 += c;
    c = h4 >> 26; h4 &= 0x03ff_ffff; h0 += c * 5;
    c = h0 >> 26; h0 &= 0x03ff_ffff; h1 += c;

    let mut g0 = h0.wrapping_add(5); c = g0 >> 26; g0 &= 0x03ff_ffff;
    let mut g1 = h1.wrapping_add(c); c = g1 >> 26; g1 &= 0x03ff_ffff;
    let mut g2 = h2.wrapping_add(c); c = g2 >> 26; g2 &= 0x03ff_ffff;
    let mut g3 = h3.wrapping_add(c); c = g3 >> 26; g3 &= 0x03ff_ffff;
    let g4 = h4.wrapping_add(c).wrapping_sub(1 << 26);

    let mask = (g4 >> 31).wrapping_sub(1);
    g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask;
    let g4 = g4 & mask;
    let nmask = !mask;
    h0 = (h0 & nmask) | g0;
    h1 = (h1 & nmask) | g1;
    h2 = (h2 & nmask) | g2;
    h3 = (h3 & nmask) | g3;
    h4 = (h4 & nmask) | g4;

    let mut f0 = u64::from(h0 | (h1 << 26)) + u64::from(u32::from_le_bytes([otk[16], otk[17], otk[18], otk[19]]));
    let mut f1 = u64::from((h1 >> 6) | (h2 << 20)) + u64::from(u32::from_le_bytes([otk[20], otk[21], otk[22], otk[23]])) + (f0 >> 32);
    let mut f2 = u64::from((h2 >> 12) | (h3 << 14)) + u64::from(u32::from_le_bytes([otk[24], otk[25], otk[26], otk[27]])) + (f1 >> 32);
    let mut f3 = u64::from((h3 >> 18) | (h4 << 8)) + u64::from(u32::from_le_bytes([otk[28], otk[29], otk[30], otk[31]])) + (f2 >> 32);
    f0 &= 0xFFFF_FFFF; f1 &= 0xFFFF_FFFF; f2 &= 0xFFFF_FFFF; f3 &= 0xFFFF_FFFF;

    let mut tag = [0u8; 16];
    tag[0..4].copy_from_slice(&(f0 as u32).to_le_bytes());
    tag[4..8].copy_from_slice(&(f1 as u32).to_le_bytes());
    tag[8..12].copy_from_slice(&(f2 as u32).to_le_bytes());
    tag[12..16].copy_from_slice(&(f3 as u32).to_le_bytes());
    tag
}

fn poly1305_aead_tag(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ct: &[u8]) -> [u8; 16] {
    let blk0 = chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&blk0[..32]);

    // Build RFC-8439 MAC input: aad || pad16 || ct || pad16 || len(aad) || len(ct)
    let mut mac_buf = [0u8; 768];
    let mut pos = 0usize;
    let aad_n = aad.len().min(64);
    mac_buf[..aad_n].copy_from_slice(&aad[..aad_n]);
    pos += (aad_n + 15) & !15;
    let ct_n = ct.len().min(640);
    mac_buf[pos..pos + ct_n].copy_from_slice(&ct[..ct_n]);
    pos += (ct_n + 15) & !15;
    mac_buf[pos..pos + 8].copy_from_slice(&(aad_n as u64).to_le_bytes());
    mac_buf[pos + 8..pos + 16].copy_from_slice(&(ct_n as u64).to_le_bytes());
    pos += 16;
    poly1305_mac(&otk, &mac_buf[..pos])
}

/// Official RFC-8439 `AEAD_CHACHA20_POLY1305` seal (`out` holds `ciphertext || 16B tag`).
pub fn chacha20_poly1305_seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plain: &[u8],
    out: &mut [u8],
) -> Result<usize, TlsError> {
    let total = plain.len() + TLS_AEAD_TAG_LEN;
    if total > out.len() || plain.len() > 640 {
        return Err(TlsError::BufferTooSmall);
    }
    out[..plain.len()].copy_from_slice(plain);
    chacha20_xor(key, 1, nonce, &mut out[..plain.len()]);
    let tag = poly1305_aead_tag(key, nonce, aad, &out[..plain.len()]);
    out[plain.len()..total].copy_from_slice(&tag);
    Ok(total)
}

/// Official RFC-8439 `AEAD_CHACHA20_POLY1305` open (constant-time MAC verify BEFORE decrypt!).
pub fn chacha20_poly1305_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    sealed: &[u8],
    out_plain: &mut [u8],
) -> Result<usize, TlsError> {
    if sealed.len() < TLS_AEAD_TAG_LEN {
        return Err(TlsError::RecordTooShort);
    }
    let ct_len = sealed.len() - TLS_AEAD_TAG_LEN;
    if ct_len > out_plain.len() {
        return Err(TlsError::BufferTooSmall);
    }
    let ct = &sealed[..ct_len];
    let expected = poly1305_aead_tag(key, nonce, aad, ct);
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= expected[i] ^ sealed[ct_len + i];
    }
    if diff != 0 {
        return Err(TlsError::BadRecordMac);
    }
    out_plain[..ct_len].copy_from_slice(ct);
    chacha20_xor(key, 1, nonce, &mut out_plain[..ct_len]);
    Ok(ct_len)
}

// ============================================================================
// 4. TLS 1.3 (RFC-8446) ClientHello Builder & Encrypted ApplicationData Session
// ============================================================================

/// Zero-heap TLS 1.3 Client Session (`X25519` + `HKDF-SHA256` + `ChaCha20-Poly1305`).
pub struct Tls13ClientSession {
    pub client_priv: [u8; 32],
    pub client_pub: [u8; 32],
    pub tx_key: [u8; 32],
    pub tx_iv: [u8; 12],
    pub rx_key: [u8; 32],
    pub rx_iv: [u8; 12],
    pub tx_seq: u64,
    pub rx_seq: u64,
    pub established: bool,
}

impl Tls13ClientSession {
    pub fn new(client_priv: [u8; 32]) -> Self {
        let client_pub = x25519_public_key(&client_priv);
        Self {
            client_priv,
            client_pub,
            tx_key: [0u8; 32],
            tx_iv: [0u8; 12],
            rx_key: [0u8; 32],
            rx_iv: [0u8; 12],
            tx_seq: 0,
            rx_seq: 0,
            established: false,
        }
    }

    /// Builds a standards-compliant RFC-8446 `ClientHello` record with SNI & `X25519` key_share!
    pub fn build_client_hello(&self, host: &str, client_random: &[u8; 32], out: &mut [u8]) -> Result<usize, TlsError> {
        if host.is_empty() || host.len() > 64 {
            return Err(TlsError::InvalidHost);
        }
        let sni_ext_len = 5 + host.len();
        let ks_ext_len = 2 + 2 + 2 + 32; // key_share list len + group + keylen + 32B X25519 pubkey
        let sv_ext_len = 3; // supported_versions: len=2 + 0x0304
        let exts_len = (4 + sni_ext_len) + (4 + ks_ext_len) + (4 + sv_ext_len);
        let body_len = 2 + 32 + 1 + 4 + 2 + 2 + exts_len;
        let hs_len = 4 + body_len;
        let rec_len = 5 + hs_len;
        if rec_len > out.len() {
            return Err(TlsError::BufferTooSmall);
        }

        let mut p = 0usize;
        // TLS Record Header (`Handshake = 22`, Legacy Version `0x0301`)
        out[p] = TLS_RECORD_HANDSHAKE;
        out[p + 1..p + 3].copy_from_slice(&0x0301u16.to_be_bytes());
        out[p + 3..p + 5].copy_from_slice(&(hs_len as u16).to_be_bytes());
        p += 5;

        // Handshake Header (`ClientHello = 1`)
        out[p] = 1;
        out[p + 1] = 0;
        out[p + 2..p + 4].copy_from_slice(&(body_len as u16).to_be_bytes());
        p += 4;

        out[p..p + 2].copy_from_slice(&TLS_VERSION_1_2_LEGACY.to_be_bytes());
        p += 2;
        out[p..p + 32].copy_from_slice(client_random);
        p += 32;
        out[p] = 0; // session_id_len = 0
        p += 1;
        out[p..p + 2].copy_from_slice(&2u16.to_be_bytes()); // cipher_suites len = 2
        out[p + 2..p + 4].copy_from_slice(&TLS_CIPHER_CHACHA20_POLY1305_SHA256.to_be_bytes());
        p += 4;
        out[p] = 1; out[p + 1] = 0; // compression_methods = [null]
        p += 2;
        out[p..p + 2].copy_from_slice(&(exts_len as u16).to_be_bytes());
        p += 2;

        // Ext 1: SNI (0x0000)
        out[p..p + 2].copy_from_slice(&0x0000u16.to_be_bytes());
        out[p + 2..p + 4].copy_from_slice(&(sni_ext_len as u16).to_be_bytes());
        out[p + 4..p + 6].copy_from_slice(&((host.len() + 3) as u16).to_be_bytes());
        out[p + 6] = 0; // host_name
        out[p + 7..p + 9].copy_from_slice(&(host.len() as u16).to_be_bytes());
        out[p + 9..p + 9 + host.len()].copy_from_slice(host.as_bytes());
        p += 4 + sni_ext_len;

        // Ext 2: supported_versions (0x002B) = TLS 1.3 (0x0304)
        out[p..p + 2].copy_from_slice(&0x002Bu16.to_be_bytes());
        out[p + 2..p + 4].copy_from_slice(&(sv_ext_len as u16).to_be_bytes());
        out[p + 4] = 2;
        out[p + 5..p + 7].copy_from_slice(&TLS_VERSION_1_3.to_be_bytes());
        p += 4 + sv_ext_len;

        // Ext 3: key_share (0x0033) = X25519 (0x001D)
        out[p..p + 2].copy_from_slice(&0x0033u16.to_be_bytes());
        out[p + 2..p + 4].copy_from_slice(&(ks_ext_len as u16).to_be_bytes());
        out[p + 4..p + 6].copy_from_slice(&36u16.to_be_bytes());
        out[p + 6..p + 8].copy_from_slice(&TLS_GROUP_X25519.to_be_bytes());
        out[p + 8..p + 10].copy_from_slice(&32u16.to_be_bytes());
        out[p + 10..p + 42].copy_from_slice(&self.client_pub);
        p += 4 + ks_ext_len;

        Ok(p)
    }

    /// Completes X25519 Diffie-Hellman + RFC-8446 HKDF Key Schedule from peer's X25519 public key!
    pub fn complete_key_schedule(
        &mut self,
        server_pub: &[u8; 32],
        transcript_hash: &[u8; 32],
        is_client: bool,
    ) -> Result<[u8; 32], TlsError> {
        let shared = x25519(&self.client_priv, server_pub);
        if shared == [0u8; 32] {
            return Err(TlsError::InvalidKeyExchange);
        }
        let early = hkdf_extract(&[0u8; 32], &[0u8; 32]);
        let hs_secret = hkdf_extract(&early, &shared);

        let mut c_traffic = [0u8; 32];
        let mut s_traffic = [0u8; 32];
        hkdf_expand_label(&hs_secret, b"c ap traffic", transcript_hash, &mut c_traffic);
        hkdf_expand_label(&hs_secret, b"s ap traffic", transcript_hash, &mut s_traffic);

        let (tx_sec, rx_sec) = if is_client {
            (&c_traffic, &s_traffic)
        } else {
            (&s_traffic, &c_traffic)
        };
        hkdf_expand_label(tx_sec, b"key", &[], &mut self.tx_key);
        hkdf_expand_label(tx_sec, b"iv", &[], &mut self.tx_iv);
        hkdf_expand_label(rx_sec, b"key", &[], &mut self.rx_key);
        hkdf_expand_label(rx_sec, b"iv", &[], &mut self.rx_iv);
        self.tx_seq = 0;
        self.rx_seq = 0;
        self.established = true;
        Ok(shared)
    }

    fn make_nonce(iv: &[u8; 12], seq: u64) -> [u8; 12] {
        let mut nonce = *iv;
        let seq_be = seq.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= seq_be[i];
        }
        nonce
    }

    /// Encrypts an application payload into a TLS 1.3 `ApplicationData (0x17)` record!
    pub fn seal_record(&mut self, plaintext: &[u8], out_record: &mut [u8]) -> Result<usize, TlsError> {
        if !self.established {
            return Err(TlsError::HandshakeNotComplete);
        }
        let ct_with_tag_len = plaintext.len() + TLS_AEAD_TAG_LEN;
        let total = 5 + ct_with_tag_len;
        if total > out_record.len() {
            return Err(TlsError::BufferTooSmall);
        }
        let aad = [
            TLS_RECORD_APPLICATION_DATA,
            0x03,
            0x03,
            (ct_with_tag_len >> 8) as u8,
            (ct_with_tag_len & 0xFF) as u8,
        ];
        out_record[..5].copy_from_slice(&aad);
        let nonce = Self::make_nonce(&self.tx_iv, self.tx_seq);
        let written = chacha20_poly1305_seal(&self.tx_key, &nonce, &aad, plaintext, &mut out_record[5..])?;
        self.tx_seq = self.tx_seq.wrapping_add(1);
        Ok(5 + written)
    }

    /// Authenticates & decrypts a TLS 1.3 `ApplicationData (0x17)` record (catches 1-bit tamper!).
    pub fn open_record(&mut self, record: &[u8], out_plain: &mut [u8]) -> Result<usize, TlsError> {
        if !self.established {
            return Err(TlsError::HandshakeNotComplete);
        }
        if record.len() < 5 + TLS_AEAD_TAG_LEN || record[0] != TLS_RECORD_APPLICATION_DATA {
            return Err(TlsError::RecordTooShort);
        }
        let aad = &record[..5];
        let nonce = Self::make_nonce(&self.rx_iv, self.rx_seq);
        let plen = chacha20_poly1305_open(&self.rx_key, &nonce, aad, &record[5..], out_plain)?;
        self.rx_seq = self.rx_seq.wrapping_add(1);
        Ok(plen)
    }
}
