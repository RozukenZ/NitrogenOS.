//! Stage-75: **Pure `#![no_std]` RFC 8032 `Ed25519` Asymmetric Signatures + FIPS 180-4 `SHA-512`**!
//!
//! Zero heap, zero external crates, verified against official RFC 8032 Section 7.1 test vectors!
//! Powers **Nitrogen App Store Root Certificate Verification**:
//! - Only the **32-byte Public Key** is embedded in NitrogenOS EL1 ROM.
//! - The **32-byte Private Signing Seed** stays exclusively on the Nitrogen Store build server.
//! - Even if an attacker dumps the entire kernel binary, they can NEVER forge a
//!   `NitrogenStoreVerified` signature!

pub const ED25519_PUBKEY_LEN: usize = 32;
pub const ED25519_SEED_LEN: usize = 32;
pub const ED25519_SIG_LEN: usize = 64;

// ============================================================================
// 1. FIPS 180-4 SHA-512 (Zero-Heap `#![no_std]`)
// ============================================================================

const SHA512_K: [u64; 80] = [
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
    0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
    0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
    0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
    0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
    0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
    0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
    0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
    0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
    0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
];

pub struct Sha512 {
    state: [u64; 8],
    buf: [u8; 128],
    buf_len: usize,
    total_len: u128,
}

impl Sha512 {
    pub const fn new() -> Self {
        Self {
            state: [
                0x6a09e667f3bcc908,
                0xbb67ae8584caa73b,
                0x3c6ef372fe94f82b,
                0xa54ff53a5f1d36f1,
                0x510e527fade682d1,
                0x9b05688c2b3e6c1f,
                0x1f83d9abfb41bd6b,
                0x5be0cd19137e2179,
            ],
            buf: [0u8; 128],
            buf_len: 0,
            total_len: 0,
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        self.total_len += data.len() as u128;
        let mut off = 0usize;
        if self.buf_len > 0 {
            let take = (128 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            off += take;
            if self.buf_len == 128 {
                let blk = self.buf;
                self.compress(&blk);
                self.buf_len = 0;
            }
        }
        while off + 128 <= data.len() {
            let mut blk = [0u8; 128];
            blk.copy_from_slice(&data[off..off + 128]);
            self.compress(&blk);
            off += 128;
        }
        if off < data.len() {
            let rem = data.len() - off;
            self.buf[..rem].copy_from_slice(&data[off..]);
            self.buf_len = rem;
        }
    }

    pub fn finalize(mut self) -> [u8; 64] {
        let bit_len = self.total_len * 8;
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 112 {
            self.buf[self.buf_len..128].fill(0);
            let blk = self.buf;
            self.compress(&blk);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..112].fill(0);
        self.buf[112..128].copy_from_slice(&bit_len.to_be_bytes());
        let blk = self.buf;
        self.compress(&blk);

        let mut out = [0u8; 64];
        for (i, &w) in self.state.iter().enumerate() {
            out[i * 8..(i + 1) * 8].copy_from_slice(&w.to_be_bytes());
        }
        out
    }

    fn compress(&mut self, block: &[u8; 128]) {
        let mut w = [0u64; 80];
        for i in 0..16 {
            w[i] = u64::from_be_bytes([
                block[i * 8],
                block[i * 8 + 1],
                block[i * 8 + 2],
                block[i * 8 + 3],
                block[i * 8 + 4],
                block[i * 8 + 5],
                block[i * 8 + 6],
                block[i * 8 + 7],
            ]);
        }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..80 {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA512_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }
}

pub fn sha512(data: &[u8]) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(data);
    h.finalize()
}

// ============================================================================
// 2. Field GF(2^255 - 19) using 16 x i64 Limbs (TweetNaCl Exact Arithmetic)
// ============================================================================

type Fe = [i64; 16];

const FE_ZERO: Fe = [0; 16];
const FE_ONE: Fe = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

/// Curve constant `d = -121665 / 121666 mod p`.
const FE_D: Fe = [
    0x78a3, 0x1359, 0x4dca, 0x75eb, 0xd8ab, 0x4141, 0x0a4d, 0x0070,
    0xe898, 0x7779, 0x4079, 0x8cc7, 0xfe73, 0x2b6f, 0x6cee, 0x5203,
];
/// `2 * d mod p`.
const FE_D2: Fe = [
    0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0,
    0xd130, 0xeef3, 0x80f2, 0x198e, 0xfce7, 0x56df, 0xd9dc, 0x2406,
];
/// Base point `B.x`.
const FE_X: Fe = [
    0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c,
    0xdc5c, 0xfdd6, 0xe231, 0xc0a4, 0x53fe, 0xcd6e, 0x36d3, 0x2169,
];
/// Base point `B.y = 4/5 mod p`.
const FE_Y: Fe = [
    0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
    0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
];
/// `sqrt(-1) = 2^((p-1)/4) mod p`.
const FE_I: Fe = [
    0xa0b0, 0x4a0e, 0x1b27, 0xc4ee, 0xe478, 0xad2f, 0x1806, 0x2f43,
    0xd7a7, 0x3dfb, 0x0099, 0x2b4d, 0xdf0b, 0x4fc1, 0x2480, 0x2b83,
];

/// Group order `L = 2^252 + 27742317777372353535851937790883648493` in LE bytes.
const L_BYTES: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
    0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

#[inline]
fn car25519(o: &mut Fe) {
    for i in 0..16 {
        o[i] += 1 << 16;
        let c = o[i] >> 16;
        let next = (i + 1) & 15;
        o[next] += c - 1 + if i == 15 { 37 * (c - 1) } else { 0 };
        o[i] -= c << 16;
    }
}

#[inline]
fn fe_add(a: &Fe, b: &Fe) -> Fe {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = a[i] + b[i];
    }
    o
}

#[inline]
fn fe_sub(a: &Fe, b: &Fe) -> Fe {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = a[i] - b[i];
    }
    o
}

fn fe_mul(a: &Fe, b: &Fe) -> Fe {
    let mut t = [0i64; 31];
    for i in 0..16 {
        for j in 0..16 {
            t[i + j] += a[i] * b[j];
        }
    }
    for i in 0..15 {
        t[i] += 38 * t[i + 16];
    }
    let mut o = [0i64; 16];
    o.copy_from_slice(&t[..16]);
    car25519(&mut o);
    car25519(&mut o);
    o
}

#[inline]
fn fe_sq(a: &Fe) -> Fe {
    fe_mul(a, a)
}

fn fe_cswap(p: &mut Fe, q: &mut Fe, b: u8) {
    let mask = -(i64::from(b));
    for i in 0..16 {
        let t = mask & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

fn fe_unpack(n: &[u8; 32]) -> Fe {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = i64::from(n[2 * i]) + (i64::from(n[2 * i + 1]) << 8);
    }
    o[15] &= 0x7fff;
    o
}

fn fe_pack(n: &Fe) -> [u8; 32] {
    let mut t = *n;
    car25519(&mut t);
    car25519(&mut t);
    car25519(&mut t);
    let mut m = [0i64; 16];
    for _ in 0..2 {
        m[0] = t[0] - 0xffed;
        for i in 1..15 {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        let b = ((m[15] >> 16) & 1) as u8;
        m[14] &= 0xffff;
        fe_cswap(&mut t, &mut m, 1 - b);
    }
    let mut o = [0u8; 32];
    for i in 0..16 {
        o[2 * i] = (t[i] & 0xff) as u8;
        o[2 * i + 1] = ((t[i] >> 8) & 0xff) as u8;
    }
    o
}

fn fe_inv(i: &Fe) -> Fe {
    let mut c = *i;
    for a in (0..=253).rev() {
        c = fe_sq(&c);
        if a != 2 && a != 4 {
            c = fe_mul(&c, i);
        }
    }
    c
}

fn fe_pow2523(i: &Fe) -> Fe {
    let mut c = *i;
    for a in (0..=250).rev() {
        c = fe_sq(&c);
        if a != 1 {
            c = fe_mul(&c, i);
        }
    }
    c
}

fn fe_parity(a: &Fe) -> u8 {
    fe_pack(a)[0] & 1
}

fn fe_neq(a: &Fe, b: &Fe) -> bool {
    let pa = fe_pack(a);
    let pb = fe_pack(b);
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= pa[i] ^ pb[i];
    }
    diff != 0
}

// ============================================================================
// 3. Twisted Edwards Point Operations `(X, Y, Z, T)` & Scalar Reduction `mod L`
// ============================================================================

type Point = [Fe; 4];

const POINT_NEUTRAL: Point = [FE_ZERO, FE_ONE, FE_ONE, FE_ZERO];

fn point_base() -> Point {
    [FE_X, FE_Y, FE_ONE, fe_mul(&FE_X, &FE_Y)]
}

fn point_add(p: &mut Point, q: &Point) {
    let a = fe_sub(&p[1], &p[0]);
    let t = fe_sub(&q[1], &q[0]);
    let a = fe_mul(&a, &t);
    let b = fe_add(&p[0], &p[1]);
    let t = fe_add(&q[0], &q[1]);
    let b = fe_mul(&b, &t);
    let c = fe_mul(&p[3], &q[3]);
    let c = fe_mul(&c, &FE_D2);
    let d = fe_mul(&p[2], &q[2]);
    let d = fe_add(&d, &d);
    let e = fe_sub(&b, &a);
    let f = fe_sub(&d, &c);
    let g = fe_add(&d, &c);
    let h = fe_add(&b, &a);

    p[0] = fe_mul(&e, &f);
    p[1] = fe_mul(&h, &g);
    p[2] = fe_mul(&g, &f);
    p[3] = fe_mul(&e, &h);
}

fn point_cswap(p: &mut Point, q: &mut Point, b: u8) {
    for i in 0..4 {
        fe_cswap(&mut p[i], &mut q[i], b);
    }
}

fn scalarmult(q_in: &Point, s: &[u8; 32]) -> Point {
    let mut p = POINT_NEUTRAL;
    let mut q = *q_in;
    for i in (0..256).rev() {
        let b = (s[i >> 3] >> (i & 7)) & 1;
        point_cswap(&mut p, &mut q, b);
        point_add(&mut q, &p);
        let p_copy = p;
        point_add(&mut p, &p_copy);
        point_cswap(&mut p, &mut q, b);
    }
    p
}

fn scalarbase(s: &[u8; 32]) -> Point {
    let b = point_base();
    scalarmult(&b, s)
}

fn point_pack(p: &Point) -> [u8; 32] {
    let zi = fe_inv(&p[2]);
    let tx = fe_mul(&p[0], &zi);
    let ty = fe_mul(&p[1], &zi);
    let mut r = fe_pack(&ty);
    r[31] ^= fe_parity(&tx) << 7;
    r
}

fn point_unpack_neg(s: &[u8; 32]) -> Option<Point> {
    let y = fe_unpack(s);
    let z = FE_ONE;
    let mut num = fe_sq(&y);
    let den = fe_add(&fe_mul(&num, &FE_D), &FE_ONE);
    num = fe_sub(&num, &z); // u = y^2 - 1

    let den2 = fe_sq(&den);
    let den4 = fe_sq(&den2);
    let den6 = fe_mul(&den4, &den2);
    let mut x = fe_mul(&fe_mul(&den6, &den), &num); // u * v^7
    x = fe_pow2523(&x);
    x = fe_mul(&x, &fe_mul(&num, &fe_mul(&den2, &den))); // u * v^3 * (u * v^7)^((p-5)/8)

    let check = fe_mul(&fe_sq(&x), &den);
    if fe_neq(&check, &num) {
        x = fe_mul(&x, &FE_I);
    }
    let check2 = fe_mul(&fe_sq(&x), &den);
    if fe_neq(&check2, &num) {
        return None;
    }

    if fe_parity(&x) == (s[31] >> 7) {
        x = fe_sub(&FE_ZERO, &x);
    }
    let t = fe_mul(&x, &y);
    Some([x, y, z, t])
}

/// Reduces a 64-limb little-endian integer modulo the Ed25519 group order `L`.
fn mod_l(x: &mut [i64; 64]) -> [u8; 32] {
    for i in (32..64).rev() {
        let mut carry = 0i64;
        for j in (i - 32)..(i - 12) {
            x[j] += carry - 16 * x[i] * i64::from(L_BYTES[j - (i - 32)]);
            carry = (x[j] + 128) >> 8;
            x[j] -= carry << 8;
        }
        x[i - 12] += carry;
        x[i] = 0;
    }
    let mut carry = 0i64;
    for j in 0..32 {
        x[j] += carry - (x[31] >> 4) * i64::from(L_BYTES[j]);
        carry = x[j] >> 8;
        x[j] &= 255;
    }
    for j in 0..32 {
        x[j] -= carry * i64::from(L_BYTES[j]);
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        x[i + 1] += x[i] >> 8;
        out[i] = (x[i] & 255) as u8;
    }
    out
}

fn reduce_64_mod_l(r: &[u8; 64]) -> [u8; 32] {
    let mut x = [0i64; 64];
    for i in 0..64 {
        x[i] = i64::from(r[i]);
    }
    mod_l(&mut x)
}

/// Checks strict canonical RFC 8032 scalar bound `s < L` (prevents signature malleability!).
fn is_canonical_scalar(s: &[u8; 32]) -> bool {
    for i in (0..32).rev() {
        if s[i] < L_BYTES[i] {
            return true;
        }
        if s[i] > L_BYTES[i] {
            return false;
        }
    }
    false
}

// ============================================================================
// 4. Public RFC 8032 Ed25519 API (`public_key`, `sign`, `verify`)
// ============================================================================

/// Derives the 32-byte RFC 8032 Ed25519 public key from a 32-byte private seed.
pub fn ed25519_public_key(seed: &[u8; ED25519_SEED_LEN]) -> [u8; ED25519_PUBKEY_LEN] {
    let mut h = sha512(seed);
    h[0] &= 248;
    h[31] &= 127;
    h[31] |= 64;
    let mut a = [0u8; 32];
    a.copy_from_slice(&h[..32]);
    let p = scalarbase(&a);
    point_pack(&p)
}

/// Signs `msg` deterministically per RFC 8032 Ed25519 using the 32-byte private seed.
pub fn ed25519_sign(seed: &[u8; ED25519_SEED_LEN], msg: &[u8]) -> [u8; ED25519_SIG_LEN] {
    let mut d = sha512(seed);
    d[0] &= 248;
    d[31] &= 127;
    d[31] |= 64;
    let mut a = [0u8; 32];
    a.copy_from_slice(&d[..32]);
    let pk = point_pack(&scalarbase(&a));

    // r = SHA-512(d[32..64] || msg) mod L
    let mut hr = Sha512::new();
    hr.update(&d[32..64]);
    hr.update(msg);
    let r = reduce_64_mod_l(&hr.finalize());
    let r_enc = point_pack(&scalarbase(&r));

    // h = SHA-512(R || A || msg) mod L
    let mut hk = Sha512::new();
    hk.update(&r_enc);
    hk.update(&pk);
    hk.update(msg);
    let h = reduce_64_mod_l(&hk.finalize());

    // S = (r + h * a) mod L
    let mut x = [0i64; 64];
    for i in 0..32 {
        x[i] = i64::from(r[i]);
    }
    for i in 0..32 {
        for j in 0..32 {
            x[i + j] += i64::from(h[i]) * i64::from(a[j]);
        }
    }
    let s_enc = mod_l(&mut x);

    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&r_enc);
    sig[32..64].copy_from_slice(&s_enc);
    sig
}

/// Verifies an RFC 8032 Ed25519 signature against a 32-byte public key & message in `#![no_std]`.
/// Rejects non-canonical `S >= L`, off-curve points, or 1-bit tampering in message/signature/pubkey!
pub fn ed25519_verify(
    pubkey: &[u8; ED25519_PUBKEY_LEN],
    msg: &[u8],
    sig: &[u8; ED25519_SIG_LEN],
) -> bool {
    let mut r_bytes = [0u8; 32];
    let mut s_bytes = [0u8; 32];
    r_bytes.copy_from_slice(&sig[..32]);
    s_bytes.copy_from_slice(&sig[32..64]);
    if !is_canonical_scalar(&s_bytes) {
        return false;
    }

    // Decompress -A (negated pubkey so [S]B + [h](-A) == R!)
    let Some(neg_a) = point_unpack_neg(pubkey) else {
        return false;
    };

    // h = SHA-512(R || A || msg) mod L
    let mut hk = Sha512::new();
    hk.update(&r_bytes);
    hk.update(pubkey);
    hk.update(msg);
    let h = reduce_64_mod_l(&hk.finalize());

    let sb = scalarbase(&s_bytes);
    let mut ha = scalarmult(&neg_a, &h);
    point_add(&mut ha, &sb);
    let r_check = point_pack(&ha);

    let mut diff = 0u8;
    for i in 0..32 {
        diff |= r_check[i] ^ r_bytes[i];
    }
    diff == 0
}
