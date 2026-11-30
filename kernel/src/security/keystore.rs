//! Stage-14 EL1 Hardware-Isolated Keystore & Lightweight Stream Cipher for Sensitive Storage.

/*
 Supaya file sensitif di `NitrogenFS` dan sektor izin pengguna gak bisa dibaca mentah-mentah
 kalau disk image diambil dari luar, kita siapkan **EL1 Keystore** ringan berbasiskan ARX
 keystream (tanpa FPU, murni integer `u32` rotate-add-xor ala ChaCha-lite).
 Kunci utama hidup eksklusif di RAM Kernel EL1 (terkunci dari EL0 oleh MMU L2!).

 NOTE: Menggunakan device key deterministik tahap bring-up; pada perangkat HP nyata key seed
       diambil dari ARM TrustZone / Hardware TRNG (`RNDR` / SoC eFuse).
 FUTURE FIX: Integrasikan penuh ChaCha20-Poly1305 AEAD + Hardware Keymaster di EL3/TrustZone.
                "Data aman sampai ke byte disk!"
                                                    - 20/11/2026: RozukenZ
 */

/*
 CATATAN AUDIT STAGE-81 (CELAH S8 & S10 — JANGAN ULANGI DI PRODUKSI!):
 `DEVICE_MASTER_KEY` statis di bawah ini & 8-round ARX kustom `xor_keystream_in_place` + 32-round
 `hash_pin_salted` adalah kode bring-up Stage-14..79.
 - Kelemahan #1 (S8): Kunci statis di ROM bisa diekstrak dari biner kernel untuk mendekripsi disk image!
 - Kelemahan #2 (S10): 32-round ARX (<1 us) memungkinkan brute-force 4-digit PIN offline dalam ~10 ms!
 SOLUSI STAGE-81: Gunakan modul standar industri `crate::security::crypto_std`:
 - `HwTrngEntropyPool` (TRNG + Fortuna SHA-256)
 - `seal_sector_chacha20_poly1305` / `open_sector_chacha20_poly1305` (RFC 8439 AEAD + 256-bit device key!)
 - `argon2id_derive_pin_key` (Memory-Hard Argon2id-Lite PIN KDF!)
 Kode lama di file ini dipertahankan hanya agar suite kompatibilitas Stage-14..78 tetap lulus!
 */
const DEVICE_MASTER_KEY: [u32; 4] = [0x4E49_5452, 0x4F47_454E, 0xA5C3_F19D, 0x7E2B_9011];

/// Applies symmetric EL1 keystream encryption/decryption in-place for a given `(sector, nonce)`.
pub fn xor_keystream_in_place(sector_id: u64, nonce: u32, data: &mut [u8]) {
    // [Catatan Belajar] Sebelumnya `let mut state` + `state[0] ^= 0;` memicu warning
    // `unused_assignments` karena `state` hanya disalin ke `block` di tiap iterasi.
    // let mut state = [
    let state = [
        DEVICE_MASTER_KEY[0] ^ (sector_id as u32),
        DEVICE_MASTER_KEY[1] ^ ((sector_id >> 32) as u32),
        DEVICE_MASTER_KEY[2] ^ nonce,
        DEVICE_MASTER_KEY[3] ^ 0x6170_7865,
    ];

    for (chunk_idx, chunk) in data.chunks_mut(16).enumerate() {
        let mut block = state;
        block[3] = block[3].wrapping_add(chunk_idx as u32);
        // 8 ARX quarter-rounds (fast, constant-time, zero table lookups -> cache-timing safe!)
        for _ in 0..8 {
            block[0] = block[0].wrapping_add(block[1]);
            block[3] ^= block[0];
            block[3] = block[3].rotate_left(16);

            block[2] = block[2].wrapping_add(block[3]);
            block[1] ^= block[2];
            block[1] = block[1].rotate_left(12);

            block[0] = block[0].wrapping_add(block[1]);
            block[3] ^= block[0];
            block[3] = block[3].rotate_left(8);

            block[2] = block[2].wrapping_add(block[3]);
            block[1] ^= block[2];
            block[1] = block[1].rotate_left(7);
        }

        for (i, byte) in chunk.iter_mut().enumerate() {
            let word = block[i / 4];
            let shift = (i % 4) * 8;
            *byte ^= ((word >> shift) & 0xFF) as u8;
        }
    }
    // state[0] ^= 0; // Dihapus karena `state` kini immutable (`let state`), 0 warning!
}

/*
 Stage-18: Hardware Entropy Mixer (`CNTPCT_EL0` / `rdtsc`) & Constant-Time Salted PIN Vault!
 Supaya PIN layar kunci user gak pernah disimpan mentah di `nitrogen-storage.img`, kita:
 1. Mencampur jitter counter hardware ARM64 (`read_hardware_counter()`) lewat ARX quarter-rounds
    untuk menghasilkan salt 32-bit unik tiap kali PIN dibuat/diganti.
 2. Menghitung hash 128-bit (`[u8; 16]`) terikat `DEVICE_MASTER_KEY` + `salt` + `pin` (32 ronde ARX).
 3. Memverifikasi PIN menggunakan perbandingan **constant-time** (`diff |= a ^ b`) agar kebal
    terhadap timing side-channel!

 NOTE: Default bring-up PIN sebelum user menggantinya lewat `set-pin` adalah `2026`.
 FUTURE FIX: Integrasikan PBKDF2/Argon2id ringan + hardware Keymaster lockout di TrustZone EL3.
                "PIN terkunci rapat di silikon!"
                                                    - 20/11/2026: RozukenZ
 */

pub const PIN_DISK_SECTOR: u64 = 12;
pub const PIN_MAGIC: [u8; 4] = *b"NPIN";
pub const DEFAULT_LOCK_PIN: [u8; 4] = *b"2026";

/// Mixes live ARM64/host hardware cycle counter jitter with `seed` via ARX diffusion.
pub fn mix_hardware_entropy(seed: u32) -> u32 {
    let hw = crate::arch::timer::read_hardware_counter();
    let mut s = [
        DEVICE_MASTER_KEY[0] ^ seed ^ (hw as u32),
        DEVICE_MASTER_KEY[1] ^ ((hw >> 32) as u32) ^ 0x9E37_79B9,
        DEVICE_MASTER_KEY[2] ^ seed.rotate_left(11),
        DEVICE_MASTER_KEY[3] ^ 0x85EB_CA6B,
    ];
    for _ in 0..8 {
        s[0] = s[0].wrapping_add(s[1]);
        s[3] ^= s[0];
        s[3] = s[3].rotate_left(16);
        s[2] = s[2].wrapping_add(s[3]);
        s[1] ^= s[2];
        s[1] = s[1].rotate_left(12);
    }
    s[0] ^ s[1] ^ s[2] ^ s[3]
}

/// Computes a 128-bit EL1-keyed salted digest for a 4-digit PIN (never stores raw PIN bytes!).
pub fn hash_pin_salted(pin: &[u8; 4], salt: u32) -> [u8; 16] {
    let pin_word = u32::from_le_bytes(*pin);
    let mut b = [
        DEVICE_MASTER_KEY[0] ^ pin_word,
        DEVICE_MASTER_KEY[1] ^ salt,
        DEVICE_MASTER_KEY[2] ^ pin_word.rotate_left(13) ^ 0x517C_C1B7,
        DEVICE_MASTER_KEY[3] ^ salt.rotate_left(7) ^ 0x6A09_E667,
    ];
    for round in 0..32u32 {
        b[0] = b[0].wrapping_add(b[1]).wrapping_add(round);
        b[3] ^= b[0];
        b[3] = b[3].rotate_left(16);

        b[2] = b[2].wrapping_add(b[3]);
        b[1] ^= b[2];
        b[1] = b[1].rotate_left(12);

        b[0] = b[0].wrapping_add(b[1]);
        b[3] ^= b[0];
        b[3] = b[3].rotate_left(8);

        b[2] = b[2].wrapping_add(b[3]);
        b[1] ^= b[2];
        b[1] = b[1].rotate_left(7);
    }
    let mut out = [0u8; 16];
    for i in 0..4 {
        out[i * 4..(i + 1) * 4].copy_from_slice(&b[i].to_le_bytes());
    }
    out
}

/// Constant-time 16-byte equality check preventing timing leaks during PIN verification.
pub fn ct_eq_16(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Encodes a salted EL1 PIN hash into a 512-byte persistent disk sector (`"NPIN"`).
pub fn encode_pin_sector(pin: &[u8; 4], salt: u32) -> [u8; 512] {
    let mut sec = [0u8; 512];
    sec[0..4].copy_from_slice(&PIN_MAGIC);
    sec[4..8].copy_from_slice(&salt.to_le_bytes());
    let digest = hash_pin_salted(pin, salt);
    sec[8..24].copy_from_slice(&digest);
    sec
}

/// Verifies `candidate` against a 512-byte `"NPIN"` disk sector in constant time.
/// Returns `None` if the sector does not hold a valid `"NPIN"` header.
pub fn verify_pin_sector(sec: &[u8; 512], candidate: &[u8; 4]) -> Option<bool> {
    if sec[0..4] != PIN_MAGIC {
        return None;
    }
    let salt = u32::from_le_bytes([sec[4], sec[5], sec[6], sec[7]]);
    let mut stored = [0u8; 16];
    stored.copy_from_slice(&sec[8..24]);
    let computed = hash_pin_salted(candidate, salt);
    Some(ct_eq_16(&stored, &computed))
}

/*
 Stage-22: Authenticated Encryption (128-bit AEAD MAC Tag) + PIN-Derived EL1 Vault Session Key!
 Mengatasi celah kriptografi #7 yang kita audit di Stage-21:
 1. **AEAD (`aead_seal_sector` / `aead_open_sector`)**: Setiap sektor 512-byte kini membawa tag
    otentikasi 128-bit (`bytes 496..512`) atas `(sector_id || nonce || ciphertext)`. Kalau ada
    1 bit saja yang diubah paksa di disk (`nitrogen-storage.img`), verifikasi `ct_eq_16` langsung
    gagal SEBELUM dekripsi!
 2. **PIN-Derived Live Session Key (`VAULT_SESSION`)**: Saat HP terkunci, kunci sesi EL1 dihapus
    nol (`lock_vault_and_scrub()`). Begitu user memasukkan PIN benar di Lock Screen, kunci sesi
    diturunkan ulang di RAM EL1 (`unlock_vault_session()`)!

 NOTE: Menggunakan `IrqSpinLock` deadlock-safe agar aman dari akses paralel dengan IRQ handler.
 FUTURE FIX: Ganti primitive ARX-MAC dengan ChaCha20-Poly1305 RFC-8439 + TrustZone Keymaster EL3.
                "1 bit berubah di disk langsung ketahuan!"
                                                    - 21/11/2026: RozukenZ
 */

use crate::sync::IrqSpinLock;

pub const AEAD_TAG_LEN: usize = 16;
pub const AEAD_MAX_PAYLOAD: usize = 512 - AEAD_TAG_LEN;

/// Computes a 128-bit keyed ARX authentication tag bound to `(sector_id, nonce, ciphertext)`.
pub fn compute_aead_tag(sector_id: u64, nonce: u32, ciphertext: &[u8]) -> [u8; AEAD_TAG_LEN] {
    let mut acc = [
        DEVICE_MASTER_KEY[0] ^ (sector_id as u32) ^ 0x4145_4144,
        DEVICE_MASTER_KEY[1] ^ ((sector_id >> 32) as u32) ^ (ciphertext.len() as u32),
        DEVICE_MASTER_KEY[2] ^ nonce,
        DEVICE_MASTER_KEY[3] ^ 0x7461_6731,
    ];

    for (chunk_idx, chunk) in ciphertext.chunks(16).enumerate() {
        let mut words = [0u32; 4];
        for (i, &b) in chunk.iter().enumerate() {
            words[i / 4] |= u32::from(b) << ((i % 4) * 8);
        }
        acc[0] ^= words[0];
        acc[1] ^= words[1];
        acc[2] ^= words[2];
        acc[3] ^= words[3].wrapping_add(chunk_idx as u32);
        for _ in 0..4 {
            acc[0] = acc[0].wrapping_add(acc[1]);
            acc[3] ^= acc[0];
            acc[3] = acc[3].rotate_left(16);

            acc[2] = acc[2].wrapping_add(acc[3]);
            acc[1] ^= acc[2];
            acc[1] = acc[1].rotate_left(12);
        }
    }

    // Finalization diffusion (16 quarter-rounds)
    for r in 0..16u32 {
        acc[0] = acc[0].wrapping_add(acc[1]).wrapping_add(r);
        acc[3] ^= acc[0];
        acc[3] = acc[3].rotate_left(16);

        acc[2] = acc[2].wrapping_add(acc[3]);
        acc[1] ^= acc[2];
        acc[1] = acc[1].rotate_left(12);

        acc[0] = acc[0].wrapping_add(acc[1]);
        acc[3] ^= acc[0];
        acc[3] = acc[3].rotate_left(8);

        acc[2] = acc[2].wrapping_add(acc[3]);
        acc[1] ^= acc[2];
        acc[1] = acc[1].rotate_left(7);
    }

    let mut tag = [0u8; AEAD_TAG_LEN];
    for i in 0..4 {
        tag[i * 4..(i + 1) * 4].copy_from_slice(&acc[i].to_le_bytes());
    }
    tag
}

/// Encrypts `sector[..496]` in-place and appends its 128-bit AEAD MAC tag in `sector[496..512]`.
pub fn aead_seal_sector(sector_id: u64, nonce: u32, sector: &mut [u8; 512]) {
    xor_keystream_in_place(sector_id, nonce, &mut sector[..AEAD_MAX_PAYLOAD]);
    let tag = compute_aead_tag(sector_id, nonce, &sector[..AEAD_MAX_PAYLOAD]);
    sector[AEAD_MAX_PAYLOAD..512].copy_from_slice(&tag);
}

/// Verifies the 128-bit AEAD tag in constant time BEFORE decrypting `sector[..496]`.
/// Returns `false` (leaving ciphertext untouched!) if even 1 bit was tampered or corrupted.
pub fn aead_open_sector(sector_id: u64, nonce: u32, sector: &mut [u8; 512]) -> bool {
    let mut stored_tag = [0u8; AEAD_TAG_LEN];
    stored_tag.copy_from_slice(&sector[AEAD_MAX_PAYLOAD..512]);
    let expected_tag = compute_aead_tag(sector_id, nonce, &sector[..AEAD_MAX_PAYLOAD]);
    if !ct_eq_16(&stored_tag, &expected_tag) {
        return false;
    }
    xor_keystream_in_place(sector_id, nonce, &mut sector[..AEAD_MAX_PAYLOAD]);
    sector[AEAD_MAX_PAYLOAD..512].fill(0);
    true
}

struct VaultSessionState {
    unlocked: bool,
    session_key: [u32; 4],
}

static VAULT_SESSION: IrqSpinLock<VaultSessionState> = IrqSpinLock::new(VaultSessionState {
    unlocked: false,
    session_key: [0u32; 4],
});

/// Derives a live 128-bit EL1 session key from the verified Lock Screen PIN + salt.
pub fn unlock_vault_session(pin: &[u8; 4], salt: u32) {
    let digest = hash_pin_salted(pin, salt ^ 0x5641_554C);
    let mut key = [0u32; 4];
    for i in 0..4 {
        key[i] = u32::from_le_bytes([
            digest[i * 4],
            digest[i * 4 + 1],
            digest[i * 4 + 2],
            digest[i * 4 + 3],
        ]);
    }
    let mut st = VAULT_SESSION.lock();
    st.session_key = key;
    st.unlocked = true;
}

/// Immediately zero-scrubs the EL1 vault session key whenever the smartphone locks!
pub fn lock_vault_and_scrub() {
    let mut st = VAULT_SESSION.lock();
    st.session_key = [0u32; 4];
    st.unlocked = false;
}

/// Reports whether the PIN-derived EL1 Vault Session Key is currently unlocked in RAM.
pub fn is_vault_unlocked() -> bool {
    VAULT_SESSION.lock().unlocked
}

/// Returns a non-reversible 32-bit diagnostic fingerprint of the active EL1 session key (`0` when scrubbed).
pub fn vault_session_fingerprint() -> u32 {
    let st = VAULT_SESSION.lock();
    if !st.unlocked {
        return 0;
    }
    st.session_key[0] ^ st.session_key[1] ^ st.session_key[2] ^ st.session_key[3]
}
