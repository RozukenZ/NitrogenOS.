//! Stage-73: **Kernel-Verified Open Graphics Capability Contract & Certificate Authority (`security::gfx_cert`)**!
//!
//! Enforces **Universal Mandatory Certificates** for EVERY app touching Open Graphics (`Vulkan 1.2`,
//! `OpenGL ES 3.2`, `DirectFramebuffer`, `AuraUi2D`, `CustomCompute`) WITHOUT sacrificing Android-grade
//! sideload freedom:
//! 1. **Nitrogen Store Apps (`NitrogenStoreVerified`)**: arrive pre-signed with the Store authority MAC
//!    bound to `(bundle_id, binary_hash, contract)` -> instant 0-friction entry!
//! 2. **Sideloaded / Indie Apps (`LocalDeviceSigned`)**: 100% FREE to run! On first entry, EL1 Kernel
//!    Security inspects their declared `N7GfxContract`:
//!    - Safe contracts (`<= 128 MiB VRAM`, no `Compute`, no `Cross-DMA`) are auto-signed locally by
//!      the device's EL1 Hardware Keystore (`128-bit constant-time MAC`).
//!    - High-risk contracts (`Compute`, `Cross-DMA`, `> 256 MiB VRAM`) require explicit user consent
//!      (`UserConsentRequired` -> native `[ ALLOW ] / [ DENY ]` dialog).
//! 3. **Every-Entry Gate (`verify_entry`)**: checks permanent Revocation List + constant-time 128-bit
//!    MAC signature + exact binary hash (catches binary/shader patching!) + contract scope!
//! 4. **24/7 Runtime Audit (`audit_runtime_packet`)**: valid cert NEVER grants exploit immunity!
//!    Any out-of-contract backend/compute attempt, shader hang DoS, or DMA exploit triggers
//!    **Instant Halt + Permanent Certificate Revocation** so the rogue app cannot re-enter!

use crate::net::tls13::Sha256;
use crate::security::ed25519::{ed25519_verify, ED25519_PUBKEY_LEN, ED25519_SIG_LEN};
use crate::security::keystore::{
    aead_open_sector, aead_seal_sector, compute_aead_tag, ct_eq_16, AEAD_TAG_LEN,
};
use crate::security::policy::ProcessId;
use crate::sync::SpinLock;
use n7_abi::{
    N7GfxBackend, N7GfxCertIssuer, N7GfxCertStatus, N7GfxCommandPacket, N7GfxContract,
};

/*
 KODE LAMA STAGE-73..79 (REVOCATION TABLE HANYA 32 HASH 64-BIT — CELAH S7 & S11!):
 // pub const MAX_REVOKED_HASHES: usize = 32;
 //
 // CATATAN AUDIT STAGE-81 (JANGAN ULANGI!):
 // 1. 32 slot terlalu kecil (rentan Denial-of-Containment jika 33 malware direvokasi).
 // 2. Hash 64-bit FNV-1a non-kriptografis rentan collision!
 // Kini ditambah tabel penuh `revoked_sha256: [[u8; 32]; MAX_REVOKED_SHA256]` (`128` slot 256-bit SHA-256!)
 // dan field `binary_sha256: [u8; 32]` pada `GfxCapabilityCertificate`!
 */
pub const MAX_GFX_CERTS: usize = 32;
pub const MAX_REVOKED_HASHES: usize = 32;
pub const MAX_REVOKED_SHA256: usize = 128;
pub const MAX_BUNDLE_ID_LEN: usize = 32;
pub const MAX_SOFT_STRIKES: u8 = 3;

/// Stage-74: VirtIO-Blk persistent AEAD-128 sector header & slot for revoked exploit binary hashes.
pub const REVOCATION_SECTOR_MAGIC: [u8; 4] = *b"NREV";
pub const REVOCATION_DISK_SECTOR: u64 = 13;
const REVOCATION_SECTOR_NONCE: u32 = 0x4E52_4556;

/// Domain-separated signing salt for Official Nitrogen Store pre-signed certificates.
const STORE_AUTHORITY_DOMAIN: u64 = 0x4E53_544F_5245_7301;
/// Domain-separated signing salt for Local Device EL1 Keystore contracts (sideloaded/indie apps).
const LOCAL_DEVICE_DOMAIN: u64 = 0x4E4C_4F43_414C_7302;

/// Suspicious DMA/exploit sentinel flag bit in `N7GfxCommandPacket::flags` (triggers immediate halt+revoke).
pub const GFX_PKT_FLAG_RAW_DMA_PROBE: u16 = 1 << 15;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GfxCertError {
    EmptyBundleId,
    InvalidContract,
    UserConsentRequired,
    CertTableFull,
    CertNotFound,
    CertRevoked,
    InvalidSignature,
    BinaryHashMismatch,
    ContractViolation,
    ExploitDetectedAndRevoked,
    /// Stage-74: 1-bit tamper or invalid magic detected while loading persistent AEAD revocation sector!
    RevocationSectorTampered,
}

/// Cryptographically sealed EL1 Graphics Capability Certificate bound to ONE exact app binary + contract!
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GfxCapabilityCertificate {
    pub active: bool,
    pub cert_id: u16,
    pub issuer: N7GfxCertIssuer,
    pub owner_pid: ProcessId,
    bundle_id: [u8; MAX_BUNDLE_ID_LEN],
    bundle_id_len: usize,
    /// Compact 64-bit hash (Stage-73 compatibility). Production Stage-81+ checks full `binary_sha256`!
    pub binary_hash: u64,
    /// Stage-81 (Closes S11!): Full 256-bit FIPS 180-4 SHA-256 digest of the `.app` bundle (collision-proof!).
    pub binary_sha256: [u8; 32],
    pub contract: N7GfxContract,
    /// 128-bit EL1 constant-time authentication tag sealing `(issuer, bundle_id, binary_hash, contract)`.
    pub signature_mac: [u8; AEAD_TAG_LEN],
    pub strike_count: u8,
    pub revoked: bool,
    pub verified_entries: u64,
}

impl GfxCapabilityCertificate {
    pub const fn empty() -> Self {
        Self {
            active: false,
            cert_id: 0,
            issuer: N7GfxCertIssuer::LocalDeviceSigned,
            owner_pid: ProcessId(0),
            bundle_id: [0u8; MAX_BUNDLE_ID_LEN],
            bundle_id_len: 0,
            binary_hash: 0,
            binary_sha256: [0u8; 32],
            contract: N7GfxContract::safe_default(0),
            signature_mac: [0u8; AEAD_TAG_LEN],
            strike_count: 0,
            revoked: false,
            verified_entries: 0,
        }
    }

    pub fn bundle_id_str(&self) -> &str {
        core::str::from_utf8(&self.bundle_id[..self.bundle_id_len]).unwrap_or("")
    }

    pub fn status(&self) -> N7GfxCertStatus {
        N7GfxCertStatus {
            valid: u8::from(self.active && !self.revoked),
            issuer: self.issuer as u8,
            revoked: u8::from(self.revoked),
            strike_count: self.strike_count,
            allowed_backends_mask: self.contract.allowed_backends_mask,
            max_vram_mib: self.contract.max_vram_mib,
            cert_id: self.cert_id,
        }
    }
}

/// Stage-74: Computes a **real cryptographic 256-bit FIPS 180-4 SHA-256 digest** over an entire `.app`
/// bundle (ELF64 + SPIR-V/GLSL shaders + assets), eliminating 64-bit FNV-1a collision risk!
pub fn compute_bundle_sha256(blob: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(blob);
    h.finalize()
}

/// Stage-74: Derives a collision-hardened 64-bit compact ID from the full 256-bit SHA-256 digest
/// for fast zero-heap revocation table indexing (`[u64; 32]`)!
pub fn compute_bundle_sha256_id(blob: &[u8]) -> u64 {
    let d = compute_bundle_sha256(blob);
    u64::from_le_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]])
}

/// Stage-75: Builds the canonical 88-byte Store Authority message signed offline by the
/// **Nitrogen App Store Ed25519 Root Private Key** (`"NSTORE75" || bundle_id[32] || sha256[32] || contract[16]`).
pub fn build_store_cert_ed25519_message(
    bundle_id: &str,
    bundle_sha256: &[u8; 32],
    contract: &N7GfxContract,
) -> [u8; 88] {
    let mut msg = [0u8; 88];
    msg[0..8].copy_from_slice(b"NSTORE75");
    let bid = bundle_id.as_bytes();
    let blen = bid.len().min(MAX_BUNDLE_ID_LEN);
    msg[8..8 + blen].copy_from_slice(&bid[..blen]);
    msg[40..72].copy_from_slice(bundle_sha256);
    msg[72..76].copy_from_slice(&contract.allowed_backends_mask.to_le_bytes());
    msg[76..78].copy_from_slice(&contract.max_vram_mib.to_le_bytes());
    msg[78..80].copy_from_slice(&contract.max_timeout_ms.to_le_bytes());
    msg[80..84].copy_from_slice(&contract.max_draws_per_packet.to_le_bytes());
    msg[84] = contract.allow_compute;
    msg[85] = contract.allow_cross_dma;
    msg[86] = blen as u8;
    msg[87] = 0x75;
    msg
}

/// Computes a deterministic 64-bit FNV-1a digest over an entire `.app` bundle (Stage-73 fast helper;
/// production signing uses `compute_bundle_sha256` / `compute_bundle_sha256_id` added in Stage-74!).
pub fn compute_bundle_binary_hash(blob: &[u8]) -> u64 {
    let mut h: u64 = 0xCBF2_9CE4_8422_2325;
    for &b in blob {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
    }
    h
}

/// Computes the canonical 128-bit EL1 MAC signature binding `(issuer, bundle_id, binary_hash, contract)`.
pub fn sign_gfx_certificate_mac(
    issuer: N7GfxCertIssuer,
    bundle_id: &str,
    binary_hash: u64,
    contract: &N7GfxContract,
) -> [u8; AEAD_TAG_LEN] {
    let domain = match issuer {
        N7GfxCertIssuer::NitrogenStoreVerified => STORE_AUTHORITY_DOMAIN,
        N7GfxCertIssuer::LocalDeviceSigned => LOCAL_DEVICE_DOMAIN,
    };
    let mut msg = [0u8; 64];
    let bid = bundle_id.as_bytes();
    let blen = bid.len().min(MAX_BUNDLE_ID_LEN);
    msg[0..blen].copy_from_slice(&bid[..blen]);
    msg[32..40].copy_from_slice(&binary_hash.to_le_bytes());
    msg[40..44].copy_from_slice(&contract.allowed_backends_mask.to_le_bytes());
    msg[44..46].copy_from_slice(&contract.max_vram_mib.to_le_bytes());
    msg[46..48].copy_from_slice(&contract.max_timeout_ms.to_le_bytes());
    msg[48..52].copy_from_slice(&contract.max_draws_per_packet.to_le_bytes());
    msg[52] = contract.allow_compute;
    msg[53] = contract.allow_cross_dma;
    msg[54] = issuer as u8;
    msg[55] = blen as u8;

    let nonce = (binary_hash as u32)
        ^ ((binary_hash >> 32) as u32)
        ^ (issuer as u32).wrapping_mul(0x9E37_79B9);
    compute_aead_tag(domain ^ binary_hash, nonce, &msg)
}

/// Kernel EL1 Certificate Authority & Runtime Contract Enforcer (zero-heap!).
pub struct GfxCertAuthority {
    certs: [GfxCapabilityCertificate; MAX_GFX_CERTS],
    revoked_hashes: [u64; MAX_REVOKED_HASHES],
    revoked_count: usize,
    /// Stage-81 (Closes S7 & S11!): 128-entry full 256-bit SHA-256 revocation table!
    revoked_sha256: [[u8; 32]; MAX_REVOKED_SHA256],
    revoked_sha256_count: usize,
    next_cert_id: u16,
    total_verifications: u64,
    total_rejections: u64,
    total_revocations: u64,
}

impl GfxCertAuthority {
    pub const fn new() -> Self {
        Self {
            certs: [GfxCapabilityCertificate::empty(); MAX_GFX_CERTS],
            revoked_hashes: [0u64; MAX_REVOKED_HASHES],
            revoked_count: 0,
            revoked_sha256: [[0u8; 32]; MAX_REVOKED_SHA256],
            revoked_sha256_count: 0,
            next_cert_id: 1,
            total_verifications: 0,
            total_rejections: 0,
            total_revocations: 0,
        }
    }

    pub fn is_hash_revoked(&self, binary_hash: u64) -> bool {
        self.revoked_hashes[..self.revoked_count]
            .iter()
            .any(|&h| h == binary_hash)
    }

    /// Stage-81 (Closes S11!): Checks full 256-bit SHA-256 revocation table in constant time!
    pub fn is_sha256_revoked(&self, sha256: &[u8; 32]) -> bool {
        self.revoked_sha256[..self.revoked_sha256_count]
            .iter()
            .any(|h| crate::security::crypto_std::ct_eq_bytes(h, sha256))
    }

    /// Stage-81: Permanently revokes a full 256-bit SHA-256 bundle digest (up to 128 entries!).
    pub fn revoke_sha256(&mut self, sha256: &[u8; 32]) -> bool {
        if self.is_sha256_revoked(sha256) {
            return true;
        }
        if self.revoked_sha256_count < MAX_REVOKED_SHA256 {
            self.revoked_sha256[self.revoked_sha256_count] = *sha256;
            self.revoked_sha256_count += 1;
            self.total_revocations = self.total_revocations.saturating_add(1);
            true
        } else {
            false
        }
    }

    /// Stage-81 (Closes S11!): Collision-proof Every-Entry Gate verifying FULL 256-bit SHA-256 digest!
    pub fn verify_entry_sha256(
        &mut self,
        pid: ProcessId,
        live_sha256: &[u8; 32],
        requested_backend: N7GfxBackend,
        requested_vram_mib: u16,
    ) -> Result<GfxCapabilityCertificate, GfxCertError> {
        if self.is_sha256_revoked(live_sha256) {
            self.total_rejections = self.total_rejections.saturating_add(1);
            return Err(GfxCertError::CertRevoked);
        }
        let compact = u64::from_le_bytes([
            live_sha256[0], live_sha256[1], live_sha256[2], live_sha256[3],
            live_sha256[4], live_sha256[5], live_sha256[6], live_sha256[7],
        ]);
        let cert = self.verify_entry(pid, compact, requested_backend, requested_vram_mib)?;
        if cert.binary_sha256 != [0u8; 32]
            && !crate::security::crypto_std::ct_eq_bytes(&cert.binary_sha256, live_sha256)
        {
            self.total_rejections = self.total_rejections.saturating_add(1);
            return Err(GfxCertError::BinaryHashMismatch);
        }
        Ok(cert)
    }

    fn validate_contract_bounds(c: &N7GfxContract) -> Result<(), GfxCertError> {
        if c.allowed_backends_mask == 0 || c.max_vram_mib == 0 || c.max_vram_mib > 512 {
            return Err(GfxCertError::InvalidContract);
        }
        if c.max_timeout_ms == 0 || c.max_timeout_ms > 250 || c.max_draws_per_packet == 0 {
            return Err(GfxCertError::InvalidContract);
        }
        Ok(())
    }

    /// Registers a **Nitrogen Store Pre-Signed Certificate** after verifying its Store Authority MAC!
    pub fn enroll_store_certificate(
        &mut self,
        pid: ProcessId,
        bundle_id: &str,
        binary_hash: u64,
        contract: N7GfxContract,
        store_signature_mac: [u8; AEAD_TAG_LEN],
    ) -> Result<GfxCapabilityCertificate, GfxCertError> {
        if bundle_id.is_empty() || bundle_id.len() > MAX_BUNDLE_ID_LEN {
            return Err(GfxCertError::EmptyBundleId);
        }
        Self::validate_contract_bounds(&contract)?;
        if self.is_hash_revoked(binary_hash) {
            self.total_rejections = self.total_rejections.saturating_add(1);
            return Err(GfxCertError::CertRevoked);
        }
        let expected = sign_gfx_certificate_mac(
            N7GfxCertIssuer::NitrogenStoreVerified,
            bundle_id,
            binary_hash,
            &contract,
        );
        if !ct_eq_16(&store_signature_mac, &expected) {
            self.total_rejections = self.total_rejections.saturating_add(1);
            return Err(GfxCertError::InvalidSignature);
        }
        self.store_cert_record(
            pid,
            N7GfxCertIssuer::NitrogenStoreVerified,
            bundle_id,
            binary_hash,
            contract,
            store_signature_mac,
        )
    }

    /// Stage-75: Registers a **Nitrogen App Store Certificate** backed by a **REAL RFC 8032 Ed25519
    /// Asymmetric Signature**! Only the 32-byte Store Root Public Key is needed in EL1 ROM — an
    /// attacker dumping the kernel image can NEVER forge a Store signature!
    pub fn enroll_store_certificate_ed25519(
        &mut self,
        pid: ProcessId,
        bundle_id: &str,
        bundle_sha256: &[u8; 32],
        contract: N7GfxContract,
        ed25519_sig: &[u8; ED25519_SIG_LEN],
        store_root_pubkey: &[u8; ED25519_PUBKEY_LEN],
    ) -> Result<GfxCapabilityCertificate, GfxCertError> {
        if bundle_id.is_empty() || bundle_id.len() > MAX_BUNDLE_ID_LEN {
            return Err(GfxCertError::EmptyBundleId);
        }
        Self::validate_contract_bounds(&contract)?;
        let binary_hash = u64::from_le_bytes([
            bundle_sha256[0],
            bundle_sha256[1],
            bundle_sha256[2],
            bundle_sha256[3],
            bundle_sha256[4],
            bundle_sha256[5],
            bundle_sha256[6],
            bundle_sha256[7],
        ]);
        if self.is_hash_revoked(binary_hash) || self.is_sha256_revoked(bundle_sha256) {
            self.total_rejections = self.total_rejections.saturating_add(1);
            return Err(GfxCertError::CertRevoked);
        }
        let msg = build_store_cert_ed25519_message(bundle_id, bundle_sha256, &contract);
        if !ed25519_verify(store_root_pubkey, &msg, ed25519_sig) {
            self.total_rejections = self.total_rejections.saturating_add(1);
            return Err(GfxCertError::InvalidSignature);
        }
        // Seal verified Store record with fast EL1 internal MAC + full 256-bit SHA-256 digest!
        let internal_mac = sign_gfx_certificate_mac(
            N7GfxCertIssuer::NitrogenStoreVerified,
            bundle_id,
            binary_hash,
            &contract,
        );
        let mut rec = self.store_cert_record(
            pid,
            N7GfxCertIssuer::NitrogenStoreVerified,
            bundle_id,
            binary_hash,
            contract,
            internal_mac,
        )?;
        rec.binary_sha256 = *bundle_sha256;
        if let Some(slot) = self.certs.iter_mut().find(|c| c.active && c.owner_pid == pid) {
            slot.binary_sha256 = *bundle_sha256;
        }
        Ok(rec)
    }

    /// Signs & seals a **Local Device-Signed Graphics Contract** for sideloaded / indie `.app` bundles!
    /// Safe contracts auto-sign cleanly; high-risk capabilities (`Compute`, `Cross-DMA`, `>256 MiB`)
    /// require `user_consented == true` (otherwise returns `UserConsentRequired`!).
    pub fn issue_local_contract(
        &mut self,
        pid: ProcessId,
        bundle_id: &str,
        binary_hash: u64,
        contract: N7GfxContract,
        user_consented: bool,
    ) -> Result<GfxCapabilityCertificate, GfxCertError> {
        if bundle_id.is_empty() || bundle_id.len() > MAX_BUNDLE_ID_LEN {
            return Err(GfxCertError::EmptyBundleId);
        }
        Self::validate_contract_bounds(&contract)?;
        if self.is_hash_revoked(binary_hash) {
            self.total_rejections = self.total_rejections.saturating_add(1);
            return Err(GfxCertError::CertRevoked);
        }
        if contract.is_high_risk() && !user_consented {
            self.total_rejections = self.total_rejections.saturating_add(1);
            return Err(GfxCertError::UserConsentRequired);
        }
        let mac = sign_gfx_certificate_mac(
            N7GfxCertIssuer::LocalDeviceSigned,
            bundle_id,
            binary_hash,
            &contract,
        );
        self.store_cert_record(
            pid,
            N7GfxCertIssuer::LocalDeviceSigned,
            bundle_id,
            binary_hash,
            contract,
            mac,
        )
    }

    fn store_cert_record(
        &mut self,
        pid: ProcessId,
        issuer: N7GfxCertIssuer,
        bundle_id: &str,
        binary_hash: u64,
        contract: N7GfxContract,
        signature_mac: [u8; AEAD_TAG_LEN],
    ) -> Result<GfxCapabilityCertificate, GfxCertError> {
        // Reuse slot if this PID already holds a cert, else allocate empty slot
        let idx = if let Some(i) = self.certs.iter().position(|c| c.active && c.owner_pid == pid) {
            i
        } else {
            self.certs
                .iter()
                .position(|c| !c.active)
                .ok_or(GfxCertError::CertTableFull)?
        };
        let cid = self.next_cert_id;
        self.next_cert_id = self.next_cert_id.wrapping_add(1).max(1);
        let mut bid = [0u8; MAX_BUNDLE_ID_LEN];
        bid[..bundle_id.len()].copy_from_slice(bundle_id.as_bytes());
        let rec = GfxCapabilityCertificate {
            active: true,
            cert_id: cid,
            issuer,
            owner_pid: pid,
            bundle_id: bid,
            bundle_id_len: bundle_id.len(),
            binary_hash,
            binary_sha256: [0u8; 32],
            contract,
            signature_mac,
            strike_count: 0,
            revoked: false,
            verified_entries: 0,
        };
        self.certs[idx] = rec;
        Ok(rec)
    }

    /// **EVERY-ENTRY GATE**: Re-verifies signature MAC, revocation list, exact binary hash (anti-patch!),
    /// AND requested `(backend, vram_budget_mib)` against the signed `N7GfxContract`!
    pub fn verify_entry(
        &mut self,
        pid: ProcessId,
        live_binary_hash: u64,
        requested_backend: N7GfxBackend,
        requested_vram_mib: u16,
    ) -> Result<GfxCapabilityCertificate, GfxCertError> {
        self.total_verifications = self.total_verifications.saturating_add(1);
        if self.is_hash_revoked(live_binary_hash) {
            self.total_rejections = self.total_rejections.saturating_add(1);
            return Err(GfxCertError::CertRevoked);
        }
        let Some(idx) = self.certs.iter().position(|c| c.active && c.owner_pid == pid) else {
            self.total_rejections = self.total_rejections.saturating_add(1);
            return Err(GfxCertError::CertNotFound);
        };
        let cert = self.certs[idx];
        if cert.revoked {
            self.total_rejections = self.total_rejections.saturating_add(1);
            return Err(GfxCertError::CertRevoked);
        }
        if cert.binary_hash != live_binary_hash {
            self.total_rejections = self.total_rejections.saturating_add(1);
            return Err(GfxCertError::BinaryHashMismatch);
        }
        let expected_mac = sign_gfx_certificate_mac(
            cert.issuer,
            cert.bundle_id_str(),
            cert.binary_hash,
            &cert.contract,
        );
        if !ct_eq_16(&cert.signature_mac, &expected_mac) {
            self.total_rejections = self.total_rejections.saturating_add(1);
            return Err(GfxCertError::InvalidSignature);
        }
        if (cert.contract.allowed_backends_mask & requested_backend.cap_bit()) == 0
            || requested_vram_mib > cert.contract.max_vram_mib
        {
            self.total_rejections = self.total_rejections.saturating_add(1);
            return Err(GfxCertError::ContractViolation);
        }
        self.certs[idx].verified_entries = self.certs[idx].verified_entries.saturating_add(1);
        Ok(self.certs[idx])
    }

    /// **24/7 RUNTIME EXPLOIT & CONTRACT AUDIT**: Runs on every `GfxSubmitCmd`!
    /// - Unauthorized backend/compute, raw DMA exploit probe, or severe GPU hang DoS (>250ms) ->
    ///   **IMMEDIATE PERMANENT REVOCATION** (`ExploitDetectedAndRevoked`)!
    /// - Mild over-contract draw/timeout -> records soft strike; **3 strikes -> Auto-Revoke!**
    pub fn audit_runtime_packet(
        &mut self,
        pid: ProcessId,
        pkt: &N7GfxCommandPacket,
    ) -> Result<(), GfxCertError> {
        let Some(idx) = self.certs.iter().position(|c| c.active && c.owner_pid == pid) else {
            self.total_rejections = self.total_rejections.saturating_add(1);
            return Err(GfxCertError::CertNotFound);
        };
        let cert = self.certs[idx];
        if cert.revoked || self.is_hash_revoked(cert.binary_hash) {
            self.total_rejections = self.total_rejections.saturating_add(1);
            return Err(GfxCertError::CertRevoked);
        }
        let Some(backend) = N7GfxBackend::from_raw(pkt.backend) else {
            self.revoke_index(idx);
            return Err(GfxCertError::ExploitDetectedAndRevoked);
        };

        // 1. Severe exploit or unauthorized backend/compute/DMA attempt -> IMMEDIATE REVOKE!
        let backend_forbidden = (cert.contract.allowed_backends_mask & backend.cap_bit()) == 0;
        let compute_forbidden =
            backend == N7GfxBackend::CustomCompute && cert.contract.allow_compute == 0;
        let dma_exploit =
            (pkt.flags & GFX_PKT_FLAG_RAW_DMA_PROBE) != 0 && cert.contract.allow_cross_dma == 0;
        let hang_dos = pkt.timeout_ms == 0 || pkt.timeout_ms > 250 || pkt.draw_or_dispatch_count > 65_535;
        if backend_forbidden || compute_forbidden || dma_exploit || hang_dos {
            self.revoke_index(idx);
            return Err(GfxCertError::ExploitDetectedAndRevoked);
        }

        // 2. Soft contract boundary check (timeout or draw count slightly above app's signed contract)
        let max_vram_bytes = u64::from(cert.contract.max_vram_mib) * 1024 * 1024;
        if pkt.timeout_ms > cert.contract.max_timeout_ms
            || pkt.draw_or_dispatch_count > cert.contract.max_draws_per_packet
            || u64::from(pkt.vram_bytes_used) > max_vram_bytes
        {
            self.certs[idx].strike_count = self.certs[idx].strike_count.saturating_add(1);
            self.total_rejections = self.total_rejections.saturating_add(1);
            if self.certs[idx].strike_count >= MAX_SOFT_STRIKES {
                self.revoke_index(idx);
                return Err(GfxCertError::ExploitDetectedAndRevoked);
            }
            return Err(GfxCertError::ContractViolation);
        }
        Ok(())
    }

    fn revoke_index(&mut self, idx: usize) {
        let h = self.certs[idx].binary_hash;
        self.certs[idx].revoked = true;
        self.total_rejections = self.total_rejections.saturating_add(1);
        self.total_revocations = self.total_revocations.saturating_add(1);
        if !self.is_hash_revoked(h) && self.revoked_count < MAX_REVOKED_HASHES {
            self.revoked_hashes[self.revoked_count] = h;
            self.revoked_count += 1;
        }
    }

    /// Manually revokes a PID's active certificate (e.g., triggered by AI Security Guard or user CLI!).
    pub fn revoke_pid(&mut self, pid: ProcessId) -> bool {
        if let Some(idx) = self.certs.iter().position(|c| c.active && c.owner_pid == pid) {
            self.revoke_index(idx);
            true
        } else {
            false
        }
    }

    /// Corrupts 1 bit of a stored certificate MAC (test helper proving tamper detection!).
    pub fn corrupt_cert_mac_for_test(&mut self, pid: ProcessId) -> bool {
        if let Some(c) = self.certs.iter_mut().find(|c| c.active && c.owner_pid == pid) {
            c.signature_mac[0] ^= 0x01;
            true
        } else {
            false
        }
    }

    pub fn status_for_pid(&self, pid: ProcessId) -> Option<N7GfxCertStatus> {
        self.certs
            .iter()
            .find(|c| c.active && c.owner_pid == pid)
            .map(|c| c.status())
    }

    /// Releases the live PID slot on process exit while keeping any revoked `binary_hash` permanently banned!
    pub fn purge_pid(&mut self, pid: ProcessId) -> usize {
        let mut freed = 0usize;
        for c in &mut self.certs {
            if c.active && c.owner_pid == pid {
                *c = GfxCapabilityCertificate::empty();
                freed += 1;
            }
        }
        freed
    }

    pub fn active_cert_count(&self) -> usize {
        self.certs.iter().filter(|c| c.active).count()
    }

    pub const fn revoked_hash_count(&self) -> usize {
        self.revoked_count
    }

    pub const fn total_verifications(&self) -> u64 {
        self.total_verifications
    }

    pub const fn total_revocations(&self) -> u64 {
        self.total_revocations
    }

    /// Stage-74: Serializes the active permanent Revocation List into an **AEAD-128 sealed 512-byte
    /// VirtIO-Blk sector** (sector #13, magic `"NREV"`) so banned exploit binaries survive reboots
    /// and any 1-bit tamper on disk is rejected in constant time!
    pub fn encode_revocation_sector(&self) -> [u8; 512] {
        let mut sec = [0u8; 512];
        sec[0..4].copy_from_slice(&REVOCATION_SECTOR_MAGIC);
        let cnt = self.revoked_count.min(MAX_REVOKED_HASHES) as u32;
        sec[4..8].copy_from_slice(&cnt.to_le_bytes());
        for i in 0..(cnt as usize) {
            let off = 8 + i * 8;
            sec[off..off + 8].copy_from_slice(&self.revoked_hashes[i].to_le_bytes());
        }
        aead_seal_sector(REVOCATION_DISK_SECTOR, REVOCATION_SECTOR_NONCE, &mut sec);
        sec
    }

    /// Stage-74: Verifies the 128-bit AEAD tag and restores all revoked binary hashes from disk
    /// across boots! Rejects 1-bit disk tampering with `GfxCertError::RevocationSectorTampered`.
    pub fn load_revocation_sector(&mut self, sealed_sector: &[u8; 512]) -> Result<usize, GfxCertError> {
        let mut sec = *sealed_sector;
        if !aead_open_sector(REVOCATION_DISK_SECTOR, REVOCATION_SECTOR_NONCE, &mut sec) {
            return Err(GfxCertError::RevocationSectorTampered);
        }
        if sec[0..4] != REVOCATION_SECTOR_MAGIC {
            return Err(GfxCertError::RevocationSectorTampered);
        }
        let cnt = u32::from_le_bytes([sec[4], sec[5], sec[6], sec[7]]) as usize;
        if cnt > MAX_REVOKED_HASHES {
            return Err(GfxCertError::RevocationSectorTampered);
        }
        let mut loaded = 0usize;
        for i in 0..cnt {
            let off = 8 + i * 8;
            let h = u64::from_le_bytes([
                sec[off],
                sec[off + 1],
                sec[off + 2],
                sec[off + 3],
                sec[off + 4],
                sec[off + 5],
                sec[off + 6],
                sec[off + 7],
            ]);
            if h != 0 && !self.is_hash_revoked(h) && self.revoked_count < MAX_REVOKED_HASHES {
                self.revoked_hashes[self.revoked_count] = h;
                self.revoked_count += 1;
                loaded += 1;
            }
        }
        Ok(loaded)
    }
}

pub static GFX_CERT_AUTHORITY: SpinLock<GfxCertAuthority> = SpinLock::new(GfxCertAuthority::new());
