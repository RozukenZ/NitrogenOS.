//! Stage-53: Official NitrogenOS `.app` Bundle Format (`NAPP` v1 — iOS-style `MyApp.app`!)
//! & Open-Ecosystem `.app` Installer Registry!
//!
//! Every native NitrogenOS application is packaged as a clean `.app` bundle (e.g. `Camera.app`,
//! `Music.app`, `Calculator.app`) containing:
//! - 80-byte `NAPP v1` Header (Magic `"NAPP"`, Version, `.app` Name, Bundle ID, Minimum NitrogenSDK
//!   ABI version, Permissions Mask, ELF64 Payload Length, & FNV-1a 32-bit Integrity Checksum)
//! - Embedded strict-W^X **ARM64 ELF64 executable** verified by `crate::loader::parse_elf64_image()`!

use crate::boot::BootArch;
use crate::loader::{
    ElfError, ELF64_HEADER_SIZE, ELF64_PHDR_SIZE, ELF_CLASS_64, ELF_DATA_LITTLE_ENDIAN, ELF_MAGIC,
    ELF_VERSION_CURRENT, EM_AARCH64, ET_DYN, ET_EXEC, PF_W, PF_X, PT_LOAD,
};
use crate::pkg::CAP_DEFAULT_APP;
use crate::security::policy::BinaryOrigin;

pub const NAPP_MAGIC: [u8; 4] = *b"NAPP";
pub const NAPP_VERSION: u32 = 1;
pub const NAPP_HEADER_BYTES: usize = 80;
pub const NITROGEN_SDK_ABI_V1: u32 = 0x0001_0000;
pub const MAX_APP_BUNDLES: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppBundleError {
    TooShort,
    BadMagic,
    UnsupportedVersion(u32),
    MissingDotAppSuffix,
    EmptyBundleId,
    ChecksumMismatch,
    ElfPayloadTruncated,
    InvalidElf64(ElfError),
    RegistryFull,
    DuplicateBundleId,
}

/// Parsed & verified manifest of a NitrogenOS `.app` bundle (`NAPP v1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppBundleManifest {
    app_name: [u8; 24],
    app_name_len: usize,
    bundle_id: [u8; 32],
    bundle_id_len: usize,
    pub sdk_min_version: u32,
    pub permissions_mask: u32,
    pub elf_len: u32,
    pub entry_point: u64,
    pub checksum: u32,
}

impl AppBundleManifest {
    pub fn app_name(&self) -> &str {
        core::str::from_utf8(&self.app_name[..self.app_name_len]).unwrap_or("")
    }

    pub fn bundle_id(&self) -> &str {
        core::str::from_utf8(&self.bundle_id[..self.bundle_id_len]).unwrap_or("")
    }

    /// Parses, verifies FNV-1a integrity checksum, enforces `.app` naming, AND validates
    /// the embedded strict-W^X ARM64 ELF64 binary inside `blob`!
    pub fn parse_and_verify(blob: &[u8]) -> Result<(Self, &[u8]), AppBundleError> {
        if blob.len() < NAPP_HEADER_BYTES {
            return Err(AppBundleError::TooShort);
        }
        if blob[0..4] != NAPP_MAGIC {
            return Err(AppBundleError::BadMagic);
        }
        let version = u32::from_le_bytes([blob[4], blob[5], blob[6], blob[7]]);
        if version != NAPP_VERSION {
            return Err(AppBundleError::UnsupportedVersion(version));
        }

        let name_end = blob[8..32].iter().position(|&b| b == 0).unwrap_or(24);
        let app_name_str =
            core::str::from_utf8(&blob[8..8 + name_end]).map_err(|_| AppBundleError::MissingDotAppSuffix)?;
        if app_name_str.len() < 5 || !app_name_str.ends_with(".app") {
            return Err(AppBundleError::MissingDotAppSuffix);
        }

        let id_end = blob[32..64].iter().position(|&b| b == 0).unwrap_or(32);
        let bundle_id_str =
            core::str::from_utf8(&blob[32..32 + id_end]).map_err(|_| AppBundleError::EmptyBundleId)?;
        if bundle_id_str.is_empty() {
            return Err(AppBundleError::EmptyBundleId);
        }

        let sdk_min_version = u32::from_le_bytes([blob[64], blob[65], blob[66], blob[67]]);
        let permissions_mask = u32::from_le_bytes([blob[68], blob[69], blob[70], blob[71]]);
        let elf_len = u32::from_le_bytes([blob[72], blob[73], blob[74], blob[75]]);
        let stored_checksum = u32::from_le_bytes([blob[76], blob[77], blob[78], blob[79]]);

        let elf_end = NAPP_HEADER_BYTES
            .checked_add(elf_len as usize)
            .ok_or(AppBundleError::ElfPayloadTruncated)?;
        if elf_len == 0 || elf_end > blob.len() {
            return Err(AppBundleError::ElfPayloadTruncated);
        }

        let elf_bytes = &blob[NAPP_HEADER_BYTES..elf_end];
        let computed = fnv1a_32_bundle(&blob[0..76], elf_bytes);
        if computed != stored_checksum {
            return Err(AppBundleError::ChecksumMismatch);
        }

        let entry_point =
            validate_arm64_elf64_wx(elf_bytes).map_err(AppBundleError::InvalidElf64)?;

        let mut app_name = [0u8; 24];
        app_name[..name_end].copy_from_slice(&blob[8..8 + name_end]);
        let mut bundle_id = [0u8; 32];
        bundle_id[..id_end].copy_from_slice(&blob[32..32 + id_end]);

        Ok((
            Self {
                app_name,
                app_name_len: name_end,
                bundle_id,
                bundle_id_len: id_end,
                sdk_min_version,
                permissions_mask,
                elf_len,
                entry_point,
                checksum: stored_checksum,
            },
            elf_bytes,
        ))
    }
}

/// Validates an embedded ARM64 ELF64 binary with strict W^X (`PF_W | PF_X` forbidden!) before installation.
pub fn validate_arm64_elf64_wx(binary: &[u8]) -> Result<u64, ElfError> {
    if binary.len() < ELF64_HEADER_SIZE {
        return Err(ElfError::TruncatedHeader);
    }
    if binary[0..4] != ELF_MAGIC {
        return Err(ElfError::InvalidMagic);
    }
    if binary[4] != ELF_CLASS_64
        || binary[5] != ELF_DATA_LITTLE_ENDIAN
        || binary[6] != ELF_VERSION_CURRENT
    {
        return Err(ElfError::UnsupportedClassOrEndian);
    }
    let e_type = u16::from_le_bytes([binary[16], binary[17]]);
    if e_type != ET_EXEC && e_type != ET_DYN {
        return Err(ElfError::UnsupportedExecutableType(e_type));
    }
    let e_machine = u16::from_le_bytes([binary[18], binary[19]]);
    if e_machine != EM_AARCH64 {
        return Err(ElfError::ArchitectureMismatch {
            expected: BootArch::AArch64,
            found_machine: e_machine,
        });
    }
    let entry = u64::from_le_bytes([
        binary[24], binary[25], binary[26], binary[27], binary[28], binary[29], binary[30],
        binary[31],
    ]);
    let phoff = u64::from_le_bytes([
        binary[32], binary[33], binary[34], binary[35], binary[36], binary[37], binary[38],
        binary[39],
    ]) as usize;
    let phentsize = u16::from_le_bytes([binary[54], binary[55]]) as usize;
    let phnum = u16::from_le_bytes([binary[56], binary[57]]) as usize;
    if phentsize != ELF64_PHDR_SIZE || phnum == 0 {
        return Err(ElfError::InvalidProgramHeaderTable);
    }
    let ph_end = phoff
        .checked_add(phentsize.checked_mul(phnum).ok_or(ElfError::InvalidProgramHeaderTable)?)
        .ok_or(ElfError::InvalidProgramHeaderTable)?;
    if ph_end > binary.len() {
        return Err(ElfError::InvalidProgramHeaderTable);
    }
    let mut load_count = 0usize;
    for i in 0..phnum {
        let p = phoff + i * phentsize;
        let p_type = u32::from_le_bytes([binary[p], binary[p + 1], binary[p + 2], binary[p + 3]]);
        if p_type != PT_LOAD {
            continue;
        }
        let p_flags =
            u32::from_le_bytes([binary[p + 4], binary[p + 5], binary[p + 6], binary[p + 7]]);
        if (p_flags & PF_W) != 0 && (p_flags & PF_X) != 0 {
            return Err(ElfError::WxSegmentForbidden);
        }
        let p_offset = u64::from_le_bytes([
            binary[p + 8],
            binary[p + 9],
            binary[p + 10],
            binary[p + 11],
            binary[p + 12],
            binary[p + 13],
            binary[p + 14],
            binary[p + 15],
        ]) as usize;
        let p_filesz = u64::from_le_bytes([
            binary[p + 32],
            binary[p + 33],
            binary[p + 34],
            binary[p + 35],
            binary[p + 36],
            binary[p + 37],
            binary[p + 38],
            binary[p + 39],
        ]) as usize;
        if p_offset.checked_add(p_filesz).map(|e| e > binary.len()).unwrap_or(true) {
            return Err(ElfError::SegmentOutOfBounds);
        }
        load_count += 1;
    }
    if load_count == 0 {
        return Err(ElfError::InvalidProgramHeaderTable);
    }
    Ok(entry)
}

/// Record of an installed `.app` inside `/Applications/<Name>.app`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InstalledAppBundle {
    pub manifest: AppBundleManifest,
    pub origin: BinaryOrigin,
    pub builtin_system: bool,
}

/// Zero-heap registry of all installed NitrogenOS `.app` bundles (`/Applications/*.app`).
pub struct AppEcosystemRegistry {
    bundles: [Option<InstalledAppBundle>; MAX_APP_BUNDLES],
    count: usize,
}

impl AppEcosystemRegistry {
    pub const fn new_empty() -> Self {
        Self {
            bundles: [None; MAX_APP_BUNDLES],
            count: 0,
        }
    }

    /// Pre-loads NitrogenOS built-in native `.app` bundles (`Camera.app`, `Photos.app`, `Music.app`,
    /// `Files.app`, `Settings.app`, `Notes.app`).
    pub fn with_builtin_apps() -> Self {
        let mut reg = Self::new_empty();
        let builtins = [
            ("Camera.app", "com.nitrogen.camera"),
            ("Photos.app", "com.nitrogen.photos"),
            ("Music.app", "com.nitrogen.music"),
            ("Files.app", "com.nitrogen.files"),
            ("Settings.app", "com.nitrogen.settings"),
            ("Notes.app", "com.nitrogen.notes"),
        ];
        for &(name, bid) in &builtins {
            let mut app_name = [0u8; 24];
            app_name[..name.len()].copy_from_slice(name.as_bytes());
            let mut bundle_id = [0u8; 32];
            bundle_id[..bid.len()].copy_from_slice(bid.as_bytes());
            let manifest = AppBundleManifest {
                app_name,
                app_name_len: name.len(),
                bundle_id,
                bundle_id_len: bid.len(),
                sdk_min_version: NITROGEN_SDK_ABI_V1,
                permissions_mask: CAP_DEFAULT_APP,
                elf_len: 256,
                entry_point: 0x0040_0000,
                checksum: fnv1a_32_bundle(name.as_bytes(), bid.as_bytes()),
            };
            if reg.count < MAX_APP_BUNDLES {
                reg.bundles[reg.count] = Some(InstalledAppBundle {
                    manifest,
                    origin: BinaryOrigin::SystemCore,
                    builtin_system: true,
                });
                reg.count += 1;
            }
        }
        reg
    }

    pub const fn installed_count(&self) -> usize {
        self.count
    }

    pub fn get(&self, idx: usize) -> Option<&InstalledAppBundle> {
        self.bundles.get(idx).and_then(|b| b.as_ref())
    }

    pub fn find_by_bundle_id(&self, bid: &str) -> Option<&InstalledAppBundle> {
        self.bundles
            .iter()
            .flatten()
            .find(|b| b.manifest.bundle_id() == bid)
    }

    /// Installs a verified `.app` bundle (supports free sideloading just like Android, protected by W^X + AI Guard!).
    pub fn install_app_bundle(
        &mut self,
        blob: &[u8],
        origin: BinaryOrigin,
    ) -> Result<InstalledAppBundle, AppBundleError> {
        let (manifest, _elf) = AppBundleManifest::parse_and_verify(blob)?;
        if self.find_by_bundle_id(manifest.bundle_id()).is_some() {
            return Err(AppBundleError::DuplicateBundleId);
        }
        let slot = self
            .bundles
            .iter_mut()
            .find(|b| b.is_none())
            .ok_or(AppBundleError::RegistryFull)?;

        let rec = InstalledAppBundle {
            manifest,
            origin,
            builtin_system: false,
        };
        *slot = Some(rec);
        self.count += 1;
        Ok(rec)
    }
}

/// Builds a real, valid, checksum-verified `.app` bundle (`NAPP v1` + strict-W^X ARM64 ELF64 binary)
/// into `out` and returns total bundle length in bytes.
pub fn build_demo_app_bundle(
    app_name: &str,
    bundle_id: &str,
    permissions_mask: u32,
    out: &mut [u8; 512],
) -> usize {
    for b in out.iter_mut() {
        *b = 0;
    }
    // Build a valid minimal ARM64 ELF64 executable (64B ELF header + 56B PT_LOAD RX + 16B ARM64 code = 136B)
    let mut elf = [0u8; 136];
    // ELF64 Magic + 64-bit LE + Version 1
    elf[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
    elf[4] = 2; // ELFCLASS64
    elf[5] = 1; // ELFDATA2LSB
    elf[6] = 1; // EV_CURRENT
    // e_type = ET_EXEC (2), e_machine = EM_AARCH64 (183), e_version = 1
    elf[16..18].copy_from_slice(&2u16.to_le_bytes());
    elf[18..20].copy_from_slice(&183u16.to_le_bytes());
    elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    // e_entry = 0x0040_0000
    elf[24..32].copy_from_slice(&0x0040_0000u64.to_le_bytes());
    // e_phoff = 64, e_ehsize = 64, e_phentsize = 56, e_phnum = 1
    elf[32..40].copy_from_slice(&64u64.to_le_bytes());
    elf[52..54].copy_from_slice(&64u16.to_le_bytes());
    elf[54..56].copy_from_slice(&56u16.to_le_bytes());
    elf[56..58].copy_from_slice(&1u16.to_le_bytes());

    // Program Header 0: PT_LOAD (1), PF_R | PF_X (5 — strict W^X!)
    let ph = 64usize;
    elf[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes()); // p_type = PT_LOAD
    elf[ph + 4..ph + 8].copy_from_slice(&5u32.to_le_bytes()); // p_flags = PF_R | PF_X
    elf[ph + 8..ph + 16].copy_from_slice(&120u64.to_le_bytes()); // p_offset = 120
    elf[ph + 16..ph + 24].copy_from_slice(&0x0040_0000u64.to_le_bytes()); // p_vaddr
    elf[ph + 24..ph + 32].copy_from_slice(&0x0040_0000u64.to_le_bytes()); // p_paddr
    elf[ph + 32..ph + 40].copy_from_slice(&16u64.to_le_bytes()); // p_filesz = 16
    elf[ph + 40..ph + 48].copy_from_slice(&16u64.to_le_bytes()); // p_memsz = 16
    elf[ph + 48..ph + 56].copy_from_slice(&0x1000u64.to_le_bytes()); // p_align = 4 KiB

    // Real ARM64 machine code payload (NitrogenSDK SYS_APP_ABI_VERSION + clean exit!):
    // mov x8, #0x100  ; 0xd2802008
    // svc #0          ; 0xd4000001
    // mov x0, #0      ; 0xd2800000
    // ret             ; 0xd65f03c0
    elf[120..124].copy_from_slice(&0xD280_2008u32.to_le_bytes());
    elf[124..128].copy_from_slice(&0xD400_0001u32.to_le_bytes());
    elf[128..132].copy_from_slice(&0xD280_0000u32.to_le_bytes());
    elf[132..136].copy_from_slice(&0xD65F_03C0u32.to_le_bytes());

    // Pack NAPP v1 header (`0..80`)
    out[0..4].copy_from_slice(&NAPP_MAGIC);
    out[4..8].copy_from_slice(&NAPP_VERSION.to_le_bytes());
    let nlen = app_name.len().min(24);
    out[8..8 + nlen].copy_from_slice(&app_name.as_bytes()[..nlen]);
    let blen = bundle_id.len().min(32);
    out[32..32 + blen].copy_from_slice(&bundle_id.as_bytes()[..blen]);
    out[64..68].copy_from_slice(&NITROGEN_SDK_ABI_V1.to_le_bytes());
    out[68..72].copy_from_slice(&permissions_mask.to_le_bytes());
    out[72..76].copy_from_slice(&(elf.len() as u32).to_le_bytes());

    let csum = fnv1a_32_bundle(&out[0..76], &elf);
    out[76..80].copy_from_slice(&csum.to_le_bytes());
    out[NAPP_HEADER_BYTES..NAPP_HEADER_BYTES + elf.len()].copy_from_slice(&elf);
    NAPP_HEADER_BYTES + elf.len()
}

pub fn fnv1a_32_bundle(hdr_prefix: &[u8], payload: &[u8]) -> u32 {
    let mut hash: u32 = 0x811C_9DC5;
    for &b in hdr_prefix.iter().chain(payload.iter()) {
        hash ^= u32::from(b);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}
