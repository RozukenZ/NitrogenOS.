//! Stage-53: Hybrid Android-Layout User Storage (`/storage/emulated/0/`) + iOS-Style Security +
//! Kernel-Enforced Hidden Sealed System Vault (`/system`, `/kernel`, `/vendor`, `/keystore`, `/ai_guard`)!
//!
//! Security Guarantees:
//! 1. User-facing storage follows familiar Android folders (`DCIM`, `Download`, `Documents`,
//!    `Music`, `Movies`, `Pictures`, `Android/data`) presented through a clean iOS Files UX.
//! 2. All OS internals live inside `StorageNamespace::KernelSealedHidden` — **100% INVISIBLE**
//!    to userspace directory listings (`list_visible_entries`) and **100% INACCESSIBLE** to
//!    user/app reads, writes, or `..` path-traversal attacks (`StorageAccessError::SealedSystemHidden`).
//! 3. Apps inside `/storage/emulated/0/Android/data/<bundle_id>` are strictly isolated from
//!    every other app's container (`StorageAccessError::CrossAppDataDenied`).

pub const MAX_HYBRID_ENTRIES: usize = 32;
pub const MAX_HYBRID_PATH_LEN: usize = 96;
pub const MAX_HYBRID_DATA_LEN: usize = 128;

/// Physical/logical storage partition classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageNamespace {
    /// User-visible Android-layout storage (`/storage/emulated/0/...`).
    UserEmulated,
    /// Installed `.app` bundle directory (`/Applications/...`).
    AppBundles,
    /// Hardware-sealed system partition (`/system`, `/kernel`, `/vendor`, `/keystore`, `/ai_guard`, `/nvram`).
    /// Completely INVISIBLE and INACCESSIBLE to users and EL0 `.app` sandboxes!
    KernelSealedHidden,
}

/// Familiar Android user folders under `/storage/emulated/0/` rendered in our iOS Files UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AndroidUserDir {
    Dcim = 0,
    Download = 1,
    Documents = 2,
    Music = 3,
    Movies = 4,
    Pictures = 5,
    AndroidData = 6,
}

impl AndroidUserDir {
    pub const ALL: [Self; 7] = [
        Self::Dcim,
        Self::Download,
        Self::Documents,
        Self::Music,
        Self::Movies,
        Self::Pictures,
        Self::AndroidData,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Dcim => "DCIM",
            Self::Download => "Download",
            Self::Documents => "Documents",
            Self::Music => "Music",
            Self::Movies => "Movies",
            Self::Pictures => "Pictures",
            Self::AndroidData => "Android/data",
        }
    }

    pub const fn path(self) -> &'static str {
        match self {
            Self::Dcim => "/storage/emulated/0/DCIM",
            Self::Download => "/storage/emulated/0/Download",
            Self::Documents => "/storage/emulated/0/Documents",
            Self::Music => "/storage/emulated/0/Music",
            Self::Movies => "/storage/emulated/0/Movies",
            Self::Pictures => "/storage/emulated/0/Pictures",
            Self::AndroidData => "/storage/emulated/0/Android/data",
        }
    }
}

/// Identity of the caller accessing `HybridStorageVfs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageCaller<'a> {
    /// Interactive user browsing via `Files.app` (sees ONLY `/storage/emulated/0/`!).
    UserFilesUi,
    /// An installed `.app` executing inside EL0 Sandbox (scoped to its own `Android/data/<bundle_id>`).
    AppSandbox { bundle_id: &'a str },
    /// Privileged kernel EL1 ONLY (can access `KernelSealedHidden`).
    KernelEl1,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageAccessError {
    /// Path targets the hardware-sealed hidden system partition (returns hidden/denied without leaking existence!).
    SealedSystemHidden,
    /// An `.app` attempted to read or write another `.app`'s private `Android/data/<other>` folder!
    CrossAppDataDenied,
    InvalidPath,
    ReadOnlyNamespace,
    NotFound,
    StorageFull,
    PayloadTooLarge,
}

/// Single zero-heap file entry stored in `HybridStorageVfs`.
#[derive(Debug, Clone, Copy)]
pub struct HybridFileEntry {
    pub namespace: StorageNamespace,
    path: [u8; MAX_HYBRID_PATH_LEN],
    path_len: usize,
    owner_bundle: [u8; 32],
    owner_len: usize,
    data: [u8; MAX_HYBRID_DATA_LEN],
    data_len: usize,
    pub encrypted_aead: bool,
}

impl HybridFileEntry {
    pub fn path_str(&self) -> &str {
        core::str::from_utf8(&self.path[..self.path_len]).unwrap_or("")
    }

    pub fn owner_bundle_str(&self) -> &str {
        core::str::from_utf8(&self.owner_bundle[..self.owner_len]).unwrap_or("")
    }

    pub fn data(&self) -> &[u8] {
        &self.data[..self.data_len]
    }
}

/// Canonicalizes a POSIX-like path, collapsing `//`, stripping `.`, and resolving `..`
/// strictly so path-traversal attacks (`/storage/emulated/0/../../system/keystore`) CANNOT bypass guards!
pub fn normalize_path<'a>(raw: &str, out: &'a mut [u8; MAX_HYBRID_PATH_LEN]) -> Option<&'a str> {
    if raw.is_empty() || !raw.starts_with('/') {
        return None;
    }
    let mut seg_starts = [0usize; 16];
    let mut seg_lens = [0usize; 16];
    let mut depth = 0usize;

    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i] == b'/' {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let start = i;
        while i < bytes.len() && bytes[i] != b'/' {
            i += 1;
        }
        let seg = &raw[start..i];
        if seg == "." {
            continue;
        }
        if seg == ".." {
            if depth > 0 {
                depth -= 1;
            }
            continue;
        }
        if depth >= seg_starts.len() {
            return None;
        }
        seg_starts[depth] = start;
        seg_lens[depth] = i - start;
        depth += 1;
    }

    if depth == 0 {
        out[0] = b'/';
        return core::str::from_utf8(&out[..1]).ok();
    }

    let mut pos = 0usize;
    for d in 0..depth {
        let slen = seg_lens[d];
        if pos + 1 + slen > MAX_HYBRID_PATH_LEN {
            return None;
        }
        out[pos] = b'/';
        pos += 1;
        out[pos..pos + slen].copy_from_slice(&bytes[seg_starts[d]..seg_starts[d] + slen]);
        pos += slen;
    }
    core::str::from_utf8(&out[..pos]).ok()
}

/// Classifies a normalized canonical path into its security namespace.
pub fn classify_namespace(canonical_path: &str) -> StorageNamespace {
    if canonical_path == "/storage/emulated/0" || canonical_path.starts_with("/storage/emulated/0/")
    {
        StorageNamespace::UserEmulated
    } else if canonical_path == "/Applications" || canonical_path.starts_with("/Applications/") {
        StorageNamespace::AppBundles
    } else {
        // Default-deny: `/system`, `/kernel`, `/vendor`, `/keystore`, `/ai_guard`, `/nvram`, or any unknown root path!
        StorageNamespace::KernelSealedHidden
    }
}

/// Returns `true` if `canonical_path` falls inside the hardware-sealed hidden system vault!
pub fn is_sealed_system_path(canonical_path: &str) -> bool {
    matches!(classify_namespace(canonical_path), StorageNamespace::KernelSealedHidden)
}

/// Stage-53 Hybrid Storage Manager enforcing:
/// - Android-layout user directories (`/storage/emulated/0/...`)
/// - Complete invisibility & EL1 kernel lock on the Sealed System Vault (`/system`, `/keystore`, `/ai_guard`, etc.)
/// - Per-app scoped container isolation under `/storage/emulated/0/Android/data/<bundle_id>`
pub struct HybridStorageVfs {
    entries: [Option<HybridFileEntry>; MAX_HYBRID_ENTRIES],
    count: usize,
    blocked_system_probes: u32,
    blocked_cross_app_probes: u32,
}

impl HybridStorageVfs {
    pub const fn new_empty() -> Self {
        Self {
            entries: [None; MAX_HYBRID_ENTRIES],
            count: 0,
            blocked_system_probes: 0,
            blocked_cross_app_probes: 0,
        }
    }

    /// Initializes the standard NitrogenOS Hybrid Storage layout:
    /// - Sealed Hidden System Vault (EL1-only, invisible to users/apps!)
    /// - Familiar Android User Storage (`/storage/emulated/0/{DCIM,Download,Documents,Music,Movies,Pictures,Android/data}`)
    pub fn with_default_layout() -> Self {
        let mut vfs = Self::new_empty();
        // 1. Hardware-Sealed Hidden System Partition (100% invisible & unreachable from userspace!)
        let _ = vfs.insert_kernel_internal(
            StorageNamespace::KernelSealedHidden,
            "/system/nitrogen-kernel.bin",
            "system",
            b"ARM64_EL1_SEALED_KERNEL_IMAGE",
        );
        let _ = vfs.insert_kernel_internal(
            StorageNamespace::KernelSealedHidden,
            "/system/rk3588s-orangepi5.dtb",
            "system",
            b"FDT_RK3588S_8GB_SEALED",
        );
        let _ = vfs.insert_kernel_internal(
            StorageNamespace::KernelSealedHidden,
            "/keystore/el1_master_vault.aead",
            "system",
            b"AEAD128_HARDWARE_ROOT_KEY",
        );
        let _ = vfs.insert_kernel_internal(
            StorageNamespace::KernelSealedHidden,
            "/ai_guard/threat_weights.int8",
            "system",
            b"RKNN_6TOPS_GUARD_WEIGHTS_V1",
        );
        let _ = vfs.insert_kernel_internal(
            StorageNamespace::KernelSealedHidden,
            "/vendor/mali_g610_profile.cfg",
            "system",
            b"MALI_G610_MP4_SEALED",
        );

        // 2. Familiar Android User Storage (`/storage/emulated/0/...`)
        let _ = vfs.insert_kernel_internal(
            StorageNamespace::UserEmulated,
            "/storage/emulated/0/DCIM/Camera/IMG_2026_001.heif",
            "user",
            b"HEIF48_CAMERA_CAPTURE",
        );
        let _ = vfs.insert_kernel_internal(
            StorageNamespace::UserEmulated,
            "/storage/emulated/0/Download/Calculator.app",
            "user",
            b"NAPP_BUNDLE_DOWNLOAD",
        );
        let _ = vfs.insert_kernel_internal(
            StorageNamespace::UserEmulated,
            "/storage/emulated/0/Documents/Kontrak_User_2026.txt",
            "user",
            b"DOKUMEN_PENTING_USER_2026_UTUH",
        );
        let _ = vfs.insert_kernel_internal(
            StorageNamespace::UserEmulated,
            "/storage/emulated/0/Music/Nitrogen_Zenith.mp3",
            "user",
            b"MP3_320KBPS_NITROGEN_ZENITH",
        );
        let _ = vfs.insert_kernel_internal(
            StorageNamespace::UserEmulated,
            "/storage/emulated/0/Movies/Douyin_2026.mp4",
            "user",
            b"NVID_240X134_10FPS_ADPCM",
        );
        let _ = vfs.insert_kernel_internal(
            StorageNamespace::UserEmulated,
            "/storage/emulated/0/Pictures/Louvre_Horse.jpg",
            "user",
            b"JPEG_LOUVRE_MARBLE_HORSE",
        );
        let _ = vfs.insert_kernel_internal(
            StorageNamespace::UserEmulated,
            "/storage/emulated/0/Android/data/com.nitrogen.notes/notes_v2.dat",
            "com.nitrogen.notes",
            b"SCOPED_NOTES_APP_DATA",
        );
        let _ = vfs.insert_kernel_internal(
            StorageNamespace::UserEmulated,
            "/storage/emulated/0/Android/data/com.nitrogen.camera/cam_prefs.bin",
            "com.nitrogen.camera",
            b"SCOPED_CAMERA_PREFS",
        );
        vfs
    }

    pub const fn blocked_system_probes(&self) -> u32 {
        self.blocked_system_probes
    }

    pub const fn blocked_cross_app_probes(&self) -> u32 {
        self.blocked_cross_app_probes
    }

    pub fn sealed_system_entry_count_el1(&self) -> usize {
        self.entries
            .iter()
            .flatten()
            .filter(|e| e.namespace == StorageNamespace::KernelSealedHidden)
            .count()
    }

    pub fn user_visible_entry_count(&self) -> usize {
        self.entries
            .iter()
            .flatten()
            .filter(|e| e.namespace == StorageNamespace::UserEmulated)
            .count()
    }

    fn insert_kernel_internal(
        &mut self,
        namespace: StorageNamespace,
        path: &str,
        owner: &str,
        data: &[u8],
    ) -> Result<(), StorageAccessError> {
        if path.len() > MAX_HYBRID_PATH_LEN || owner.len() > 32 {
            return Err(StorageAccessError::InvalidPath);
        }
        if data.len() > MAX_HYBRID_DATA_LEN {
            return Err(StorageAccessError::PayloadTooLarge);
        }
        let slot = self
            .entries
            .iter_mut()
            .find(|e| e.is_none())
            .ok_or(StorageAccessError::StorageFull)?;

        let mut pbuf = [0u8; MAX_HYBRID_PATH_LEN];
        pbuf[..path.len()].copy_from_slice(path.as_bytes());
        let mut obuf = [0u8; 32];
        obuf[..owner.len()].copy_from_slice(owner.as_bytes());
        let mut dbuf = [0u8; MAX_HYBRID_DATA_LEN];
        dbuf[..data.len()].copy_from_slice(data);

        *slot = Some(HybridFileEntry {
            namespace,
            path: pbuf,
            path_len: path.len(),
            owner_bundle: obuf,
            owner_len: owner.len(),
            data: dbuf,
            data_len: data.len(),
            encrypted_aead: true,
        });
        self.count += 1;
        Ok(())
    }

    fn check_access(
        &mut self,
        caller: StorageCaller<'_>,
        canonical: &str,
        is_write: bool,
    ) -> Result<StorageNamespace, StorageAccessError> {
        let ns = classify_namespace(canonical);
        match caller {
            StorageCaller::KernelEl1 => Ok(ns),
            StorageCaller::UserFilesUi => {
                if ns == StorageNamespace::KernelSealedHidden {
                    self.blocked_system_probes = self.blocked_system_probes.saturating_add(1);
                    return Err(StorageAccessError::SealedSystemHidden);
                }
                if is_write && ns == StorageNamespace::AppBundles {
                    return Err(StorageAccessError::ReadOnlyNamespace);
                }
                Ok(ns)
            }
            StorageCaller::AppSandbox { bundle_id } => {
                if ns == StorageNamespace::KernelSealedHidden {
                    self.blocked_system_probes = self.blocked_system_probes.saturating_add(1);
                    return Err(StorageAccessError::SealedSystemHidden);
                }
                if is_write && ns == StorageNamespace::AppBundles {
                    return Err(StorageAccessError::ReadOnlyNamespace);
                }
                // Strict Android/data/<bundle_id> Scoped Storage Isolation!
                const ADATA_PREFIX: &str = "/storage/emulated/0/Android/data/";
                if let Some(rest) = canonical.strip_prefix(ADATA_PREFIX) {
                    let target_pkg = rest.split('/').next().unwrap_or("");
                    if !target_pkg.is_empty() && target_pkg != bundle_id {
                        self.blocked_cross_app_probes =
                            self.blocked_cross_app_probes.saturating_add(1);
                        return Err(StorageAccessError::CrossAppDataDenied);
                    }
                }
                Ok(ns)
            }
        }
    }

    /// Reads a file after strict path canonicalization + Sealed System Vault enforcement!
    pub fn read_file(
        &mut self,
        caller: StorageCaller<'_>,
        raw_path: &str,
    ) -> Result<&[u8], StorageAccessError> {
        let mut norm_buf = [0u8; MAX_HYBRID_PATH_LEN];
        let canonical = normalize_path(raw_path, &mut norm_buf).ok_or(StorageAccessError::InvalidPath)?;
        let _ = self.check_access(caller, canonical, false)?;

        for entry in self.entries.iter().flatten() {
            if entry.path_str() == canonical {
                return Ok(entry.data());
            }
        }
        Err(StorageAccessError::NotFound)
    }

    /// Creates or overwrites a user-space file inside `/storage/emulated/0/...` (NEVER allows writing sealed system!).
    pub fn write_user_file(
        &mut self,
        caller: StorageCaller<'_>,
        raw_path: &str,
        payload: &[u8],
    ) -> Result<(), StorageAccessError> {
        let mut norm_buf = [0u8; MAX_HYBRID_PATH_LEN];
        let canonical = normalize_path(raw_path, &mut norm_buf).ok_or(StorageAccessError::InvalidPath)?;
        let ns = self.check_access(caller, canonical, true)?;
        if payload.len() > MAX_HYBRID_DATA_LEN {
            return Err(StorageAccessError::PayloadTooLarge);
        }

        // Update existing entry if present
        for slot in self.entries.iter_mut().flatten() {
            if slot.path_str() == canonical {
                slot.data = [0u8; MAX_HYBRID_DATA_LEN];
                slot.data[..payload.len()].copy_from_slice(payload);
                slot.data_len = payload.len();
                return Ok(());
            }
        }

        let owner = match caller {
            StorageCaller::AppSandbox { bundle_id } => bundle_id,
            StorageCaller::UserFilesUi => "user",
            StorageCaller::KernelEl1 => "system",
        };
        self.insert_kernel_internal(ns, canonical, owner, payload)
    }

    /// Lists visible entries under `raw_dir_prefix`.
    /// **CRITICAL SECURITY INVARIANT:** For `UserFilesUi` and `AppSandbox`, entries inside
    /// `StorageNamespace::KernelSealedHidden` are **NEVER** returned — even when listing `"/"`!
    pub fn list_visible_entries(
        &mut self,
        caller: StorageCaller<'_>,
        raw_dir_prefix: &str,
        out_indices: &mut [usize],
    ) -> Result<usize, StorageAccessError> {
        let mut norm_buf = [0u8; MAX_HYBRID_PATH_LEN];
        let canonical =
            normalize_path(raw_dir_prefix, &mut norm_buf).ok_or(StorageAccessError::InvalidPath)?;

        // Explicitly probing `/system`, `/keystore`, `/ai_guard`, etc. from userspace -> SealedSystemHidden!
        if canonical != "/" && is_sealed_system_path(canonical) && !matches!(caller, StorageCaller::KernelEl1)
        {
            self.blocked_system_probes = self.blocked_system_probes.saturating_add(1);
            return Err(StorageAccessError::SealedSystemHidden);
        }

        let mut written = 0usize;
        for (idx, opt) in self.entries.iter().enumerate() {
            let Some(entry) = opt else {
                continue;
            };
            // Hidden Sealed System Vault is 100% invisible to non-EL1 callers!
            if entry.namespace == StorageNamespace::KernelSealedHidden
                && !matches!(caller, StorageCaller::KernelEl1)
            {
                continue;
            }
            let ep = entry.path_str();
            let matches_prefix = if canonical == "/" {
                true
            } else {
                ep == canonical
                    || (ep.starts_with(canonical)
                        && ep.as_bytes().get(canonical.len()) == Some(&b'/'))
            };
            if !matches_prefix {
                continue;
            }
            // Per-app scoped isolation inside `/storage/emulated/0/Android/data/`
            if let StorageCaller::AppSandbox { bundle_id } = caller {
                const ADATA_PREFIX: &str = "/storage/emulated/0/Android/data/";
                if let Some(rest) = ep.strip_prefix(ADATA_PREFIX) {
                    let target_pkg = rest.split('/').next().unwrap_or("");
                    if !target_pkg.is_empty() && target_pkg != bundle_id {
                        continue;
                    }
                }
            }
            if written < out_indices.len() {
                out_indices[written] = idx;
                written += 1;
            }
        }
        Ok(written)
    }

    pub fn entry_by_index(&self, idx: usize) -> Option<&HybridFileEntry> {
        self.entries.get(idx).and_then(|e| e.as_ref())
    }
}
