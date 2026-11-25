//! Stage-53: `NitrogenSDK` (`libnitrogen` System API v1 — C & Rust ABI Foundation for `.app` Ecosystem!)
//!
//! Defines the stable syscall surface exposed to native NitrogenOS `.app` bundles executing in
//! Hardware EL0 Sandboxes, routing every storage request through `HybridStorageVfs` so:
//! 1. Apps get clean Android-layout user directories (`/storage/emulated/0/...`),
//! 2. Apps can NEVER see or access the Hidden Sealed System Vault (`/system`, `/keystore`, `/ai_guard`),
//! 3. Apps can NEVER cross-read another `.app`'s private `/storage/emulated/0/Android/data/<other>` folder!

use crate::pkg::app_bundle::NITROGEN_SDK_ABI_V1;
use crate::vfs::android_ios_storage::{HybridStorageVfs, StorageAccessError, StorageCaller};

/// Official `NitrogenSDK` v1 Syscall Numbers (`x8` register on ARM64 `svc #0`, C-ABI stable!).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum NitrogenSdkCall {
    /// Returns `NITROGEN_SDK_ABI_V1` (`0x0001_0000`).
    AbiVersion = 0x0100,
    /// Commits an `.app`'s rendered surface buffer to the Liquid Glass compositor.
    UiCommitSurface = 0x0110,
    /// Requests a Liquid Glass frosted backdrop panel at `(x, y, w, h)`.
    UiRequestLiquidGlass = 0x0111,
    /// Opens/reads a file inside scoped user storage (`/storage/emulated/0/...`).
    FsUserRead = 0x0120,
    /// Lists visible user entries (NEVER exposes `KernelSealedHidden` system files!).
    FsUserReadDir = 0x0121,
    /// Writes a file inside scoped user storage (`/storage/emulated/0/...`).
    FsUserWrite = 0x0122,
    /// Streams 44.1 kHz Stereo S16_LE PCM frames to `VirtIO-Sound`.
    MediaAudioWritePcm = 0x0130,
    /// AI-Firewall-gated network request (`UDP`/`DNS`/`TCP`).
    NetRequest = 0x0140,
    /// Seals a small per-app secret inside the EL1 AEAD Keystore.
    SecurityKeystoreSeal = 0x0150,
    /// Cooperatively yields remaining CPU slice.
    ProcessYield = 0x0160,
}

impl NitrogenSdkCall {
    pub const fn from_raw(nr: u32) -> Option<Self> {
        match nr {
            0x0100 => Some(Self::AbiVersion),
            0x0110 => Some(Self::UiCommitSurface),
            0x0111 => Some(Self::UiRequestLiquidGlass),
            0x0120 => Some(Self::FsUserRead),
            0x0121 => Some(Self::FsUserReadDir),
            0x0122 => Some(Self::FsUserWrite),
            0x0130 => Some(Self::MediaAudioWritePcm),
            0x0140 => Some(Self::NetRequest),
            0x0150 => Some(Self::SecurityKeystoreSeal),
            0x0160 => Some(Self::ProcessYield),
            _ => None,
        }
    }
}

/// Returns the active NitrogenSDK ABI version (`0x0001_0000` = v1.0).
pub const fn sdk_abi_version() -> u32 {
    NITROGEN_SDK_ABI_V1
}

/// Executes `SYS_FS_USER_READ (0x0120)` for an EL0 `.app` bundle with full Hidden System Vault protection!
pub fn sdk_fs_read<'a>(
    vfs: &'a mut HybridStorageVfs,
    bundle_id: &str,
    raw_path: &str,
) -> Result<&'a [u8], StorageAccessError> {
    vfs.read_file(StorageCaller::AppSandbox { bundle_id }, raw_path)
}

/// Executes `SYS_FS_USER_WRITE (0x0122)` for an EL0 `.app` bundle with per-app container isolation!
pub fn sdk_fs_write(
    vfs: &mut HybridStorageVfs,
    bundle_id: &str,
    raw_path: &str,
    data: &[u8],
) -> Result<(), StorageAccessError> {
    vfs.write_user_file(StorageCaller::AppSandbox { bundle_id }, raw_path, data)
}

/// Executes `SYS_FS_USER_READDIR (0x0121)` for an EL0 `.app` bundle — NEVER leaks sealed system entries!
pub fn sdk_fs_readdir(
    vfs: &mut HybridStorageVfs,
    bundle_id: &str,
    dir_prefix: &str,
    out_indices: &mut [usize],
) -> Result<usize, StorageAccessError> {
    vfs.list_visible_entries(
        StorageCaller::AppSandbox { bundle_id },
        dir_prefix,
        out_indices,
    )
}
