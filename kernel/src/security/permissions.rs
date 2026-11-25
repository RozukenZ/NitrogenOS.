//! Stage-12 First-Use Granular Permission Guard & Zero-Overhead Own-Data Fast Path.

use crate::pkg::PackageId;
use crate::security::keystore;

pub const PERMS_DISK_SECTOR: u64 = 11;
pub const NPRM_VERSION_ENCRYPTED: u8 = 2;
const NPRM_KEYSTORE_NONCE: u32 = 0x5045_524D; // "PERM"

/*
 Nah, fitur ini langsung ngejawab prinsip kunci desain HP NitrogenOS:
 1. Akses pertama kali ke data sensitif (Foto, Dokumen, Kontak, Lokasi, Kamera/Mikrofon, Jaringan
    Background) WAJIB memunculkan pop-up interaktif **ALLOW / DENY** langsung ke layar HP user!
 2. Tapi kalau aplikasi cuma mengakses atau mencari file di dalam folder datanya sendiri atau
    file yang memang dibuat oleh aplikasi itu sendiri (`is_file_owned_by_app == true`), kernel
    langsung meloloskannya lewat jalur super cepat O(1) tanpa pop-up & komputasi super minim
    (hemat baterai & CPU ala iOS), sambil tetap mengawasi anomali lintas direktori!

 NOTE: Tabel izin disimpan dalam fixed array 64 entri (`no_std`, nol heap) dengan pencabutan
       massal otomatis (`revoke_all_for_package`) saat aplikasi jahat kena Force Purge.
 FUTURE FIX: Persistensikan tabel izin user ke sektor terenkripsi di `NitrogenFS` (`VirtIO-Blk`).
                "Bebas tapi tetap terkendali!"
                                                    - 20/11/2026: RozukenZ
 */

pub const MAX_PERMISSION_ENTRIES: usize = 64;

/// Granular smartphone resource categories protected by first-use user consent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ResourcePermission {
    /// Files created by the app or stored in its private sandbox (always allowed, minimal compute).
    AppOwnData = 0,
    PhotosAndMedia = 1,
    DocumentsAndDownloads = 2,
    ContactsAndMessages = 3,
    LocationGps = 4,
    CameraAndMic = 5,
    NetworkBackground = 6,
}

impl ResourcePermission {
    pub const fn label(self) -> &'static str {
        match self {
            Self::AppOwnData => "APP OWN DATA",
            Self::PhotosAndMedia => "PHOTOS & MEDIA",
            Self::DocumentsAndDownloads => "DOCS & FILES",
            Self::ContactsAndMessages => "CONTACTS & SMS",
            Self::LocationGps => "LOCATION GPS",
            Self::CameraAndMic => "CAMERA & MIC",
            Self::NetworkBackground => "BG NETWORK",
        }
    }
}

/// Stored consent status for a `(PackageId, ResourcePermission)` pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PermissionGrantState {
    NotAsked = 0,
    Allowed = 1,
    Denied = 2,
}

/// Immediate gate verdict returned on resource access.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PermissionDecision {
    /// Fast-path allowed (either app-owned data or previously granted by user).
    Allowed { fast_path_own_data: bool },
    /// First-time access to a sensitive resource -> MUST display interactive ALLOW / DENY popup!
    PromptRequired,
    /// User previously tapped DENY -> silently block without nagging.
    Denied,
}

/// Active first-use permission prompt awaiting user tap (`[ALLOW]` / `[DENY]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingPermissionPrompt {
    pub pkg: PackageId,
    pub app_name: &'static str,
    pub resource: ResourcePermission,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PermissionEntry {
    pkg: PackageId,
    resource: ResourcePermission,
    state: PermissionGrantState,
}

/// Fixed-capacity kernel permission table with lightweight per-app fast-path counters.
pub struct PermissionTable {
    entries: [Option<PermissionEntry>; MAX_PERMISSION_ENTRIES],
    fast_path_checks: u64,
    prompt_triggers: u64,
}

impl PermissionTable {
    pub const fn new() -> Self {
        Self {
            entries: [None; MAX_PERMISSION_ENTRIES],
            fast_path_checks: 0,
            prompt_triggers: 0,
        }
    }

    /// Evaluates whether `pkg` may access `resource`.
    ///
    /// - If `resource == AppOwnData` OR `is_file_owned_by_app == true`, takes the O(1)
    ///   ultra-low-compute fast path (`Allowed { fast_path_own_data: true }`) with zero popup.
    /// - On first access to any external/user resource, returns `PromptRequired` so the UI
    ///   shows an interactive `ALLOW / DENY` permission popup.
    pub fn check_access(
        &mut self,
        pkg: PackageId,
        resource: ResourcePermission,
        is_file_owned_by_app: bool,
    ) -> PermissionDecision {
        /*
         CONTOH DESAIN BERAT YANG SENGAJA DIHINDARI (DIKOMEN BUAT BELAJAR):
         // // Panggil AI classifier penuh & munculkan pop-up di SETIAP baca/cari file,
         // // termasuk file buatan aplikasi itu sendiri!
         //
         // KENAPA INI MERUSAK PENGALAMAN & BATERAI HP:
         // Aplikasi normal seperti galeri, game, atau notes sering membaca ratusan asset/cache
         // buatannya sendiri. Kalau setiap akses internal dicegat pop-up atau scan AI berat,
         // HP jadi lemot & boros baterai! Cukup cek kepemilikan `is_file_owned_by_app` O(1).
         */
        if resource == ResourcePermission::AppOwnData || is_file_owned_by_app {
            self.fast_path_checks = self.fast_path_checks.saturating_add(1);
            return PermissionDecision::Allowed {
                fast_path_own_data: true,
            };
        }

        for entry in self.entries.iter().flatten() {
            if entry.pkg == pkg && entry.resource == resource {
                return match entry.state {
                    PermissionGrantState::Allowed => PermissionDecision::Allowed {
                        fast_path_own_data: false,
                    },
                    PermissionGrantState::Denied => PermissionDecision::Denied,
                    PermissionGrantState::NotAsked => {
                        self.prompt_triggers = self.prompt_triggers.saturating_add(1);
                        PermissionDecision::PromptRequired
                    }
                };
            }
        }

        self.prompt_triggers = self.prompt_triggers.saturating_add(1);
        PermissionDecision::PromptRequired
    }

    /// Records the user's explicit `[ALLOW]` or `[DENY]` choice from the touchscreen popup.
    pub fn record_user_decision(
        &mut self,
        pkg: PackageId,
        resource: ResourcePermission,
        allow: bool,
    ) -> bool {
        let new_state = if allow {
            PermissionGrantState::Allowed
        } else {
            PermissionGrantState::Denied
        };

        for entry in self.entries.iter_mut().flatten() {
            if entry.pkg == pkg && entry.resource == resource {
                entry.state = new_state;
                return true;
            }
        }

        for slot in &mut self.entries {
            if slot.is_none() {
                *slot = Some(PermissionEntry {
                    pkg,
                    resource,
                    state: new_state,
                });
                return true;
            }
        }
        false
    }

    /// Revokes every permission granted to a package when Force Purge eliminates it.
    pub fn revoke_all_for_package(&mut self, pkg: PackageId) -> usize {
        let mut revoked = 0usize;
        for slot in &mut self.entries {
            if matches!(slot, Some(e) if e.pkg == pkg) {
                *slot = None;
                revoked += 1;
            }
        }
        revoked
    }

    /// Saves the entire permission table into an EL1-encrypted 512-byte sector (`"NPRM"` v2)!
    pub fn encode_to_sector(&self) -> [u8; 512] {
        let mut sec = [0u8; 512];
        sec[0..4].copy_from_slice(b"NPRM");
        let mut count: u16 = 0;
        let mut off = 8usize;
        for entry in self.entries.iter().flatten() {
            if off + 8 > 512 {
                break;
            }
            sec[off..off + 4].copy_from_slice(&entry.pkg.0.to_le_bytes());
            sec[off + 4] = entry.resource as u8;
            sec[off + 5] = entry.state as u8;
            off += 8;
            count += 1;
        }
        sec[4..6].copy_from_slice(&count.to_le_bytes());
        sec[6] = NPRM_VERSION_ENCRYPTED;

        // Stage-15: Enkripsi payload izin di EL1 sebelum ditulis ke `nitrogen-storage.img`
        // agar file disk tidak menyimpan daftar izin user dalam bentuk plaintext mentah.
        keystore::xor_keystream_in_place(PERMS_DISK_SECTOR, NPRM_KEYSTORE_NONCE, &mut sec[8..]);
        sec
    }

    /// Loads previously saved `[ALLOW]/[DENY]` permissions (supports both Stage-15 encrypted v2
    /// and legacy Stage-13 plaintext v1 sectors for smooth backward compatibility!).
    pub fn decode_from_sector(&mut self, sec: &[u8; 512]) -> usize {
        if &sec[0..4] != b"NPRM" {
            return 0;
        }
        let count = u16::from_le_bytes([sec[4], sec[5]]) as usize;
        let version = sec[6];
        let mut payload = [0u8; 504];
        payload.copy_from_slice(&sec[8..512]);
        if version == NPRM_VERSION_ENCRYPTED {
            keystore::xor_keystream_in_place(PERMS_DISK_SECTOR, NPRM_KEYSTORE_NONCE, &mut payload);
        }

        let mut loaded = 0usize;
        let mut off = 0usize;
        for _ in 0..count.min(MAX_PERMISSION_ENTRIES) {
            if off + 8 > payload.len() {
                break;
            }
            let pkg_id = u32::from_le_bytes([
                payload[off],
                payload[off + 1],
                payload[off + 2],
                payload[off + 3],
            ]);
            let res_code = payload[off + 4];
            let state_code = payload[off + 5];
            off += 8;

            let resource = match res_code {
                0 => ResourcePermission::AppOwnData,
                1 => ResourcePermission::PhotosAndMedia,
                2 => ResourcePermission::DocumentsAndDownloads,
                3 => ResourcePermission::ContactsAndMessages,
                4 => ResourcePermission::LocationGps,
                5 => ResourcePermission::CameraAndMic,
                6 => ResourcePermission::NetworkBackground,
                _ => continue,
            };
            let allow = match state_code {
                1 => true,
                2 => false,
                _ => continue,
            };
            if self.record_user_decision(PackageId(pkg_id), resource, allow) {
                loaded += 1;
            }
        }
        loaded
    }

    pub const fn fast_path_count(&self) -> u64 {
        self.fast_path_checks
    }

    pub const fn prompt_trigger_count(&self) -> u64 {
        self.prompt_triggers
    }
}
