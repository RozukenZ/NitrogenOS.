//! Stage-12 integration tests covering:
//! 1. First-Use Granular Permission Popups (`ALLOW` / `DENY`) + Ultra-Low-Compute Own-Data Fast Path
//! 2. Cross-Directory Sweep Anomaly Detection (own folder allowed vs full-device sweep = Instant Halt!)
//! 3. Persistent `NitrogenFS` CoW Rollback across simulated disk reboots!

/*
 Test suite Stage-12 ini langsung memverifikasi tiga hal inti desain keamanan HP NitrogenOS:
 1. Akses pertama kali ke Foto/Dokumen/Kamera/Lokasi WAJIB memicu pop-up `PromptRequired`
    dengan tombol sentuh `[ALLOW]` & `[DENY]` — tapi akses file buatan aplikasi itu sendiri
    langsung lolos di jalur cepat O(1) (`fast_path_own_data: true`) biar super enteng & irit baterai!
 2. Aplikasi yang mencari ratusan file di foldernya sendiri tetap BEBAS & AMAN (`Allow`), tapi
    begitu mulai menyapu banyak direktori milik user (pre-enkripsi ransomware), AI Guard langsung
    menghukum `InstantHaltAndPurge` sebelum 1 file pun sempat dienkripsi!
 3. `NitrogenFS` menyimpan file + CoW snapshot ke disk blok 512B, sanggup me-rollback kerusakan
    ransomware dengan panjang byte persis asli, dan tetap utuh setelah remount (simulasi reboot)!

 NOTE: Memakai mock disk 16-sektor in-memory untuk pengujian deterministik di host.
 FUTURE FIX: Tambah enkripsi AES/ChaCha20 per-sektor untuk domain `Keystore` di Stage-13.
                "Cerdas, enteng, & kebal ransomware!"
                                                    - 20/11/2026: RozukenZ
 */

use nitrogen_kernel::drivers::virtio_blk::{BlkError, SECTOR_SIZE};
use nitrogen_kernel::pkg::PackageId;
use nitrogen_kernel::security::ai_engine::BootstrapNeuralPolicy;
use nitrogen_kernel::security::permissions::{
    PermissionDecision, PermissionTable, ResourcePermission,
};
use nitrogen_kernel::security::policy::{
    BehaviorEvent, BinaryOrigin, EnforcementVerdict, ProcessId, ProcessSecurityContext,
    SecurityPolicyConfig, ThreatClass,
};
use nitrogen_kernel::security::AiSecurityGuard;
use nitrogen_kernel::ui::hit_test_permission_popup;
use nitrogen_kernel::vfs::nitrogenfs::{BlockBackend, NitrogenFs};

struct MockDisk {
    sectors: [[u8; SECTOR_SIZE]; 16],
}

impl MockDisk {
    fn new() -> Self {
        Self {
            sectors: [[0u8; SECTOR_SIZE]; 16],
        }
    }
}

impl BlockBackend for MockDisk {
    fn read_sector(&mut self, sector: u64, out: &mut [u8; SECTOR_SIZE]) -> Result<(), BlkError> {
        let idx = sector as usize;
        if idx >= self.sectors.len() {
            return Err(BlkError::SectorOutOfRange);
        }
        *out = self.sectors[idx];
        Ok(())
    }

    fn write_sector(&mut self, sector: u64, data: &[u8; SECTOR_SIZE]) -> Result<(), BlkError> {
        let idx = sector as usize;
        if idx >= self.sectors.len() {
            return Err(BlkError::SectorOutOfRange);
        }
        self.sectors[idx] = *data;
        Ok(())
    }
}

#[test]
fn first_use_permission_prompts_on_sensitive_resources_and_fast_paths_app_own_data() {
    let mut perms = PermissionTable::new();
    let app = PackageId(7);

    // 1. Accessing files created by the app itself -> O(1) fast path, ZERO popup!
    assert_eq!(
        perms.check_access(app, ResourcePermission::DocumentsAndDownloads, true),
        PermissionDecision::Allowed {
            fast_path_own_data: true
        }
    );
    assert_eq!(
        perms.check_access(app, ResourcePermission::AppOwnData, false),
        PermissionDecision::Allowed {
            fast_path_own_data: true
        }
    );
    assert_eq!(perms.fast_path_count(), 2);

    // 2. First-time access to user Photos, Camera, or Location MUST require popup!
    assert_eq!(
        perms.check_access(app, ResourcePermission::PhotosAndMedia, false),
        PermissionDecision::PromptRequired
    );
    assert_eq!(
        perms.check_access(app, ResourcePermission::LocationGps, false),
        PermissionDecision::PromptRequired
    );

    // 3. Simulate tapping [ ALLOW ] on Photos & [ DENY ] on Location!
    assert_eq!(hit_test_permission_popup(90, 335), Some(true));
    assert_eq!(hit_test_permission_popup(250, 335), Some(false));

    assert!(perms.record_user_decision(app, ResourcePermission::PhotosAndMedia, true));
    assert!(perms.record_user_decision(app, ResourcePermission::LocationGps, false));

    // Subsequent accesses remember user consent without nagging.
    assert_eq!(
        perms.check_access(app, ResourcePermission::PhotosAndMedia, false),
        PermissionDecision::Allowed {
            fast_path_own_data: false
        }
    );
    assert_eq!(
        perms.check_access(app, ResourcePermission::LocationGps, false),
        PermissionDecision::Denied
    );

    // Force Purge revokes all stored permissions cleanly.
    assert_eq!(perms.revoke_all_for_package(app), 2);
    assert_eq!(
        perms.check_access(app, ResourcePermission::PhotosAndMedia, false),
        PermissionDecision::PromptRequired
    );
}

#[test]
fn directory_sweep_allows_own_folder_search_and_halts_cross_user_ransomware_recon() {
    let mut guard = AiSecurityGuard::new(
        BootstrapNeuralPolicy::new(),
        SecurityPolicyConfig::default_balanced(),
    );
    guard.activate();

    let indie_app = ProcessSecurityContext {
        pid: ProcessId(501),
        origin: BinaryOrigin::Sideloaded,
        background_mode: false,
        prior_strikes: 0,
    };

    // Searching 300 files inside the app's OWN created directory -> minimal compute Benign/Allow!
    let own_search = guard.evaluate_and_enforce(
        &indie_app,
        &BehaviorEvent::DirectorySweepAnomaly {
            dirs_scanned: 15,
            files_enumerated: 300,
            outside_own_sandbox: false,
        },
    );
    assert_eq!(own_search.assessment.verdict, EnforcementVerdict::Allow);
    assert_eq!(own_search.assessment.classification, ThreatClass::Benign);
    assert!(!guard.containment().is_task_halted(indie_app.pid));

    // Cracked app suddenly sweeping 15 user directories / 180 files outside its sandbox -> HALT!
    let crack_app = ProcessSecurityContext {
        pid: ProcessId(502),
        origin: BinaryOrigin::UnknownUnsigned,
        background_mode: false,
        prior_strikes: 0,
    };
    let recon_sweep = guard.evaluate_and_enforce(
        &crack_app,
        &BehaviorEvent::DirectorySweepAnomaly {
            dirs_scanned: 15,
            files_enumerated: 180,
            outside_own_sandbox: true,
        },
    );
    assert_eq!(
        recon_sweep.assessment.verdict,
        EnforcementVerdict::InstantHaltAndPurge
    );
    assert_eq!(recon_sweep.assessment.classification, ThreatClass::Ransomware);
    assert!(guard.containment().is_task_halted(crack_app.pid));
}

#[test]
fn nitrogenfs_persists_across_reboot_and_rolls_back_corrupted_user_files_on_disk() {
    let mut disk = MockDisk::new();
    let mut nfs = NitrogenFs::new();
    assert_eq!(nfs.mount_or_format(&mut disk), Ok(false)); // Fresh format

    let pristine = b"KONTRAK_RUMAH_ASLI_2026_AMAN";
    nfs.create_file(&mut disk, "kontrak.txt", None, pristine)
        .unwrap();
    nfs.create_file(&mut disk, "app_cache.bin", Some(PackageId(1)), b"CACHE123")
        .unwrap();

    // Verify ownership helper: app-owned file vs user-owned file
    assert!(nfs.find_entry("app_cache.bin").unwrap().is_owned_by(PackageId(1)));
    assert!(!nfs.find_entry("kontrak.txt").unwrap().is_owned_by(PackageId(1)));

    // Ransomware corrupts user file with DIFFERENT length garbage on disk!
    nfs.write_live_cow(&mut disk, "kontrak.txt", b"ENCRYPTED_GARBAGE_LONGER_THAN_ORIGINAL_PAYLOAD!!!")
        .unwrap();

    // Rollback restores exact original bytes AND original length!
    assert_eq!(nfs.rollback_user_files(&mut disk), Ok(1));

    // Simulate FULL REBOOT: mount brand-new `NitrogenFs` instance from the same persistent disk!
    let mut rebooted_nfs = NitrogenFs::new();
    assert_eq!(rebooted_nfs.mount_or_format(&mut disk), Ok(true)); // Mounted existing FS!

    let mut out = [0u8; SECTOR_SIZE];
    let len = rebooted_nfs
        .read_file(&mut disk, "kontrak.txt", &mut out)
        .unwrap();
    assert_eq!(&out[..len], pristine);
}
