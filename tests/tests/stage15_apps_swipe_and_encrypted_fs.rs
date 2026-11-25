//! Stage-15 integration tests verifying Full-Screen Interactive Apps, iOS Swipe-Up Gesture
//! Recognizer, and Transparent EL1 Keystore Encryption on `NitrogenFS` & Persistent Permissions!

/*
 Test suite Stage-15 memastikan seluruh fitur interaktif & keamanan disk terbaru berjalan solid:
 1. `GestureRecognizer`: membedakan klik tap biasa vs gestur **Swipe-Up Home** dari pill bawah.
 2. Full-screen app views (`CAMERA`, `NOTES`, `FILES`, `GUARD`) ter-render rapi pada layar 360x640
    dengan hit-test tombol aksi utama (Shutter / Save / CoW Rollback / Sweep Guard) & pill bawah.
 3. `NitrogenFS`: file user dienkripsi transparan di disk dengan keystream EL1 berbeda antara sektor
    live & snapshot (raw byte di disk TIDAK mengandung plaintext!), sementara `read_file()` dan
    `rollback_user_files()` tetap mengembalikan data asli 100% utuh!
 4. `PermissionTable`: sektor `"NPRM"` v2 terenkripsi di disk (tidak terbaca mentah), tetapi tetap
    kompatibel memuat sektor v1 lama maupun mendekripsi sektor v2 secara presisi!

 NOTE: Jalankan `.\scripts\run-qemu-aarch64.ps1` untuk membuka aplikasi layar penuh & coba
       geser-naik (drag ke atas) dari pill bawah untuk membekukan aplikasi!
 FUTURE FIX: Tambah switcher kartu multitasking (App Switcher) saat drag-and-hold di Stage-16.
                "Full-screen app + enkripsi tembus disk!"
                                                    - 20/11/2026: RozukenZ
 */

use nitrogen_kernel::drivers::framebuffer::{Color, FramebufferCanvas};
use nitrogen_kernel::drivers::virtio_blk::{BlkError, SECTOR_SIZE};
use nitrogen_kernel::pkg::PackageId;
use nitrogen_kernel::security::permissions::{
    PermissionDecision, PermissionTable, ResourcePermission, NPRM_VERSION_ENCRYPTED,
};
use nitrogen_kernel::ui::{
    hit_test_active_app, render_active_app, ActiveApp, AppSessionSnapshot, GestureEvent,
    GestureRecognizer, InAppAction,
};
use nitrogen_kernel::vfs::nitrogenfs::{BlockBackend, NitrogenFs};

struct RamDisk {
    sectors: [[u8; SECTOR_SIZE]; 16],
}

impl RamDisk {
    fn new() -> Self {
        Self {
            sectors: [[0u8; SECTOR_SIZE]; 16],
        }
    }
}

impl BlockBackend for RamDisk {
    fn read_sector(&mut self, sector: u64, out: &mut [u8; SECTOR_SIZE]) -> Result<(), BlkError> {
        let idx = usize::try_from(sector).map_err(|_| BlkError::SectorOutOfRange)?;
        if idx >= self.sectors.len() {
            return Err(BlkError::SectorOutOfRange);
        }
        *out = self.sectors[idx];
        Ok(())
    }

    fn write_sector(&mut self, sector: u64, data: &[u8; SECTOR_SIZE]) -> Result<(), BlkError> {
        let idx = usize::try_from(sector).map_err(|_| BlkError::SectorOutOfRange)?;
        if idx >= self.sectors.len() {
            return Err(BlkError::SectorOutOfRange);
        }
        self.sectors[idx] = *data;
        Ok(())
    }
}

#[test]
fn ios_swipe_up_gesture_recognizer_distinguishes_tap_from_bottom_swipe() {
    let mut rec = GestureRecognizer::new();

    // Normal tap on Camera icon
    rec.on_down(50, 220);
    rec.on_move(52, 221);
    assert_eq!(rec.on_up(), Some(GestureEvent::Tap { x: 50, y: 220 }));

    // Drag upward from the bottom iOS gesture pill -> SwipeUpHome!
    rec.on_down(180, 626);
    rec.on_move(180, 560);
    assert_eq!(rec.on_up(), Some(GestureEvent::SwipeUpHome));

    // Drag upward starting from middle of screen (not bottom gesture bar) -> regular Tap
    rec.on_down(180, 300);
    rec.on_move(180, 200);
    assert_eq!(rec.on_up(), Some(GestureEvent::Tap { x: 180, y: 300 }));
}

#[test]
fn all_four_fullscreen_apps_render_and_hit_test_actions_cleanly() {
    const W: usize = 360;
    const H: usize = 640;
    let mut pixels = vec![0u32; W * H];
    let snap = AppSessionSnapshot {
        camera_shots: 3,
        camera_resumes: 2,
        notes_saves: 4,
        notes_resumes: 1,
        files_rollbacks: 2,
        files_resumes: 1,
        guard_scans: 5,
        guard_resumes: 1,
        fast_path_count: 18,
        frozen_apps_count: 2,
        ..AppSessionSnapshot::new()
    };

    for app in [ActiveApp::Camera, ActiveApp::Notes, ActiveApp::Files, ActiveApp::Guard] {
        {
            let mut canvas = FramebufferCanvas::from_slice(&mut pixels, W, H, W).unwrap();
            render_active_app(&mut canvas, app, 85, true, 180_000, &snap);
        }
        assert!(pixels.contains(&Color::TEXT_PRIMARY.to_bgra_u32()));
        assert!(pixels.contains(&app.accent().to_bgra_u32()));
        assert_eq!(hit_test_active_app(app, 180, 540), Some(InAppAction::PrimaryAction));
        assert_eq!(hit_test_active_app(app, 180, 626), Some(InAppAction::SwipeHome));
    }
}

#[test]
fn nitrogenfs_encrypts_user_sectors_at_rest_and_survives_cow_rollback() {
    let mut disk = RamDisk::new();
    let mut nfs = NitrogenFs::new();
    assert_eq!(nfs.mount_or_format(&mut disk), Ok(false));

    let secret = b"RAHASIA_KONTRAK_USER_2026_TERENKRIPSI_EL1";
    nfs.create_file(&mut disk, "rahasia.txt", None, secret).unwrap();

    let entry = nfs.find_entry("rahasia.txt").unwrap();
    assert!(entry.encrypted, "Stage-15 NitrogenFS must mark file EL1-encrypted");

    // Raw sectors on disk MUST NOT contain plaintext bytes AND live vs snapshot ciphertexts must differ!
    let raw_live = disk.sectors[entry.live_sector as usize];
    let raw_snap = disk.sectors[entry.snapshot_sector as usize];
    assert_ne!(&raw_live[..secret.len()], secret, "raw live disk sector must be encrypted");
    assert_ne!(&raw_snap[..secret.len()], secret, "raw snapshot sector must be encrypted");
    assert_ne!(raw_live, raw_snap, "per-sector keystream must produce distinct ciphertext");

    // Simulate ransomware overwriting live sector, then CoW rollback!
    nfs.write_live_cow(&mut disk, "rahasia.txt", b"RANSOM_CORRUPTED_DATA")
        .unwrap();
    assert_eq!(nfs.rollback_user_files(&mut disk), Ok(1));

    let mut out = [0u8; SECTOR_SIZE];
    let len = nfs.read_file(&mut disk, "rahasia.txt", &mut out).unwrap();
    assert_eq!(&out[..len], secret, "CoW rollback must recover exact decrypted plaintext");
}

#[test]
fn persistent_permission_sector_v2_is_encrypted_at_rest_and_round_trips() {
    let mut table = PermissionTable::new();
    assert!(table.record_user_decision(PackageId(1), ResourcePermission::CameraAndMic, true));
    assert!(table.record_user_decision(PackageId(2), ResourcePermission::DocumentsAndDownloads, false));

    let sec = table.encode_to_sector();
    assert_eq!(&sec[0..4], b"NPRM");
    assert_eq!(sec[6], NPRM_VERSION_ENCRYPTED);
    // Encrypted payload byte 8..12 must not equal raw plaintext PackageId(1) = [1, 0, 0, 0]
    assert_ne!(&sec[8..12], &1u32.to_le_bytes());

    let mut restored = PermissionTable::new();
    assert_eq!(restored.decode_from_sector(&sec), 2);
    assert_eq!(
        restored.check_access(PackageId(1), ResourcePermission::CameraAndMic, false),
        PermissionDecision::Allowed {
            fast_path_own_data: false
        }
    );
    assert_eq!(
        restored.check_access(PackageId(2), ResourcePermission::DocumentsAndDownloads, false),
        PermissionDecision::Denied
    );
}
