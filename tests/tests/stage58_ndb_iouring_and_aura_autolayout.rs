//! Stage-58 Verification:
//! 1. **`N-DB` Embedded Ultra-Fast Binary KV Database**: O(1) hash lookup, per-app namespace isolation,
//!    prefix scan, ACID `begin_tx`/`rollback_tx`, & 128-bit AEAD encrypted disk persistence + 1-bit tamper block!
//! 2. **Asynchronous I/O Core (`NitrogenIoRing` — `io_uring`-Style SQ/CQ)**: Non-blocking batch submission,
//!    multi-app interleaved CQE harvesting, & AI Guard halt enforcement!
//! 3. **`Aura UI` Declarative Auto-Layout (`VStack`/`HStack`/`AuraInsets`)**: Zero manual math layout
//!    rendering cleanly onto `aura_renderer` with auto-registered button hitboxes + CLI `ndb-demo` & `ioring-demo`!

use aura_ui::{AuraInsets, AuraRect, AuraWindow};
use n7_abi::{AuraColor, AuraFontSize, N7IoCqe, N7IoSqe, N7Syscall, N7_ERR_NOT_FOUND, N7_STATUS_OK};
use n_core::db::NDatabase;
use n_core::io_ring::NIoRing;
use nitrogen_kernel::boot::{BootArch, BootInfo};
use nitrogen_kernel::drivers::framebuffer::FramebufferCanvas;
use nitrogen_kernel::drivers::virtio_blk::{BlkError, SECTOR_SIZE};
use nitrogen_kernel::security::policy::ProcessId;
use nitrogen_kernel::shell::{dispatch_command, ShellAction};
use nitrogen_kernel::syscall::io_uring::NitrogenIoRing;
use nitrogen_kernel::ui::aura_renderer::render_aura_display_list;
use nitrogen_kernel::vfs::ndb::{NdbEngine, NdbError, NDB_DEFAULT_START_SECTOR};
use nitrogen_kernel::vfs::nitrogenfs::BlockBackend;

struct MockRamDisk {
    sectors: Vec<[u8; SECTOR_SIZE]>,
}

impl MockRamDisk {
    fn new(count: usize) -> Self {
        Self {
            sectors: vec![[0u8; SECTOR_SIZE]; count],
        }
    }
}

impl BlockBackend for MockRamDisk {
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
fn stage58_ndb_kv_acid_rollback_namespace_isolation_and_aead_disk_persistence() {
    let mut db = NdbEngine::new();
    let app_a = ProcessId(108);
    let app_b = ProcessId(109);

    // 1. O(1) put/get/update + strict per-app namespace isolation!
    db.put(app_a, b"calc:mem", b"42").unwrap();
    db.put(app_a, b"calc:mode", b"sci").unwrap();
    db.put(app_a, b"ui:theme", b"dark").unwrap();
    db.put(app_b, b"calc:mem", b"APP_B_PRIVATE").unwrap();

    assert_eq!(db.get(app_a, b"calc:mem"), Some(b"42".as_slice()));
    assert_eq!(db.get(app_b, b"calc:mem"), Some(b"APP_B_PRIVATE".as_slice()));
    assert_eq!(db.get(app_b, b"ui:theme"), None); // App B cannot see App A's key!
    assert_eq!(db.live_count(), 4);

    // 2. Prefix scan scoped strictly to `app_a`!
    let mut slots = [0usize; 8];
    assert_eq!(db.prefix_scan(app_a, b"calc:", &mut slots), 2);
    assert_eq!(db.prefix_scan(app_b, b"calc:", &mut slots), 1);

    // 3. ACID Transaction Rollback restores overwritten & deleted keys atomically!
    db.begin_tx().unwrap();
    db.put(app_a, b"calc:mem", b"CORRUPTED_999").unwrap();
    db.put(app_a, b"temp:new", b"SHOULD_VANISH").unwrap();
    assert_eq!(db.delete(app_a, b"ui:theme").unwrap(), true);
    assert_eq!(db.get(app_a, b"calc:mem"), Some(b"CORRUPTED_999".as_slice()));
    assert_eq!(db.get(app_a, b"ui:theme"), None);

    let undone = db.rollback_tx().unwrap();
    assert_eq!(undone, 3);
    assert_eq!(db.get(app_a, b"calc:mem"), Some(b"42".as_slice()));
    assert_eq!(db.get(app_a, b"ui:theme"), Some(b"dark".as_slice()));
    assert_eq!(db.get(app_a, b"temp:new"), None);
    assert_eq!(db.live_count(), 4);

    // 4. 128-bit AEAD encrypted disk persistence round-trip + 1-bit tamper rejection!
    let mut disk = MockRamDisk::new(320);
    let flushed = db.flush_to_disk(&mut disk, NDB_DEFAULT_START_SECTOR).unwrap();
    assert_eq!(flushed, 4);

    let reloaded = NdbEngine::load_from_disk(&mut disk, NDB_DEFAULT_START_SECTOR).unwrap();
    assert_eq!(reloaded.live_count(), 4);
    assert_eq!(reloaded.get(app_a, b"calc:mem"), Some(b"42".as_slice()));
    assert_eq!(reloaded.get(app_b, b"calc:mem"), Some(b"APP_B_PRIVATE".as_slice()));

    // Flip 1 single bit in the AEAD-sealed data sector -> MUST fail with `AeadTamperDetected`!
    disk.sectors[(NDB_DEFAULT_START_SECTOR + 1) as usize][12] ^= 0x08;
    assert_eq!(
        NdbEngine::load_from_disk(&mut disk, NDB_DEFAULT_START_SECTOR).err(),
        Some(NdbError::AeadTamperDetected)
    );
}

#[test]
fn stage58_async_io_uring_nonblocking_batch_and_multi_app_cqe_harvest() {
    let mut ring = NitrogenIoRing::new();
    let mut db = NdbEngine::new();
    let pid_a = ProcessId(201);
    let pid_b = ProcessId(202);

    // Enqueue 4 non-blocking SQEs interleaved from 2 different apps (ZERO UI blocking!)
    assert_eq!(ring.submit_sqe(pid_a, N7IoSqe::db_put(1001, b"score", b"9999")), N7_STATUS_OK);
    assert_eq!(ring.submit_sqe(pid_b, N7IoSqe::db_put(2001, b"token", b"ABC")), N7_STATUS_OK);
    assert_eq!(ring.submit_sqe(pid_a, N7IoSqe::db_get(1002, b"score")), N7_STATUS_OK);
    assert_eq!(ring.submit_sqe(pid_b, N7IoSqe::db_get(2002, b"missing")), N7_STATUS_OK);
    assert_eq!(ring.pending_sq(), 4);
    assert_eq!(ring.ready_cq(), 0);

    // Async batch drain executes all 4 SQEs cleanly into CQ
    assert_eq!(ring.process_batch_nonblocking(&mut db), 4);
    assert_eq!(ring.pending_sq(), 0);
    assert_eq!(ring.ready_cq(), 4);

    // App B polls its own CQEs cleanly out-of-order without stealing App A's CQEs!
    let b1 = ring.poll_cqe(pid_b).unwrap();
    let b2 = ring.poll_cqe(pid_b).unwrap();
    assert_eq!((b1.user_data, b1.result), (2001, 3));
    assert_eq!((b2.user_data, b2.result), (2002, N7_ERR_NOT_FOUND));
    assert!(ring.poll_cqe(pid_b).is_none());

    // App A harvests its own CQEs cleanly!
    let a1 = ring.poll_cqe(pid_a).unwrap();
    let a2 = ring.poll_cqe(pid_a).unwrap();
    assert_eq!((a1.user_data, a1.result), (1001, 4));
    assert_eq!((a2.user_data, a2.result), (1002, 4));
    assert_eq!(ring.ready_cq(), 0);
    assert_eq!(db.get(pid_a, b"score"), Some(b"9999".as_slice()));
}

#[test]
fn stage58_aura_ui_declarative_vstack_hstack_autolayout_sdk_and_cli() {
    let mut win = AuraWindow::new(true);
    win.begin_frame(true);
    let theme = win.theme();

    let body = AuraRect::new(0, 100, 360, 480).inset(AuraInsets::symmetric(16, 12));
    assert_eq!(body, AuraRect::new(16, 112, 328, 456));

    let mut card_rect = AuraRect::new(0, 0, 0, 0);
    let mut btn_left = AuraRect::new(0, 0, 0, 0);
    let mut btn_right = AuraRect::new(0, 0, 0, 0);

    win.vstack(body, 12, |v| {
        card_rect = v.glass_card(90, 22);
        v.label(24, "Auto-Layout Stack", AuraFontSize::Medium, theme.text_primary);
        v.spacer(8);
        v.hstack(56, 2, 12, |h| {
            btn_left = h.button(10, 18, "Save", theme.accent, AuraColor::rgb(255, 255, 255));
            btn_right = h.button(11, 18, "Cancel", theme.card, theme.text_primary);
        });
    });

    // Verify exact deterministic auto-layout geometry (ZERO manual X/Y math!)
    assert_eq!(card_rect, AuraRect::new(16, 112, 328, 90));
    // Row Y = 112 + 90 + 12 (card) + 24 + 12 (label) + 8 (spacer) = 258
    // 2 cols inside 328w with 12 gap -> each col = (328 - 12)/2 = 158w
    assert_eq!(btn_left, AuraRect::new(16, 258, 158, 56));
    assert_eq!(btn_right, AuraRect::new(186, 258, 158, 56));

    // Auto-registered hitboxes respond accurately to taps!
    assert_eq!(win.hit_test(80, 280), Some(10));
    assert_eq!(win.hit_test(240, 280), Some(11));

    // Renders cleanly through Kernel EL1 `aura_renderer`!
    let mut fb = vec![0u32; 360 * 640];
    let mut canvas = FramebufferCanvas::from_slice(&mut fb, 360, 640, 360).unwrap();
    let cmds = render_aura_display_list(&mut canvas, win.display_list());
    assert!(cmds >= 5);

    // Verify new Stage-58 syscalls & N-Core wrappers + CLI commands!
    assert_eq!(N7Syscall::from_raw(0x0127), Some(N7Syscall::IoRingSubmit));
    assert_eq!(N7Syscall::from_raw(0x0128), Some(N7Syscall::IoRingPoll));
    assert_eq!(N7Syscall::from_raw(0x0129), Some(N7Syscall::DbPut));
    assert_eq!(N7Syscall::from_raw(0x012A), Some(N7Syscall::DbGet));
    assert_eq!(N7Syscall::from_raw(0x012B), Some(N7Syscall::DbDelete));

    let sqe = N7IoSqe::db_put(1, b"a", b"b");
    let mut cqe = N7IoCqe::empty();
    assert_eq!(NIoRing::submit(&sqe), N7_STATUS_OK);
    assert_eq!(NIoRing::poll(&mut cqe), N7_STATUS_OK);
    let mut tmp = [0u8; 16];
    assert_eq!(NDatabase::put(b"k", b"v"), N7_STATUS_OK);
    assert_eq!(NDatabase::get(b"k", &mut tmp), N7_STATUS_OK);
    assert_eq!(NDatabase::delete(b"k"), N7_STATUS_OK);

    let boot = BootInfo::minimal(BootArch::AArch64);
    assert_eq!(dispatch_command("ndb-demo", &boot, 1), ShellAction::Continue);
    assert_eq!(dispatch_command("ioring-demo", &boot, 1), ShellAction::Continue);
}
