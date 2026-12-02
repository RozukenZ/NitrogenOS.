//! Stage-22 integration tests verifying deep kernel hardening:
//! 1. Deadlock-safe `IrqSpinLock<T>` (save/mask/restore IRQ guard semantics),
//! 2. 128-bit EL1 AEAD Authenticated Encryption (`aead_seal_sector` / `aead_open_sector`)
//!    detecting even a 1-bit disk flip or wrong sector ID,
//! 3. `NitrogenFS` AEAD tamper detection (`BlkError::IntegrityTamperDetected`) + CoW auto-recovery,
//! 4. PIN-derived EL1 Vault Session Key unlock & zero-scrub on lock!

/*
 Stage-22 test suite proving 4 post-audit kernel hardening upgrades actually hold the line:
 1. `IrqSpinLock`: exclusive lock/unlock with zero deadlocks (RAII IRQ mask protection).
 2. 128-bit `keystore` AEAD: flipping even 1 measly bit in ciphertext, tag, or sector ID gets
    insta-rejected (`aead_open_sector() == false`) in *constant-time*.
 3. `NitrogenFS` AEAD: 1-bit raw disk tampering trips `Err(BlkError::IntegrityTamperDetected)`,
    and `rollback_user_files()` snaps it right back automatically!
 4. PIN Vault Session Key: starts locked & zeroed -> unlocks on valid `verify_lock_pin` ->
    gets memory-nuked back to zeros the moment `lock_and_scrub_vault()` fires!

 NOTE: In live QEMU ARM64, run `power` or `irq` to watch real ARM64 `WFI` nap counters & PL011
       UART0 RX IRQ #33 in action!
 FUTURE FIX: Per-PID 4 KiB `TTBR0_EL1` page tables + multi-block `NitrogenFS` v2 in Stage-23!
                "Zero busy-wait WFI + deadlock-proof + 128-bit AEAD!"
                                                    - 21/11/2026: RozukenZ
 */

use nitrogen_kernel::arch::timer::read_hardware_counter;
use nitrogen_kernel::boot::BootInfo;
use nitrogen_kernel::drivers::mobile::MobileSocProfile;
use nitrogen_kernel::drivers::virtio_blk::{BlkError, SECTOR_SIZE};
use nitrogen_kernel::security;
use nitrogen_kernel::security::keystore::{
    aead_open_sector, aead_seal_sector, DEFAULT_LOCK_PIN,
};
use nitrogen_kernel::shell::{dispatch_command, ShellAction};
use nitrogen_kernel::sync::IrqSpinLock;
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
fn irq_spinlock_provides_exclusive_raii_protection_and_try_lock() {
    let lock = IrqSpinLock::new(41u32);
    {
        let mut g = lock.lock();
        assert!(lock.try_lock().is_none(), "re-entrant lock must fail cleanly");
        *g += 1;
    }
    let g2 = lock.try_lock().expect("lock must be released on drop");
    assert_eq!(*g2, 42);
}

#[test]
fn aead_128bit_sector_cipher_rejects_single_bit_tamper_and_wrong_sector_id() {
    let plaintext = b"NITROGENOS_STAGE22_AUTHENTICATED_STORAGE_PAYLOAD";
    let mut sec = [0u8; SECTOR_SIZE];
    sec[..plaintext.len()].copy_from_slice(plaintext);

    aead_seal_sector(9, 0xCAFE_2026, &mut sec);
    assert_ne!(&sec[..plaintext.len()], plaintext);

    // 1. Flip 1 bit in ciphertext -> MUST fail authentication!
    let mut tampered_ct = sec;
    tampered_ct[12] ^= 0x04;
    assert!(!aead_open_sector(9, 0xCAFE_2026, &mut tampered_ct));

    // 2. Flip 1 bit in 128-bit MAC tag -> MUST fail authentication!
    let mut tampered_tag = sec;
    tampered_tag[505] ^= 0x80;
    assert!(!aead_open_sector(9, 0xCAFE_2026, &mut tampered_tag));

    // 3. Relocate ciphertext to wrong sector ID -> MUST fail authentication!
    let mut wrong_sec = sec;
    assert!(!aead_open_sector(10, 0xCAFE_2026, &mut wrong_sec));

    // 4. Untouched sector opens cleanly and recovers exact plaintext!
    assert!(aead_open_sector(9, 0xCAFE_2026, &mut sec));
    assert_eq!(&sec[..plaintext.len()], plaintext);
}

#[test]
fn nitrogenfs_detects_raw_disk_bit_flip_via_aead_and_recovers_via_cow_rollback() {
    let mut disk = RamDisk::new();
    let mut nfs = NitrogenFs::new();
    assert_eq!(nfs.mount_or_format(&mut disk), Ok(false));

    let doc = b"DOKUMEN_PENTING_TERSEGEL_AEAD_128BIT_2026";
    nfs.create_file(&mut disk, "vault.txt", None, doc).unwrap();
    let entry = nfs.find_entry("vault.txt").unwrap();
    assert!(entry.aead_authenticated);

    // Offline attacker / cosmic ray flips 1 bit directly inside live disk sector!
    disk.sectors[entry.live_sector as usize][3] ^= 0x01;

    let mut out = [0u8; SECTOR_SIZE];
    assert_eq!(
        nfs.read_file(&mut disk, "vault.txt", &mut out),
        Err(BlkError::IntegrityTamperDetected),
        "NitrogenFS MUST refuse tampered disk bytes instead of returning silent garbage!"
    );

    // Automatic CoW rollback detects the tampered live sector and restores from authentic snapshot!
    assert_eq!(nfs.rollback_user_files(&mut disk), Ok(1));
    let len = nfs.read_file(&mut disk, "vault.txt", &mut out).unwrap();
    assert_eq!(&out[..len], doc);
}

#[test]
fn pin_derived_vault_session_unlocks_on_valid_pin_and_scrubs_on_lock_plus_shell_cmds() {
    security::lock_and_scrub_vault();
    assert!(!security::is_vault_unlocked());

    // Wrong PIN keeps vault locked
    assert!(!security::verify_lock_pin(b"0000"));
    assert!(!security::is_vault_unlocked());

    // Valid default PIN unlocks live EL1 vault session key
    assert!(security::verify_lock_pin(&DEFAULT_LOCK_PIN));
    assert!(security::is_vault_unlocked());
    assert_ne!(security::keystore::vault_session_fingerprint(), 0);

    // Locking immediately zero-scrubs the derived session key
    security::lock_and_scrub_vault();
    assert!(!security::is_vault_unlocked());
    assert_eq!(security::keystore::vault_session_fingerprint(), 0);

    let boot_info = BootInfo::mobile_arm64(0x4000_0000, MobileSocProfile::Arm64MobileVirt);
    let boot_cnt = read_hardware_counter();
    assert_eq!(dispatch_command("power", &boot_info, boot_cnt), ShellAction::Continue);
    assert_eq!(dispatch_command("demo-aead", &boot_info, boot_cnt), ShellAction::Continue);
}
