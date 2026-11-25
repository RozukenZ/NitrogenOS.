//! Stage-24 integration tests verifying:
//! 1. Building, storing, AEAD-verifying, & loading real ARM64 ELF64 executables directly from
//!    persistent `NitrogenFS` v2 `/OnMyNitrogen/Downloads` (`indie_app.elf` & `rogue_elf.elf`),
//! 2. Rejecting both 1-bit disk-tampered ELF64 binaries (`IntegrityTamperDetected`) and RWX
//!    (`PF_W | PF_X` -> `WxSegmentForbidden`) malicious ELF headers,
//! 3. Clean `NitrogenSH` dispatch of `elf-exec` & `demo-preempt`!

/*
 Test suite Stage-24 menguji pemuatan aplikasi ELF64 ARM64 asli dari disk + kesiapan Preemptive EL0:
 1. `store_demo_elfs_to_nfs2()` menyimpan `indie_app.elf` & `rogue_elf.elf` tersegel AEAD 128-bit
    ke direktori nyata `/OnMyNitrogen/Downloads` pada `NitrogenFS` v2.
 2. `load_elf_from_nfs2()` membaca balik, memverifikasi AEAD + header ELF64 `EM_AARCH64` + W^X,
    dan mengekstrak tepat 6 instruksi `indie_app.elf` & 7 instruksi `rogue_elf.elf`!
 3. Membalik 1 bit di disk pada `indie_app.elf` langsung ditolak `IntegrityTamperDetected`, dan
    mengubah flag segmen jadi `PF_W | PF_X` langsung ditolak `WxSegmentForbidden`!

 NOTE: Di QEMU ARM64 nyata, ketik `elf-exec` (eksekusi ELF64 dari disk!) dan `demo-preempt`
       (2 infinite-loop EL0 dipotong paksa & ditukar 4x oleh GICv2 100Hz Timer IRQ!).
 FUTURE FIX: Lanjut ke Stage-25 (`VirtIO-Net` + AI Network Firewall anti-spyware/C2)!
                "ELF64 dari disk + Preemptive EL0 nyata!"
                                                    - 21/11/2026: RozukenZ
 */

use nitrogen_kernel::arch;
use nitrogen_kernel::arch::timer::read_hardware_counter;
use nitrogen_kernel::boot::BootInfo;
use nitrogen_kernel::drivers::mobile::MobileSocProfile;
use nitrogen_kernel::drivers::virtio_blk::{BlkError, SECTOR_SIZE};
use nitrogen_kernel::loader::elf_disk::{
    build_aarch64_elf64_binary, extract_verified_aarch64_code, load_elf_from_nfs2,
    store_demo_elfs_to_nfs2, ElfDiskError, EL0_SLOT_A_ENTRY, INDIE_ELF_MACHINE_CODE,
    ROGUE_ELF_MACHINE_CODE,
};
use nitrogen_kernel::loader::{ElfError, ELF64_HEADER_SIZE, PF_R, PF_W, PF_X};
use nitrogen_kernel::shell::{dispatch_command, ShellAction};
use nitrogen_kernel::vfs::nitrogenfs::BlockBackend;
use nitrogen_kernel::vfs::nitrogenfs_v2::{NfsDirId, NitrogenFsV2};

struct BigRamDisk {
    sectors: Vec<[u8; SECTOR_SIZE]>,
}

impl BigRamDisk {
    fn new(count: usize) -> Self {
        Self {
            sectors: vec![[0u8; SECTOR_SIZE]; count],
        }
    }
}

impl BlockBackend for BigRamDisk {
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
fn elf64_apps_store_verify_load_from_nfs2_and_reject_tamper_or_rwx() {
    let mut disk = BigRamDisk::new(320);
    let mut nfs2 = NitrogenFsV2::new();
    assert_eq!(nfs2.mount_or_format(&mut disk), Ok(false));

    let (len_indie, len_rogue) = store_demo_elfs_to_nfs2(&mut nfs2, &mut disk).unwrap();
    assert_eq!(len_indie, 120 + INDIE_ELF_MACHINE_CODE.len() * 4);
    assert_eq!(len_rogue, 120 + ROGUE_ELF_MACHINE_CODE.len() * 4);
    assert_eq!(nfs2.count_in_dir(NfsDirId::Downloads), 2);

    // 1. Load clean `indie_app.elf` from AEAD NitrogenFS v2 & verify exact instructions!
    let mut words = [0u32; 16];
    let (entry_i, count_i) = load_elf_from_nfs2(&nfs2, &mut disk, "indie_app.elf", &mut words).unwrap();
    assert_eq!(entry_i, EL0_SLOT_A_ENTRY);
    assert_eq!(count_i, INDIE_ELF_MACHINE_CODE.len());
    assert_eq!(&words[..count_i], &INDIE_ELF_MACHINE_CODE);

    // 2. Load `rogue_elf.elf` freely (default-allow sideload!) -> verified W^X ELF, runtime AI Guard catches it!
    let (entry_r, count_r) = load_elf_from_nfs2(&nfs2, &mut disk, "rogue_elf.elf", &mut words).unwrap();
    assert_eq!(entry_r, EL0_SLOT_A_ENTRY);
    assert_eq!(count_r, ROGUE_ELF_MACHINE_CODE.len());
    assert_eq!(&words[..count_r], &ROGUE_ELF_MACHINE_CODE);

    // 3. Flip 1 bit on disk in `indie_app.elf` -> AEAD catches binary tampering before execution!
    let inode = nfs2.find_inode(NfsDirId::Downloads, "indie_app.elf").unwrap();
    disk.sectors[inode.live_start_sector as usize][5] ^= 0x01;
    assert_eq!(
        load_elf_from_nfs2(&nfs2, &mut disk, "indie_app.elf", &mut words),
        Err(ElfDiskError::Disk(BlkError::IntegrityTamperDetected))
    );

    // 4. Forged RWX (`PF_R | PF_W | PF_X`) ELF64 segment MUST be rejected by W^X loader!
    let mut rwx_elf = [0u8; 256];
    let n = build_aarch64_elf64_binary(EL0_SLOT_A_ENTRY, &INDIE_ELF_MACHINE_CODE, &mut rwx_elf).unwrap();
    let ph_flags_off = ELF64_HEADER_SIZE + 4;
    rwx_elf[ph_flags_off..ph_flags_off + 4].copy_from_slice(&(PF_R | PF_W | PF_X).to_le_bytes());
    assert_eq!(
        extract_verified_aarch64_code(&rwx_elf[..n], &mut words),
        Err(ElfError::WxSegmentForbidden)
    );
}

#[test]
fn stage24_elf_exec_and_preemptive_shell_commands_dispatch_cleanly() {
    assert_eq!(arch::run_el0_preemptive_demo(), None);
    assert_eq!(arch::exec_el0_elf_words(501, EL0_SLOT_A_ENTRY, &INDIE_ELF_MACHINE_CODE), None);

    let boot_info = BootInfo::mobile_arm64(0x4000_0000, MobileSocProfile::Arm64MobileVirt);
    let boot_cnt = read_hardware_counter();
    assert_eq!(dispatch_command("elf-exec", &boot_info, boot_cnt), ShellAction::Continue);
    assert_eq!(dispatch_command("demo-preempt", &boot_info, boot_cnt), ShellAction::Continue);
}
