//! Stage-23 integration tests verifying:
//! 1. Multi-Block Extent-Based `NitrogenFS` v2 (files > 512B up to 3,968B, real on-disk iOS
//!    directories, per-block 128-bit AEAD tamper detection, WAL crash recovery & multi-block CoW rollback),
//! 2. Per-PID ARM64 4 KiB `TTBR0_EL1` + ASID Address Space Isolation (`AsidAddressSpaceTable`),
//!    strict W^X rejection, EL1 kernel memory shield, and inter-process physical frame disjointness!

/*
 Test suite Stage-23 menguji dua loncatan besar lapisan inti OS NitrogenOS:
 1. `NitrogenFS` v2 (`vfs::nitrogenfs_v2`):
    - Menyimpan file 2.500 byte (6 sektor AEAD 128-bit!) di direktori nyata `/OnMyNitrogen/Documents`.
    - Membalik 1 bit pada blok ke-4 di disk -> `read_file()` menolak dengan `IntegrityTamperDetected`,
      lalu `rollback_user_files()` memulihkan seluruh 6 blok 100% utuh!
    - Mensimulasikan mati listrik (WAL Journal `in_progress = 1`) -> `mount_or_format()` otomatis
      menjalankan *crash recovery* dari snapshot!
 2. `AsidAddressSpaceTable` (`mm::asid_space`):
    - Membentuk `TTBR0_EL1 = (ASID << 48) | root_phys` berbeda untuk PID 101 vs PID 102.
    - Menegakkan W^X (`WxViolation`), perisai Kernel EL1 (`KernelMemoryForbidden`), dan larangan
      tumpang tindih frame fisik antar aplikasi (`PhysicalFrameConflict`).

 NOTE: Di QEMU ARM64, ketik `fs2-demo`, `fs2-ls`, & `asid-demo` di `NitrogenSH` untuk uji live!
 FUTURE FIX: Muat biner ELF64 sideload langsung dari `NitrogenFS` v2 ke `TTBR0_EL1` per-PID di Stage-24!
                "Multi-blok AEAD + isolasi TTBR0/ASID per-PID!"
                                                    - 21/11/2026: RozukenZ
 */

use nitrogen_kernel::arch::timer::read_hardware_counter;
use nitrogen_kernel::boot::BootInfo;
use nitrogen_kernel::drivers::mobile::MobileSocProfile;
use nitrogen_kernel::drivers::virtio_blk::{BlkError, SECTOR_SIZE};
use nitrogen_kernel::mm::asid_space::{
    AsidAddressSpaceTable, AsidMapError, UserPageRole, L3_AP_EL0_RO, L3_AP_EL0_RW, L3_PXN, L3_UXN,
};
use nitrogen_kernel::pkg::PackageId;
use nitrogen_kernel::security::policy::ProcessId;
use nitrogen_kernel::shell::{dispatch_command, ShellAction};
use nitrogen_kernel::vfs::nitrogenfs::BlockBackend;
use nitrogen_kernel::vfs::nitrogenfs_v2::{
    NfsDirId, NitrogenFsV2, NFS2_JOURNAL_MAGIC, NFS2_JOURNAL_SECTOR,
};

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
fn nitrogenfs_v2_multi_block_aead_tamper_detection_and_wal_crash_recovery() {
    let mut disk = BigRamDisk::new(320);
    let mut nfs2 = NitrogenFsV2::new();
    assert_eq!(nfs2.mount_or_format(&mut disk), Ok(false));

    // Create a 2,500-byte multi-sector user document (6 AEAD sectors!) in `/OnMyNitrogen/Documents`
    let mut doc = [0u8; 2500];
    for (i, b) in doc.iter_mut().enumerate() {
        *b = ((i * 37 + 11) & 0xFF) as u8;
    }
    let blocks = nfs2
        .create_file(&mut disk, NfsDirId::Documents, "proposal_2026.pdf", None, &doc)
        .unwrap();
    assert_eq!(blocks, 6, "2500 bytes at 496B AEAD payload/sector must span 6 sectors");

    // Also store an app-private cache in `/OnMyNitrogen/Containers` (distinct directory!)
    nfs2.create_file(
        &mut disk,
        NfsDirId::AppContainers,
        "cam_index.dat",
        Some(PackageId(1)),
        b"OWN_CONTAINER_CACHE",
    )
    .unwrap();
    assert_eq!(nfs2.count_in_dir(NfsDirId::Documents), 1);
    assert_eq!(nfs2.count_in_dir(NfsDirId::AppContainers), 1);

    // Verify full 2,500-byte read round-trips cleanly across all 6 blocks
    let mut out = [0u8; 2500];
    assert_eq!(
        nfs2.read_file(&mut disk, NfsDirId::Documents, "proposal_2026.pdf", &mut out),
        Ok(2500)
    );
    assert_eq!(out, doc);

    // Tamper 1 SINGLE BIT in block #4 (offset +3) of the 6-sector file!
    let inode = nfs2.find_inode(NfsDirId::Documents, "proposal_2026.pdf").unwrap();
    let block4_sec = (inode.live_start_sector + 3) as usize;
    disk.sectors[block4_sec][19] ^= 0x02;

    assert_eq!(
        nfs2.read_file(&mut disk, NfsDirId::Documents, "proposal_2026.pdf", &mut out),
        Err(BlkError::IntegrityTamperDetected),
        "1-bit tamper on block #4 MUST be caught by per-block AEAD!"
    );

    // Multi-block CoW rollback restores all 6 sectors intact!
    assert_eq!(nfs2.rollback_user_files(&mut disk), Ok(1));
    assert_eq!(
        nfs2.read_file(&mut disk, NfsDirId::Documents, "proposal_2026.pdf", &mut out),
        Ok(2500)
    );
    assert_eq!(out, doc);

    // Simulate power loss mid-write: corrupt live block #1 & leave WAL journal `in_progress = 1`
    disk.sectors[inode.live_start_sector as usize][0] ^= 0xFF;
    let mut jsec = [0u8; SECTOR_SIZE];
    jsec[0..4].copy_from_slice(&NFS2_JOURNAL_MAGIC);
    jsec[4] = 1; // interrupted transaction!
    jsec[5] = 0; // slot 0
    disk.write_sector(NFS2_JOURNAL_SECTOR, &jsec).unwrap();

    // Fresh mount after reboot MUST automatically recover via WAL Journal + CoW snapshot!
    let mut remounted = NitrogenFsV2::new();
    assert_eq!(remounted.mount_or_format(&mut disk), Ok(true));
    assert_eq!(remounted.journal_recovery_count(), 1);
    assert_eq!(
        remounted.read_file(&mut disk, NfsDirId::Documents, "proposal_2026.pdf", &mut out),
        Ok(2500)
    );
    assert_eq!(out, doc);
}

#[test]
fn per_pid_arm64_ttbr0_asid_enforces_wx_kernel_shield_and_physical_disjointness() {
    let mut tbl = AsidAddressSpaceTable::new();
    let pid_a = ProcessId(101);
    let pid_b = ProcessId(102);

    /*
     KODE LAMA STAGE-23..88 (8 MiB Kernel Window -> User Pool di 0x4100_0000..0x4120_0000 — DIKOMEN BUAT BELAJAR!):
     // let (asid_a, ttbr0_a) = tbl.create_space(pid_a, 0x4100_0000).unwrap();
     // let (asid_b, ttbr0_b) = tbl.create_space(pid_b, 0x4100_4000).unwrap();
     // 0x4110_0000..0x4120_0000 kini berada di dalam 32 MiB Kernel EL1 Window (`0x4000_0000..0x41FF_FFFF`)!
     STAGE-89 UPGRADE: Relokasi frame fisik user ke pool EL0 baru (`0x4B40_0000` & `0x4B60_0000+`)!
     */
    let (asid_a, ttbr0_a) = tbl.create_space(pid_a, 0x4B40_0000).unwrap();
    let (asid_b, ttbr0_b) = tbl.create_space(pid_b, 0x4B40_4000).unwrap();
    assert_ne!(asid_a, asid_b);
    assert_eq!(ttbr0_a >> 48, u64::from(asid_a));
    assert_eq!(ttbr0_b >> 48, u64::from(asid_b));

    let code_desc = tbl
        .map_user_page(pid_a, 0x0040_0000, 0x4B60_0000, UserPageRole::UserCode, false, true)
        .unwrap();
    assert_ne!(code_desc & L3_PXN, 0, "kernel must NEVER execute user code (PXN=1)");
    assert_eq!(code_desc & L3_UXN, 0, "user code page must be executable at EL0");
    assert_eq!(code_desc & L3_AP_EL0_RO, L3_AP_EL0_RO);

    let data_desc = tbl
        .map_user_page(pid_a, 0x0060_0000, 0x4B60_1000, UserPageRole::UserData, true, false)
        .unwrap();
    assert_ne!(data_desc & L3_UXN, 0, "user data page must be non-executable (UXN=1)");
    assert_eq!(data_desc & L3_AP_EL0_RW, L3_AP_EL0_RW);

    // Same VA (`0x0040_0000`) in Process B maps to a completely distinct physical frame!
    tbl.map_user_page(pid_b, 0x0040_0000, 0x4B70_0000, UserPageRole::UserCode, false, true)
        .unwrap();

    // Strict security invariants
    assert_eq!(
        tbl.map_user_page(pid_a, 0x0050_0000, 0x4B60_2000, UserPageRole::UserCode, true, true),
        Err(AsidMapError::WxViolation)
    );
    assert_eq!(
        tbl.map_user_page(pid_a, 0x0070_0000, 0x4008_0000, UserPageRole::UserData, true, false),
        Err(AsidMapError::KernelMemoryForbidden)
    );
    assert_eq!(
        tbl.map_user_page(pid_b, 0x0060_0000, 0x4B60_1000, UserPageRole::UserData, true, false),
        Err(AsidMapError::PhysicalFrameConflict)
    );

    let sp_a = tbl.get_space(pid_a).unwrap();
    let sp_b = tbl.get_space(pid_b).unwrap();
    assert!(sp_a.is_disjoint_from(sp_b));
    assert_eq!(sp_a.translate(0x0040_0010).map(|(pa, _)| pa), Some(0x4B60_0010));
    assert_eq!(sp_b.translate(0x0040_0010).map(|(pa, _)| pa), Some(0x4B70_0010));

    assert_eq!(tbl.destroy_space(pid_a), 2);
    assert_eq!(tbl.destroy_space(pid_b), 1);
    assert_eq!(tbl.active_space_count(), 0);

    let boot_info = BootInfo::mobile_arm64(0x4000_0000, MobileSocProfile::Arm64MobileVirt);
    let boot_cnt = read_hardware_counter();
    assert_eq!(dispatch_command("fs2-demo", &boot_info, boot_cnt), ShellAction::Continue);
    assert_eq!(dispatch_command("fs2-ls", &boot_info, boot_cnt), ShellAction::Continue);
    assert_eq!(dispatch_command("asid-demo", &boot_info, boot_cnt), ShellAction::Continue);
}
