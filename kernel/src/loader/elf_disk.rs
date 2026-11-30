//! Stage-24 Persistent ELF64 Userspace App Storage & W^X Disk Loader over `NitrogenFS` v2!

use crate::boot::BootArch;
use crate::drivers::virtio_blk::BlkError;
use crate::loader::{
    ElfError, ELF64_HEADER_SIZE, ELF64_PHDR_SIZE, ELF_CLASS_64, ELF_DATA_LITTLE_ENDIAN, ELF_MAGIC,
    ELF_VERSION_CURRENT, EM_AARCH64, ET_EXEC, PF_R, PF_W, PF_X, PT_LOAD,
};
use crate::vfs::nitrogenfs::BlockBackend;
use crate::vfs::nitrogenfs_v2::{NfsDirId, NitrogenFsV2, NFS2_MAX_FILE_BYTES};

/*
 Stage-24 menandai titik balik NitrogenOS dari "kernel dengan array opcode statis" menjadi
 OS sejati yang **menyimpan, membaca, memverifikasi W^X, & mengeksekusi biner ELF64 ARM64 asli
 langsung dari disk `NitrogenFS` v2 (`VirtIO-Blk`)**!
 - `indie_app.elf`: biner sideload bersih (`PF_R | PF_X`, masuk ke `/OnMyNitrogen/Downloads`
   tersegel AEAD 128-bit!), dibaca dari disk, diparse header ELF64-nya, lalu dijalankan nyata di EL0!
 - `rogue_elf.elf`: biner crack sideload (`PF_R | PF_X`) yang bebas dipasang & dimuat dari disk,
   lalu begitu mengeksekusi `svc #0` ransomware langsung dilumpuhkan AI Security Guard!

 NOTE: Seluruh proses parse & ekstraksi berjalan `#![no_std]` tanpa heap memakai buffer stack.
 FUTURE FIX: Tambah dukungan dynamic linking / `.data` + `.bss` multi-segmen untuk APK ELF penuh!
                "Aplikasi ELF64 nyata dari disk jalan langsung di EL0!"
                                                    - 21/11/2026: RozukenZ
 */

/*
 KODE LAMA STAGE-24..60 (DIKOMEN BUAT BELAJAR — JANGAN DIHAPUS!):
 // pub const EL0_SLOT_A_ENTRY: u64 = 0x4040_0000;
 // pub const EL0_SLOT_B_ENTRY: u64 = 0x4060_0000;
 KODE LAMA STAGE-61..88 (8 MiB Kernel Window — DIKOMEN BUAT BELAJAR!):
 // pub const EL0_SLOT_A_ENTRY: u64 = 0x4080_0000;
 // pub const EL0_SLOT_B_ENTRY: u64 = 0x40A0_0000;
 // KENAPA DIRELOKASI DI STAGE-89:
 // Kernel EL1 RAM diperluas 4x menjadi 32 MiB (`0x4000_0000..0x41FF_FFFF`, +26.9 MiB free headroom!),
 // sehingga Dual Strict-W^X L3 EL0 Hardware Sandbox dipindah ke L2[88..89] (`0x4B00_0000` & `0x4B20_0000`)!
 */
pub const EL0_SLOT_A_ENTRY: u64 = 0x4B00_0000;
pub const EL0_SLOT_B_ENTRY: u64 = 0x4B20_0000;

/// Clean sideloaded ARM64 userspace ELF64 machine code: `SYS_USER_HEARTBEAT(0xE1)` -> `SYS_USER_EXIT(0)`.
pub const INDIE_ELF_MACHINE_CODE: [u32; 6] = [
    0xD280_0028, // mov x8, #1    (SYS_USER_HEARTBEAT)
    0xD280_1C20, // mov x0, #0xE1 (Disk ELF64 Indie App heartbeat!)
    0xD400_0001, // svc #0
    0xD280_0BA8, // mov x8, #93   (SYS_USER_EXIT)
    0xD280_0000, // mov x0, #0
    0xD400_0001, // svc #0
];

/// Cracked sideloaded ARM64 ELF64 carrying a real ransomware burst syscall (`75 files, 96% entropy`).
pub const ROGUE_ELF_MACHINE_CODE: [u32; 7] = [
    0xD280_0808, // mov x8, #64   (SYS_VFS_WRITE_BURST)
    0xD280_0960, // mov x0, #75
    0xD280_0C01, // mov x1, #96
    0xD400_0001, // svc #0 -> Caught LIVE by AI Security Guard!
    0xD280_0BA8, // mov x8, #93
    0xD280_0020, // mov x0, #1
    0xD400_0001, // svc #0
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElfDiskError {
    Disk(BlkError),
    Elf(ElfError),
    CodeBufferTooSmall,
}

/// Builds a standards-compliant 64-bit ARM64 ELF64 `ET_EXEC` binary (`PF_R | PF_X`, strict W^X).
pub fn build_aarch64_elf64_binary(
    entry_va: u64,
    instructions: &[u32],
    out: &mut [u8],
) -> Option<usize> {
    let code_offset = ELF64_HEADER_SIZE + ELF64_PHDR_SIZE; // 120 bytes (8-byte aligned)
    let code_bytes = instructions.len() * 4;
    let total_size = code_offset + code_bytes;
    if total_size > out.len() || total_size > NFS2_MAX_FILE_BYTES {
        return None;
    }

    out[..total_size].fill(0);
    // ELF64 Header (64 bytes)
    out[0..4].copy_from_slice(&ELF_MAGIC);
    out[4] = ELF_CLASS_64;
    out[5] = ELF_DATA_LITTLE_ENDIAN;
    out[6] = ELF_VERSION_CURRENT;
    out[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
    out[18..20].copy_from_slice(&EM_AARCH64.to_le_bytes());
    out[24..32].copy_from_slice(&entry_va.to_le_bytes());
    out[32..40].copy_from_slice(&(ELF64_HEADER_SIZE as u64).to_le_bytes()); // e_phoff
    out[54..56].copy_from_slice(&(ELF64_PHDR_SIZE as u16).to_le_bytes()); // e_phentsize
    out[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum = 1

    // Program Header #0: PT_LOAD (PF_R | PF_X — strictly W^X!)
    let ph = ELF64_HEADER_SIZE;
    out[ph..ph + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
    out[ph + 4..ph + 8].copy_from_slice(&(PF_R | PF_X).to_le_bytes());
    out[ph + 8..ph + 16].copy_from_slice(&(code_offset as u64).to_le_bytes()); // p_offset
    out[ph + 16..ph + 24].copy_from_slice(&entry_va.to_le_bytes()); // p_vaddr
    out[ph + 24..ph + 32].copy_from_slice(&entry_va.to_le_bytes()); // p_paddr
    out[ph + 32..ph + 40].copy_from_slice(&(code_bytes as u64).to_le_bytes()); // p_filesz
    out[ph + 40..ph + 48].copy_from_slice(&(code_bytes as u64).to_le_bytes()); // p_memsz
    out[ph + 48..ph + 56].copy_from_slice(&4096u64.to_le_bytes()); // p_align

    // Write raw little-endian AArch64 machine code instructions
    for (i, &word) in instructions.iter().enumerate() {
        let off = code_offset + i * 4;
        out[off..off + 4].copy_from_slice(&word.to_le_bytes());
    }
    Some(total_size)
}

/// Parses & strictly verifies an ARM64 ELF64 binary (enforcing `EM_AARCH64` & W^X!), extracting
/// `(entry_va, instruction_count)` into `out_words`.
pub fn extract_verified_aarch64_code(
    elf: &[u8],
    out_words: &mut [u32],
) -> Result<(u64, usize), ElfError> {
    if elf.len() < ELF64_HEADER_SIZE {
        return Err(ElfError::TruncatedHeader);
    }
    if elf[0..4] != ELF_MAGIC {
        return Err(ElfError::InvalidMagic);
    }
    if elf[4] != ELF_CLASS_64 || elf[5] != ELF_DATA_LITTLE_ENDIAN {
        return Err(ElfError::UnsupportedClassOrEndian);
    }
    let e_type = u16::from_le_bytes([elf[16], elf[17]]);
    if e_type != ET_EXEC {
        return Err(ElfError::UnsupportedExecutableType(e_type));
    }
    let machine = u16::from_le_bytes([elf[18], elf[19]]);
    if machine != EM_AARCH64 {
        return Err(ElfError::ArchitectureMismatch {
            expected: BootArch::AArch64,
            found_machine: machine,
        });
    }
    let entry_va = u64::from_le_bytes(elf[24..32].try_into().unwrap());
    let phoff = u64::from_le_bytes(elf[32..40].try_into().unwrap()) as usize;
    let phentsize = u16::from_le_bytes([elf[54], elf[55]]) as usize;
    let phnum = u16::from_le_bytes([elf[56], elf[57]]) as usize;
    if phentsize < ELF64_PHDR_SIZE || phnum == 0 || phoff + phentsize * phnum > elf.len() {
        return Err(ElfError::InvalidProgramHeaderTable);
    }

    let mut extracted = 0usize;
    for idx in 0..phnum {
        let ph = phoff + idx * phentsize;
        let p_type = u32::from_le_bytes(elf[ph..ph + 4].try_into().unwrap());
        if p_type != PT_LOAD {
            continue;
        }
        let p_flags = u32::from_le_bytes(elf[ph + 4..ph + 8].try_into().unwrap());
        if (p_flags & PF_W) != 0 && (p_flags & PF_X) != 0 {
            return Err(ElfError::WxSegmentForbidden);
        }
        let p_offset = u64::from_le_bytes(elf[ph + 8..ph + 16].try_into().unwrap()) as usize;
        let p_filesz = u64::from_le_bytes(elf[ph + 32..ph + 40].try_into().unwrap()) as usize;
        if p_offset.checked_add(p_filesz).map_or(true, |end| end > elf.len()) {
            return Err(ElfError::SegmentOutOfBounds);
        }
        if (p_flags & PF_X) != 0 {
            let word_count = p_filesz / 4;
            if word_count > out_words.len() {
                return Err(ElfError::SegmentOutOfBounds);
            }
            for w in 0..word_count {
                let off = p_offset + w * 4;
                out_words[w] = u32::from_le_bytes(elf[off..off + 4].try_into().unwrap());
            }
            extracted = word_count;
        }
    }

    if extracted == 0 {
        return Err(ElfError::InvalidEntryPoint(entry_va));
    }
    Ok((entry_va, extracted))
}

/// Persists both `indie_app.elf` (clean) and `rogue_elf.elf` (ransomware test) into
/// AEAD-authenticated `NitrogenFS` v2 `/OnMyNitrogen/Downloads`!
pub fn store_demo_elfs_to_nfs2<B: BlockBackend>(
    nfs2: &mut NitrogenFsV2,
    dev: &mut B,
) -> Result<(usize, usize), BlkError> {
    let mut buf = [0u8; 512];
    let indie_len = build_aarch64_elf64_binary(EL0_SLOT_A_ENTRY, &INDIE_ELF_MACHINE_CODE, &mut buf)
        .ok_or(BlkError::SectorOutOfRange)?;
    nfs2.create_file(dev, NfsDirId::Downloads, "indie_app.elf", None, &buf[..indie_len])?;

    let rogue_len = build_aarch64_elf64_binary(EL0_SLOT_A_ENTRY, &ROGUE_ELF_MACHINE_CODE, &mut buf)
        .ok_or(BlkError::SectorOutOfRange)?;
    nfs2.create_file(dev, NfsDirId::Downloads, "rogue_elf.elf", None, &buf[..rogue_len])?;

    Ok((indie_len, rogue_len))
}

/// Reads an ELF64 executable directly from AEAD `NitrogenFS` v2 `/OnMyNitrogen/Downloads`, verifies
/// 128-bit AEAD + ELF64 W^X headers, and extracts its executable ARM64 machine code!
pub fn load_elf_from_nfs2<B: BlockBackend>(
    nfs2: &NitrogenFsV2,
    dev: &mut B,
    filename: &str,
    out_words: &mut [u32],
) -> Result<(u64, usize), ElfDiskError> {
    let mut raw = [0u8; 1024];
    let n = nfs2
        .read_file(dev, NfsDirId::Downloads, filename, &mut raw)
        .map_err(ElfDiskError::Disk)?;
    let (entry, count) = extract_verified_aarch64_code(&raw[..n], out_words).map_err(ElfDiskError::Elf)?;
    if count > out_words.len() {
        return Err(ElfDiskError::CodeBufferTooSmall);
    }
    Ok((entry, count))
}
