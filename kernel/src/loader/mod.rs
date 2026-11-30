//! Stage-5 ELF64 binary parser & sandbox loader with strict W^X segment enforcement.

pub mod app_dynamic;
pub mod dyn_linker;
pub mod el0_host;
pub mod elf_disk;

use crate::boot::BootArch;
use crate::mm::frame_allocator::BitmapFrameAllocator;
use crate::mm::paging::VirtAddr;
use crate::mm::PAGE_SIZE;
use crate::sandbox::{AppSandbox, SandboxError, KERNEL_HIGHER_HALF_START};

/*
 Intinya modul di bawah ini adalah pintu gerbang buat memuat aplikasi/biner ELF64 beneran ke
 dalam `AppSandbox`. Sebelum satu byte pun dipetakan ke RAM, parser ngecek magic `\x7fELF`,
 kecocokan arsitektur CPU (x86_64 vs ARM64), batas offset file biar gak buffer-overread, DAN
 langsung menolak segmen `PT_LOAD` yang nakal minta izin RWX (`PF_W | PF_X`) sekaligus!

 NOTE: Saat ini baru memetakan halaman Code/Data dari segmen `PT_LOAD` ke `AppSandbox` dan
       memvalidasi header ELF64; penyalinan byte langsung ke memori fisik halaman yang dipetakan
       butuh direct physical map (HHDM) di Stage-6.
 FUTURE FIX: Tambah dukungan relokasi PIE (`ET_DYN` + `R_X86_64_RELATIVE` / `R_AARCH64_RELATIVE`)
             serta penyalinan segmen `.text`/`.data` + zero-fill `.bss` ke frame hasil mapping.
                "Anti kode nyasar"
                                                    - 20/11/2026: RozukenZ
 */

pub const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];
pub const ELF_CLASS_64: u8 = 2;
pub const ELF_DATA_LITTLE_ENDIAN: u8 = 1;
pub const ELF_VERSION_CURRENT: u8 = 1;

pub const ET_EXEC: u16 = 2;
pub const ET_DYN: u16 = 3;

pub const EM_X86_64: u16 = 0x003E;
pub const EM_AARCH64: u16 = 0x00B7;

pub const PT_LOAD: u32 = 1;
pub const PF_X: u32 = 1 << 0;
pub const PF_W: u32 = 1 << 1;
pub const PF_R: u32 = 1 << 2;

pub const ELF64_HEADER_SIZE: usize = 64;
pub const ELF64_PHDR_SIZE: usize = 56;

/// Errors returned when validating or loading an ELF64 executable into a sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElfError {
    TruncatedHeader,
    InvalidMagic,
    UnsupportedClassOrEndian,
    UnsupportedExecutableType(u16),
    ArchitectureMismatch { expected: BootArch, found_machine: u16 },
    InvalidProgramHeaderTable,
    InvalidEntryPoint(u64),
    SegmentOutOfBounds,
    WxSegmentForbidden,
    SandboxLoadFailed(SandboxError),
}

/// Validated metadata summary produced after loading an ELF64 image into an [`AppSandbox`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoadedElfImage {
    pub entry_point: VirtAddr,
    pub arch: BootArch,
    pub loadable_segments: usize,
    pub code_pages_mapped: usize,
    pub data_pages_mapped: usize,
}

/// Parses an ELF64 binary image and maps its validated `PT_LOAD` segments into `sandbox`.
pub fn load_elf64_into_sandbox(
    binary: &[u8],
    expected_arch: BootArch,
    sandbox: &mut AppSandbox,
    allocator: &mut BitmapFrameAllocator,
) -> Result<LoadedElfImage, ElfError> {
    if binary.len() < ELF64_HEADER_SIZE {
        return Err(ElfError::TruncatedHeader);
    }
    if binary[0..4] != ELF_MAGIC {
        return Err(ElfError::InvalidMagic);
    }
    if binary[4] != ELF_CLASS_64
        || binary[5] != ELF_DATA_LITTLE_ENDIAN
        || binary[6] != ELF_VERSION_CURRENT
    {
        return Err(ElfError::UnsupportedClassOrEndian);
    }

    let e_type = read_u16_le(binary, 16)?;
    if e_type != ET_EXEC && e_type != ET_DYN {
        return Err(ElfError::UnsupportedExecutableType(e_type));
    }

    let e_machine = read_u16_le(binary, 18)?;
    let arch_ok = matches!(
        (expected_arch, e_machine),
        (BootArch::X86_64, EM_X86_64) | (BootArch::AArch64, EM_AARCH64)
    );
    if !arch_ok {
        return Err(ElfError::ArchitectureMismatch {
            expected: expected_arch,
            found_machine: e_machine,
        });
    }

    let entry_raw = read_u64_le(binary, 24)?;
    let entry_point = VirtAddr::new(entry_raw);
    if entry_raw == 0 || !entry_point.is_canonical() || entry_raw >= KERNEL_HIGHER_HALF_START {
        return Err(ElfError::InvalidEntryPoint(entry_raw));
    }

    let e_phoff = read_u64_le(binary, 32)? as usize;
    let e_phentsize = read_u16_le(binary, 54)? as usize;
    let e_phnum = read_u16_le(binary, 56)? as usize;

    if e_phentsize != ELF64_PHDR_SIZE || e_phnum == 0 {
        return Err(ElfError::InvalidProgramHeaderTable);
    }
    let ph_table_bytes = e_phentsize
        .checked_mul(e_phnum)
        .ok_or(ElfError::InvalidProgramHeaderTable)?;
    let ph_table_end = e_phoff
        .checked_add(ph_table_bytes)
        .ok_or(ElfError::InvalidProgramHeaderTable)?;
    if ph_table_end > binary.len() {
        return Err(ElfError::InvalidProgramHeaderTable);
    }

    let mut loadable_segments = 0usize;
    let mut code_pages_mapped = 0usize;
    let mut data_pages_mapped = 0usize;

    for idx in 0..e_phnum {
        let off = e_phoff + idx * e_phentsize;
        let p_type = read_u32_le(binary, off)?;
        if p_type != PT_LOAD {
            continue;
        }

        let p_flags = read_u32_le(binary, off + 4)?;
        let p_offset = read_u64_le(binary, off + 8)?;
        let p_vaddr = read_u64_le(binary, off + 16)?;
        let p_filesz = read_u64_le(binary, off + 32)?;
        let p_memsz = read_u64_le(binary, off + 40)?;

        /*
         CONTOH LOADER POLOS TANPA CEK W^X & BOUNDS (DIKOMEN BUAT BELAJAR):
         // let pages = (p_memsz + PAGE_SIZE - 1) / PAGE_SIZE;
         // // Langsung terima p_flags mentah-mentah (termasuk PF_W | PF_X)!
         //
         // KENAPA INI JADI LUBANG KEAMANAN BESAR:
         // 1. Malware / crack sering mengemas payload self-modifying dalam segmen RWX (`PF_W | PF_X`).
         //    Kalau loader meloloskannya, proteksi W^X di `mm::paging` bisa jebol di pintu masuk!
         // 2. Tanpa cek `p_filesz <= p_memsz` dan `p_offset + p_filesz <= binary.len()`, header ELF
         //    palsu bisa memicu panic out-of-bounds di kernel saat membaca file biner.
         */
        if p_filesz > p_memsz {
            return Err(ElfError::SegmentOutOfBounds);
        }
        let seg_end = p_offset
            .checked_add(p_filesz)
            .ok_or(ElfError::SegmentOutOfBounds)?;
        if seg_end > binary.len() as u64 {
            return Err(ElfError::SegmentOutOfBounds);
        }
        if p_vaddr >= KERNEL_HIGHER_HALF_START {
            return Err(ElfError::SegmentOutOfBounds);
        }

        let is_writable = (p_flags & PF_W) != 0;
        let is_executable = (p_flags & PF_X) != 0;
        if is_writable && is_executable {
            return Err(ElfError::WxSegmentForbidden);
        }

        let page_count = if p_memsz == 0 {
            0
        } else {
            p_memsz.saturating_add(PAGE_SIZE - 1) / PAGE_SIZE
        };

        for _ in 0..page_count {
            if is_executable {
                sandbox
                    .map_code_page(code_pages_mapped as u64, allocator)
                    .map_err(ElfError::SandboxLoadFailed)?;
                code_pages_mapped += 1;
            } else {
                sandbox
                    .map_data_page(data_pages_mapped as u64, allocator)
                    .map_err(ElfError::SandboxLoadFailed)?;
                data_pages_mapped += 1;
            }
        }
        loadable_segments += 1;
    }

    Ok(LoadedElfImage {
        entry_point,
        arch: expected_arch,
        loadable_segments,
        code_pages_mapped,
        data_pages_mapped,
    })
}

/*
 Nah, fungsi tambahan Stage-6 di bawah ini yang beneran menyalin isi byte segmen ELF64 (`p_filesz`)
 ke buffer RAM tujuan SEKALIGUS meng-nol-kan sisa `.bss` (`p_memsz - p_filesz`)!

 NOTE: Memakai buffer tujuan `&mut [u8]` sehingga aman diuji di host maupun diarahkan ke irisan
       memori fisik HHDM di bare-metal.
 FUTURE FIX: Panggil otomatis dari `load_elf64_into_sandbox()` begitu HHDM fisik aktif di QEMU.
                "Zero-bss biar gak bocor!"
                                                    - 20/11/2026: RozukenZ
 */

/// Copies the first matching `PT_LOAD` segment matching `want_executable` into `dest_buf`
/// and strictly zero-fills the trailing `.bss` bytes (`p_memsz - p_filesz`).
pub fn materialize_elf64_segment(
    binary: &[u8],
    want_executable: bool,
    dest_buf: &mut [u8],
) -> Result<(usize, usize), ElfError> {
    if binary.len() < ELF64_HEADER_SIZE || binary[0..4] != ELF_MAGIC {
        return Err(ElfError::InvalidMagic);
    }
    let e_phoff = read_u64_le(binary, 32)? as usize;
    let e_phentsize = read_u16_le(binary, 54)? as usize;
    let e_phnum = read_u16_le(binary, 56)? as usize;
    if e_phentsize != ELF64_PHDR_SIZE || e_phnum == 0 {
        return Err(ElfError::InvalidProgramHeaderTable);
    }

    for idx in 0..e_phnum {
        let off = e_phoff + idx * e_phentsize;
        let p_type = read_u32_le(binary, off)?;
        if p_type != PT_LOAD {
            continue;
        }
        let p_flags = read_u32_le(binary, off + 4)?;
        let is_writable = (p_flags & PF_W) != 0;
        let is_executable = (p_flags & PF_X) != 0;
        if is_writable && is_executable {
            return Err(ElfError::WxSegmentForbidden);
        }
        if is_executable != want_executable {
            continue;
        }

        let p_offset = read_u64_le(binary, off + 8)? as usize;
        let p_filesz = read_u64_le(binary, off + 32)? as usize;
        let p_memsz = read_u64_le(binary, off + 40)? as usize;

        if p_filesz > p_memsz || p_memsz > dest_buf.len() {
            return Err(ElfError::SegmentOutOfBounds);
        }
        let src_end = p_offset
            .checked_add(p_filesz)
            .ok_or(ElfError::SegmentOutOfBounds)?;
        let src = binary
            .get(p_offset..src_end)
            .ok_or(ElfError::SegmentOutOfBounds)?;

        dest_buf[..p_filesz].copy_from_slice(src);
        /*
         CONTOH LUPA ZERO-FILL `.bss` (DIKOMEN BUAT BELAJAR):
         // // return Ok((p_filesz, 0)); // <-- BAHAYA!
         //
         // KENAPA INI BIKIN BUG & KEBOCORAN DATA ANTAR APLIKASI:
         // Variabel statis tak terinisialisasi (`.bss`) di Rust/C diasumsikan bernilai 0!
         // Jika byte `p_filesz..p_memsz` tidak di-nol-kan, aplikasi baru bisa membaca sisa RAM
         // (misal token atau password) bekas aplikasi lain yang baru ditutup!
         */
        for byte in &mut dest_buf[p_filesz..p_memsz] {
            *byte = 0;
        }
        return Ok((p_filesz, p_memsz - p_filesz));
    }

    Err(ElfError::SegmentOutOfBounds)
}

fn read_u16_le(buf: &[u8], offset: usize) -> Result<u16, ElfError> {
    let end = offset.checked_add(2).ok_or(ElfError::TruncatedHeader)?;
    let slice = buf.get(offset..end).ok_or(ElfError::TruncatedHeader)?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(buf: &[u8], offset: usize) -> Result<u32, ElfError> {
    let end = offset.checked_add(4).ok_or(ElfError::TruncatedHeader)?;
    let slice = buf.get(offset..end).ok_or(ElfError::TruncatedHeader)?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64_le(buf: &[u8], offset: usize) -> Result<u64, ElfError> {
    let end = offset.checked_add(8).ok_or(ElfError::TruncatedHeader)?;
    let slice = buf.get(offset..end).ok_or(ElfError::TruncatedHeader)?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}
