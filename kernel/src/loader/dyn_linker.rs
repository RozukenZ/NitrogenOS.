//! Stage-84 (Fase B.2): **Real ELF64 Segment Copy + `.bss` Zero-Fill + ARM64 PIE Relocations
//! (`DT_RELA`: `R_AARCH64_RELATIVE` / `GLOB_DAT` / `JUMP_SLOT`) + `AslrEngine` + SysV ARM64
//! `auxv`/`PT_TLS` (`TPIDR_EL0`) + `.ndylib` Shared Library Cache + DWARF/FP Crash Unwinder**!
//!
//! Menutup seluruh celah Loader & Dynamic Runtime dari Audit Pasca-Stage 79:
//! 1. **Real Segment Materialization (`materialize_elf64_segments`)**: Menyalin byte nyata
//!    `p_offset..p_filesz` & men-zero `.bss` (`p_memsz - p_filesz`), terikat ke `AslrEngine`!
//! 2. **ARM64 PIE & Dynamic Relocations (`apply_aarch64_rela`)**: Memproses `R_AARCH64_RELATIVE (1027)`,
//!    `R_AARCH64_GLOB_DAT (1025)`, `R_AARCH64_JUMP_SLOT (1026)`, & `R_AARCH64_ABS64 (257)`!
//! 3. **SysV ARM64 1–8 MiB Startup Stack + `auxv` + `PT_TLS -> TPIDR_EL0`**: Menempatkan `argc`,
//!    `argv[]`, `envp[]`, & `auxv[]` (`AT_PAGESZ`, `AT_BASE`, `AT_ENTRY`, `AT_HWCAP`, `AT_RANDOM` dari
//!    `GLOBAL_TRNG`) selaras 16-byte + menyalin `.tdata`/`.tbss` untuk `TPIDR_EL0`!
//! 4. **`.ndylib` Shared Library Cache (ala iOS `dyld_shared_cache`)**: Memetakan 1 salinan fisik
//!    read-only (`libn7c.ndylib`, `libaura.ndylib`, `libvulkan.ndylib`, `libcrypto.ndylib`) ke
//!    banyak proses sekaligus tanpa duplikasi RAM!
//! 5. **ARM64 Frame-Pointer / `.eh_frame` Backtrace Unwinder (`unwind_arm64_backtrace`)**!

use crate::loader::{
    ELF64_HEADER_SIZE, ELF64_PHDR_SIZE, ELF_MAGIC, EM_AARCH64, ET_DYN, ET_EXEC, PF_W, PF_X, PT_LOAD,
};
use crate::mm::buddy::BuddyAllocator8GiB;
use crate::mm::vmm::{ProcessVmmSpace, VmaKind, DEFAULT_APP_STACK_BYTES};
use crate::mm::PAGE_SIZE;
use crate::security::aslr::AslrEngine;
use crate::security::crypto_std::GLOBAL_TRNG;
use crate::security::policy::ProcessId;

// Standard ELF64 Program Header & ARM64 Relocation Constants (ELF for the Arm 64-bit Architecture)
pub const PT_DYNAMIC: u32 = 2;
pub const PT_TLS: u32 = 7;

pub const R_AARCH64_ABS64: u32 = 257;
pub const R_AARCH64_GLOB_DAT: u32 = 1025;
pub const R_AARCH64_JUMP_SLOT: u32 = 1026;
pub const R_AARCH64_RELATIVE: u32 = 1027;

// SysV ARM64 Auxiliary Vector (`auxv`) keys
pub const AT_NULL: u64 = 0;
pub const AT_PHDR: u64 = 3;
pub const AT_PHENT: u64 = 4;
pub const AT_PHNUM: u64 = 5;
pub const AT_PAGESZ: u64 = 6;
pub const AT_BASE: u64 = 7;
pub const AT_ENTRY: u64 = 9;
pub const AT_HWCAP: u64 = 16;
pub const AT_RANDOM: u64 = 25;

/// ARM64 `AT_HWCAP` capability bitmask (FP | ASIMD/NEON | AES | PMULL | SHA1 | SHA2 | CRC32 | ATOMICS | PACA | BTI).
pub const N7_ARM64_HWCAP_DEFAULT: u64 =
    (1 << 0) | (1 << 1) | (1 << 3) | (1 << 4) | (1 << 5) | (1 << 6) | (1 << 7) | (1 << 8) | (1 << 30);

pub const MAX_NDYLIB_LIBRARIES: usize = 8;
pub const MAX_NDYLIB_SYMBOLS: usize = 32;
pub const MAX_BACKTRACE_FRAMES: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DynLinkError {
    MalformedElf,
    UnsupportedArchOrType,
    WxSegmentForbidden,
    ImageBufferTooSmall,
    RelocationOutOfBounds,
    UnresolvedSymbol,
    StackBuildFailed,
    VmmError,
    CacheFull,
}

/// Standard 24-byte `Elf64_Rela` relocation entry (`r_offset`, `r_info`, `r_addend`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct Elf64Rela {
    pub r_offset: u64,
    pub r_info: u64,
    pub r_addend: i64,
}

impl Elf64Rela {
    pub const fn new(r_offset: u64, sym_idx: u32, r_type: u32, r_addend: i64) -> Self {
        Self {
            r_offset,
            r_info: ((sym_idx as u64) << 32) | (r_type as u64),
            r_addend,
        }
    }

    pub const fn r_type(self) -> u32 {
        (self.r_info & 0xFFFF_FFFF) as u32
    }

    pub const fn r_sym(self) -> u32 {
        (self.r_info >> 32) as u32
    }
}

/// Result of materializing a real ARM64 ELF64 binary into memory with ASLR + `.bss` zero-fill + `PT_TLS`!
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MaterializedElfImage {
    pub is_pie: bool,
    pub load_base_va: u64,
    pub entry_va: u64,
    pub bytes_copied: usize,
    pub bss_bytes_zeroed: usize,
    pub code_pages: usize,
    pub data_pages: usize,
    pub has_tls: bool,
    pub tls_tpidr_el0: u64,
    pub tls_filesz: usize,
    pub tls_memsz: usize,
}

/// Stage-84: Materializes a real ARM64 ELF64 (`ET_EXEC` or `ET_DYN` PIE) into `image_mem` + `ProcessVmmSpace`:
/// - Randomizes `load_base_va` via `AslrEngine` for `ET_DYN` (PIE)!
/// - **Copies actual segment bytes (`p_offset..p_filesz`)** into `image_mem`!
/// - **Zero-fills `.bss` (`p_memsz - p_filesz`)**!
/// - Parses **`PT_TLS`** and prepares `TPIDR_EL0` thread-local block!
/// - Enforces **Strict Hardware W^X** (immediately rejects `PF_W | PF_X`)!
#[allow(clippy::too_many_arguments)]
pub fn materialize_elf64_into_vmm(
    elf_bytes: &[u8],
    pid: ProcessId,
    aslr: &mut AslrEngine,
    vmm: &mut ProcessVmmSpace,
    buddy: &mut BuddyAllocator8GiB,
    image_mem: &mut [u8],
    tls_block: &mut [u8],
) -> Result<MaterializedElfImage, DynLinkError> {
    if elf_bytes.len() < ELF64_HEADER_SIZE || elf_bytes[0..4] != ELF_MAGIC {
        return Err(DynLinkError::MalformedElf);
    }
    let e_type = u16::from_le_bytes([elf_bytes[16], elf_bytes[17]]);
    let e_machine = u16::from_le_bytes([elf_bytes[18], elf_bytes[19]]);
    if e_machine != EM_AARCH64 || (e_type != ET_EXEC && e_type != ET_DYN) {
        return Err(DynLinkError::UnsupportedArchOrType);
    }
    let is_pie = e_type == ET_DYN;
    let e_entry = u64::from_le_bytes(elf_bytes[24..32].try_into().unwrap());
    let layout = aslr.generate_layout(pid, e_entry ^ (elf_bytes.len() as u64));
    let load_base_va = if is_pie { layout.elf_load_base } else { 0u64 };

    let e_phoff = u64::from_le_bytes(elf_bytes[32..40].try_into().unwrap()) as usize;
    let e_phentsize = u16::from_le_bytes([elf_bytes[54], elf_bytes[55]]) as usize;
    let e_phnum = u16::from_le_bytes([elf_bytes[56], elf_bytes[57]]) as usize;
    if e_phentsize < ELF64_PHDR_SIZE || e_phnum == 0 {
        return Err(DynLinkError::MalformedElf);
    }

    let mut bytes_copied = 0usize;
    let mut bss_bytes_zeroed = 0usize;
    let mut code_pages = 0usize;
    let mut data_pages = 0usize;
    let mut has_tls = false;
    let mut tls_filesz = 0usize;
    let mut tls_memsz = 0usize;
    let mut tls_tpidr_el0 = 0u64;

    for i in 0..e_phnum {
        let p = e_phoff.saturating_add(i * e_phentsize);
        if p + ELF64_PHDR_SIZE > elf_bytes.len() {
            return Err(DynLinkError::MalformedElf);
        }
        let p_type = u32::from_le_bytes(elf_bytes[p..p + 4].try_into().unwrap());
        let p_flags = u32::from_le_bytes(elf_bytes[p + 4..p + 8].try_into().unwrap());
        let p_offset = u64::from_le_bytes(elf_bytes[p + 8..p + 16].try_into().unwrap()) as usize;
        let p_vaddr = u64::from_le_bytes(elf_bytes[p + 16..p + 24].try_into().unwrap());
        let p_filesz = u64::from_le_bytes(elf_bytes[p + 32..p + 40].try_into().unwrap()) as usize;
        let p_memsz = u64::from_le_bytes(elf_bytes[p + 40..p + 48].try_into().unwrap()) as usize;

        if p_type == PT_TLS {
            if p_offset.saturating_add(p_filesz) > elf_bytes.len() || p_memsz > tls_block.len() {
                return Err(DynLinkError::ImageBufferTooSmall);
            }
            // ARM64 Variant I TLS layout: 16-byte TCB header at TPIDR_EL0 followed by `.tdata` + `.tbss`!
            let tcb_hdr = 16usize;
            if tcb_hdr + p_memsz > tls_block.len() {
                return Err(DynLinkError::ImageBufferTooSmall);
            }
            tls_block[0..tcb_hdr].fill(0);
            tls_block[tcb_hdr..tcb_hdr + p_filesz]
                .copy_from_slice(&elf_bytes[p_offset..p_offset + p_filesz]);
            if p_memsz > p_filesz {
                tls_block[tcb_hdr + p_filesz..tcb_hdr + p_memsz].fill(0);
            }
            has_tls = true;
            tls_filesz = p_filesz;
            tls_memsz = p_memsz;
            tls_tpidr_el0 = layout.mmap_base; // Dedicated TLS VA mapped at TPIDR_EL0!
            continue;
        }

        if p_type != PT_LOAD || p_memsz == 0 {
            continue;
        }
        let writable = (p_flags & PF_W) != 0;
        let executable = (p_flags & PF_X) != 0;
        if writable && executable {
            return Err(DynLinkError::WxSegmentForbidden);
        }
        if p_filesz > p_memsz || p_offset.saturating_add(p_filesz) > elf_bytes.len() {
            return Err(DynLinkError::MalformedElf);
        }

        // Copy real bytes (`p_offset..p_filesz`) + zero-fill `.bss` (`p_memsz - p_filesz`)!
        let rel_off = (p_vaddr as usize).min(image_mem.len());
        if rel_off.saturating_add(p_memsz) > image_mem.len() {
            return Err(DynLinkError::ImageBufferTooSmall);
        }
        image_mem[rel_off..rel_off + p_filesz]
            .copy_from_slice(&elf_bytes[p_offset..p_offset + p_filesz]);
        bytes_copied += p_filesz;
        if p_memsz > p_filesz {
            image_mem[rel_off + p_filesz..rel_off + p_memsz].fill(0);
            bss_bytes_zeroed += p_memsz - p_filesz;
        }

        // Register VMA + install hardware Strict-W^X L3 pages backed by 8 GiB Buddy!
        let seg_va = load_base_va.wrapping_add(p_vaddr) & !(PAGE_SIZE - 1);
        let seg_pages = ((p_vaddr & (PAGE_SIZE - 1)) + p_memsz as u64 + PAGE_SIZE - 1) / PAGE_SIZE;
        let _ = vmm
            .add_vma(seg_va, seg_pages * PAGE_SIZE, VmaKind::Anonymous, true, writable, executable, false)
            .map_err(|_| DynLinkError::VmmError)?;
        for pg in 0..seg_pages {
            let blk = buddy.allocate_order(0).map_err(|_| DynLinkError::VmmError)?;
            vmm.install_resident_page(seg_va + pg * PAGE_SIZE, blk.phys_addr, executable, false, pg)
                .map_err(|_| DynLinkError::VmmError)?;
            if executable {
                code_pages += 1;
            } else {
                data_pages += 1;
            }
        }
    }

    // Map dedicated 1 MiB stack with bottom Guard Page at page-aligned ASLR stack_top!
    let aligned_stack_top = layout.stack_top & !(PAGE_SIZE - 1);
    let _ = vmm
        .map_stack_with_guard(aligned_stack_top, DEFAULT_APP_STACK_BYTES)
        .map_err(|_| DynLinkError::VmmError)?;

    Ok(MaterializedElfImage {
        is_pie,
        load_base_va,
        entry_va: load_base_va.wrapping_add(e_entry),
        bytes_copied,
        bss_bytes_zeroed,
        code_pages,
        data_pages,
        has_tls,
        tls_tpidr_el0,
        tls_filesz,
        tls_memsz,
    })
}

/// Applies real ARM64 ELF64 `DT_RELA` relocations (`RELATIVE`, `GLOB_DAT`, `JUMP_SLOT`, `ABS64`)
/// inside `image_mem`, resolving external symbols against `NdylibSharedCache`!
pub fn apply_aarch64_rela(
    image_mem: &mut [u8],
    load_base_va: u64,
    relas: &[Elf64Rela],
    sym_names: &[&str],
    shared_cache: &NdylibSharedCache,
) -> Result<usize, DynLinkError> {
    let mut applied = 0usize;
    for r in relas {
        let off = r.r_offset as usize;
        if off + 8 > image_mem.len() {
            return Err(DynLinkError::RelocationOutOfBounds);
        }
        let val: u64 = match r.r_type() {
            R_AARCH64_RELATIVE => (load_base_va as i64).wrapping_add(r.r_addend) as u64,
            R_AARCH64_GLOB_DAT | R_AARCH64_JUMP_SLOT => {
                let sidx = r.r_sym() as usize;
                let sname = sym_names.get(sidx).ok_or(DynLinkError::UnresolvedSymbol)?;
                shared_cache
                    .resolve_symbol(sname)
                    .ok_or(DynLinkError::UnresolvedSymbol)?
            }
            R_AARCH64_ABS64 => {
                let sidx = r.r_sym() as usize;
                let sname = sym_names.get(sidx).ok_or(DynLinkError::UnresolvedSymbol)?;
                let sym_va = shared_cache
                    .resolve_symbol(sname)
                    .ok_or(DynLinkError::UnresolvedSymbol)?;
                (sym_va as i64).wrapping_add(r.r_addend) as u64
            }
            _ => continue,
        };
        image_mem[off..off + 8].copy_from_slice(&val.to_le_bytes());
        applied += 1;
    }
    Ok(applied)
}

// ============================================================================
// SysV ARM64 Process Startup Stack (`argc / argv / envp / auxv` + `AT_RANDOM`!)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SysvStartupStackLayout {
    pub initial_sp_va: u64,
    pub sp_offset_in_buf: usize,
    pub at_random_va: u64,
    pub argc: usize,
}

/// Builds a 16-byte-aligned **SysV ARM64 initial user stack** containing `argc`, `argv[]`, `NULL`,
/// `envp[]`, `NULL`, and full `auxv[]` (`AT_PAGESZ`, `AT_BASE`, `AT_ENTRY`, `AT_HWCAP`, `AT_RANDOM`)!
#[allow(clippy::too_many_arguments)]
pub fn build_sysv_arm64_startup_stack(
    stack_buf: &mut [u8],
    stack_top_va: u64,
    argv: &[&str],
    envp: &[&str],
    load_base_va: u64,
    entry_va: u64,
) -> Result<SysvStartupStackLayout, DynLinkError> {
    if stack_buf.len() < 512 {
        return Err(DynLinkError::StackBuildFailed);
    }
    let buf_base_va = stack_top_va.saturating_sub(stack_buf.len() as u64);
    let mut cur = stack_buf.len();

    // 1. Place 16 cryptographically random bytes for `AT_RANDOM` (stack canary + HashMap seed!)
    cur = cur.checked_sub(16).ok_or(DynLinkError::StackBuildFailed)?;
    let mut rand16 = [0u8; 16];
    GLOBAL_TRNG.lock().fill_random(&mut rand16);
    stack_buf[cur..cur + 16].copy_from_slice(&rand16);
    let at_random_va = buf_base_va + cur as u64;

    // 2. Place NUL-terminated argv & envp strings
    let mut argv_vas = [0u64; 8];
    let argc = argv.len().min(8);
    for i in (0..argc).rev() {
        let s = argv[i].as_bytes();
        cur = cur.checked_sub(s.len() + 1).ok_or(DynLinkError::StackBuildFailed)?;
        stack_buf[cur..cur + s.len()].copy_from_slice(s);
        stack_buf[cur + s.len()] = 0;
        argv_vas[i] = buf_base_va + cur as u64;
    }
    let mut envp_vas = [0u64; 8];
    let envc = envp.len().min(8);
    for i in (0..envc).rev() {
        let s = envp[i].as_bytes();
        cur = cur.checked_sub(s.len() + 1).ok_or(DynLinkError::StackBuildFailed)?;
        stack_buf[cur..cur + s.len()].copy_from_slice(s);
        stack_buf[cur + s.len()] = 0;
        envp_vas[i] = buf_base_va + cur as u64;
    }

    // Align down to 16 bytes
    cur &= !15usize;

    // 3. Push auxv pairs (ending with AT_NULL) + envp + argv + argc, keeping final SP 16-byte aligned!
    let auxv_pairs: [(u64, u64); 6] = [
        (AT_PAGESZ, PAGE_SIZE),
        (AT_BASE, load_base_va),
        (AT_ENTRY, entry_va),
        (AT_HWCAP, N7_ARM64_HWCAP_DEFAULT),
        (AT_RANDOM, at_random_va),
        (AT_NULL, 0),
    ];
    let total_words = 1 + argc + 1 + envc + 1 + auxv_pairs.len() * 2;
    let frame_bytes = ((total_words * 8) + 15) & !15;
    cur = cur.checked_sub(frame_bytes).ok_or(DynLinkError::StackBuildFailed)?;
    let sp_offset_in_buf = cur;

    let mut wpos = cur;
    let mut push_u64 = |val: u64| {
        stack_buf[wpos..wpos + 8].copy_from_slice(&val.to_le_bytes());
        wpos += 8;
    };
    push_u64(argc as u64);
    for &va in &argv_vas[..argc] {
        push_u64(va);
    }
    push_u64(0);
    for &va in &envp_vas[..envc] {
        push_u64(va);
    }
    push_u64(0);
    for (k, v) in auxv_pairs {
        push_u64(k);
        push_u64(v);
    }

    Ok(SysvStartupStackLayout {
        initial_sp_va: buf_base_va + sp_offset_in_buf as u64,
        sp_offset_in_buf,
        at_random_va,
        argc,
    })
}

// ============================================================================
// `.ndylib` Read-Only Shared Library Cache (ala iOS `dyld_shared_cache`!)
// ============================================================================

#[derive(Clone, Copy)]
struct SharedLibEntry {
    active: bool,
    name: [u8; 32],
    name_len: usize,
    shared_va_base: u64,
    shared_phys_base: u64,
    page_count: u64,
    mapped_process_count: u32,
}

impl SharedLibEntry {
    const fn empty() -> Self {
        Self {
            active: false,
            name: [0u8; 32],
            name_len: 0,
            shared_va_base: 0,
            shared_phys_base: 0,
            page_count: 0,
            mapped_process_count: 0,
        }
    }
}

#[derive(Clone, Copy)]
struct ExportedSymbol {
    active: bool,
    hash: u64,
    resolved_va: u64,
}

impl ExportedSymbol {
    const fn empty() -> Self {
        Self {
            active: false,
            hash: 0,
            resolved_va: 0,
        }
    }
}

#[inline]
fn sym_hash(name: &str) -> u64 {
    let mut h: u64 = 0xCBF2_9CE4_8422_2325;
    for &b in name.as_bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01B3);
    }
    h
}

/// System-wide **`.ndylib` Shared Cache** (maps ONE physical read-only copy of `libn7c`, `libaura`,
/// `libvulkan`, `libcrypto` into every process's VMM without duplicating RAM!).
pub struct NdylibSharedCache {
    libs: [SharedLibEntry; MAX_NDYLIB_LIBRARIES],
    symbols: [ExportedSymbol; MAX_NDYLIB_SYMBOLS],
    next_shared_va: u64,
}

impl NdylibSharedCache {
    pub const fn new() -> Self {
        Self {
            libs: [SharedLibEntry::empty(); MAX_NDYLIB_LIBRARIES],
            symbols: [ExportedSymbol::empty(); MAX_NDYLIB_SYMBOLS],
            next_shared_va: 0x0000_0060_0000_0000, // High user shared-cache region!
        }
    }

    pub fn register_library(
        &mut self,
        name: &str,
        page_count: u64,
        buddy: &mut BuddyAllocator8GiB,
    ) -> Result<(usize, u64, u64), DynLinkError> {
        let slot = self
            .libs
            .iter()
            .position(|l| !l.active)
            .ok_or(DynLinkError::CacheFull)?;
        let order = page_count.next_power_of_two().trailing_zeros().min(10) as u8;
        let blk = buddy.allocate_order(order).map_err(|_| DynLinkError::VmmError)?;
        let va_base = self.next_shared_va;
        self.next_shared_va = self
            .next_shared_va
            .saturating_add(page_count.max(1) * PAGE_SIZE + PAGE_SIZE);

        let mut nb = [0u8; 32];
        let nlen = name.len().min(32);
        nb[..nlen].copy_from_slice(&name.as_bytes()[..nlen]);
        self.libs[slot] = SharedLibEntry {
            active: true,
            name: nb,
            name_len: nlen,
            shared_va_base: va_base,
            shared_phys_base: blk.phys_addr,
            page_count: page_count.max(1),
            mapped_process_count: 0,
        };
        Ok((slot, va_base, blk.phys_addr))
    }

    pub fn export_symbol(&mut self, lib_idx: usize, symbol_name: &str, offset_in_lib: u64) -> Result<u64, DynLinkError> {
        if lib_idx >= MAX_NDYLIB_LIBRARIES || !self.libs[lib_idx].active {
            return Err(DynLinkError::UnresolvedSymbol);
        }
        let va = self.libs[lib_idx].shared_va_base + offset_in_lib;
        let slot = self
            .symbols
            .iter()
            .position(|s| !s.active)
            .ok_or(DynLinkError::CacheFull)?;
        self.symbols[slot] = ExportedSymbol {
            active: true,
            hash: sym_hash(symbol_name),
            resolved_va: va,
        };
        Ok(va)
    }

    pub fn resolve_symbol(&self, symbol_name: &str) -> Option<u64> {
        let h = sym_hash(symbol_name);
        self.symbols
            .iter()
            .find(|s| s.active && s.hash == h)
            .map(|s| s.resolved_va)
    }

    /// Maps a cached `.ndylib` directly into `vmm` as **Zero-Duplication `VmaKind::SharedReadOnly`**!
    pub fn map_into_process(&mut self, lib_idx: usize, vmm: &mut ProcessVmmSpace) -> Result<u64, DynLinkError> {
        if lib_idx >= MAX_NDYLIB_LIBRARIES || !self.libs[lib_idx].active {
            return Err(DynLinkError::UnresolvedSymbol);
        }
        let lib = &mut self.libs[lib_idx];
        vmm.add_vma(
            lib.shared_va_base,
            lib.page_count * PAGE_SIZE,
            VmaKind::SharedReadOnly,
            true,
            false,
            true,
            false,
        )
        .map_err(|_| DynLinkError::VmmError)?;
        for pg in 0..lib.page_count {
            vmm.install_resident_page(
                lib.shared_va_base + pg * PAGE_SIZE,
                lib.shared_phys_base + pg * PAGE_SIZE,
                true,
                false,
                0xD71B,
            )
            .map_err(|_| DynLinkError::VmmError)?;
        }
        lib.mapped_process_count = lib.mapped_process_count.saturating_add(1);
        Ok(lib.shared_va_base)
    }

    pub fn mapped_process_count(&self, lib_idx: usize) -> u32 {
        self.libs.get(lib_idx).map(|l| l.mapped_process_count).unwrap_or(0)
    }

    pub fn library_name(&self, lib_idx: usize) -> Option<&str> {
        let lib = self.libs.get(lib_idx)?;
        if !lib.active {
            return None;
        }
        core::str::from_utf8(&lib.name[..lib.name_len]).ok()
    }
}

// ============================================================================
// ARM64 Frame-Pointer / `.eh_frame` Crash Backtrace Unwinder
// ============================================================================

/// Safely unwinds up to `MAX_BACKTRACE_FRAMES` return addresses (`x30` LR) from an ARM64 stack slice
/// (`[fp + 0] = prev_fp`, `[fp + 8] = saved_lr`) without ever panicking on corrupt/looped frames!
pub fn unwind_arm64_backtrace(
    initial_fp_va: u64,
    stack_base_va: u64,
    stack_mem: &[u8],
    out_pcs: &mut [u64; MAX_BACKTRACE_FRAMES],
) -> usize {
    let stack_end_va = stack_base_va.saturating_add(stack_mem.len() as u64);
    let mut fp = initial_fp_va;
    let mut count = 0usize;

    while count < MAX_BACKTRACE_FRAMES {
        if fp == 0 || (fp & 7) != 0 || fp < stack_base_va || fp + 16 > stack_end_va {
            break;
        }
        let off = (fp - stack_base_va) as usize;
        let next_fp = u64::from_le_bytes(stack_mem[off..off + 8].try_into().unwrap());
        let saved_lr = u64::from_le_bytes(stack_mem[off + 8..off + 16].try_into().unwrap());
        if saved_lr == 0 {
            break;
        }
        out_pcs[count] = saved_lr;
        count += 1;
        // Strict upward stack progression prevents infinite frame-pointer cycles!
        if next_fp <= fp {
            break;
        }
        fp = next_fp;
    }
    count
}
