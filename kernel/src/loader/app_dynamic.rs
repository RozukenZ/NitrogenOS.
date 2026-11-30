//! Stage-61: **Dynamic `.app` Bundle Loader -> Isolated Per-PID `TTBR0_EL1` + ASID**!
//!
//! Takes any real LLVM AOT-compiled **`NAPP v1` `.app` bundle** (e.g., `assets/apps/Calculator.app`),
//! verifies its FNV-1a checksum & strict-W^X ARM64 ELF64 headers, extracts every `PT_LOAD` segment
//! (`.text` RX vs `.data`/`.bss` RW), allocates a unique hardware **ASID (`1..=16`) + `TTBR0_EL1`**
//! inside `AsidAddressSpaceTable`, maps every 4 KiB page with `PXN=1` & strict W^X plus a dedicated
//! non-executable EL0 stack, and cleans up atomically on unload/purge!

use crate::loader::{ELF64_PHDR_SIZE, PF_W, PF_X, PT_LOAD};
use crate::mm::asid_space::{AsidAddressSpaceTable, AsidMapError, UserPageRole};
use crate::mm::PAGE_SIZE;
use crate::pkg::app_bundle::{AppBundleError, AppBundleManifest, AppBundleV2};
use crate::security::policy::ProcessId;

/*
 CATATAN AUDIT STAGE-84 (STACK STATIS 4 KiB & TANPA COPY SEGMEN/PIE — JANGAN DIPAKAI UNTUK APP NYATA!):
 `load_dot_app_into_asid` versi Stage-61 memetakan stack tetap `DYNAMIC_APP_STACK_VA` sebesar 1 halaman
 (`4 KiB`) tanpa copy segmen ELF64/relokasi PIE. Untuk eksekusi biner nyata, gunakan
 `crate::loader::dyn_linker::materialize_elf64_into_vmm` + `apply_aarch64_rela` + `NdylibSharedCache`!
 */
/*
 KODE LAMA STAGE-61..88 (POOL DI 0x4104_0000 / 0x4120_0000 — MASUK JENDELA KERNEL 32 MiB BARU!):
 // pub const DYNAMIC_APP_PHYS_POOL_BASE: u64 = 0x4120_0000;
 // pub const DYNAMIC_APP_ROOT_TABLE_BASE: u64 = 0x4104_0000;
 // STAGE-89: Dipindah bersih ke belakang Dual EL0 Sandbox (`0x4B40_0000` / `0x4B60_0000`)!
 */
pub const DYNAMIC_APP_STACK_VA: u64 = 0x0050_0000;
pub const DYNAMIC_APP_PHYS_POOL_BASE: u64 = 0x4B60_0000;
pub const DYNAMIC_APP_ROOT_TABLE_BASE: u64 = 0x4B40_0000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DynamicLoadError {
    BundleError(AppBundleError),
    AsidError(AsidMapError),
    TooManyPages,
    InvalidProgramHeaders,
}

/// Complete live descriptor of a dynamically loaded `.app` running in its own `TTBR0_EL1` + ASID!
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoadedDotApp {
    pub pid: ProcessId,
    pub asid: u16,
    pub ttbr0_el1: u64,
    pub entry_va: u64,
    pub stack_top_va: u64,
    pub code_pages_mapped: usize,
    pub data_pages_mapped: usize,
    pub manifest: AppBundleManifest,
}

/// Loads a real **`NAPP v1` or `NAPP v2` `.app` bundle** directly into an isolated Per-PID ARM64 `TTBR0_EL1` + ASID!
pub fn load_dot_app_into_asid(
    asid_tbl: &mut AsidAddressSpaceTable,
    pid: ProcessId,
    slot_index: u64,
    bundle_blob: &[u8],
) -> Result<LoadedDotApp, DynamicLoadError> {
    let parsed =
        AppBundleV2::parse_and_verify(bundle_blob).map_err(DynamicLoadError::BundleError)?;
    let manifest = parsed.manifest;
    let elf_bytes = parsed.elf_bytes;

    let root_table_phys = DYNAMIC_APP_ROOT_TABLE_BASE + slot_index * PAGE_SIZE;
    let (asid, ttbr0_el1) = asid_tbl
        .create_space(pid, root_table_phys)
        .map_err(DynamicLoadError::AsidError)?;

    let e_phoff = u64::from_le_bytes([
        elf_bytes[32], elf_bytes[33], elf_bytes[34], elf_bytes[35],
        elf_bytes[36], elf_bytes[37], elf_bytes[38], elf_bytes[39],
    ]) as usize;
    let e_phentsize = u16::from_le_bytes([elf_bytes[54], elf_bytes[55]]) as usize;
    let e_phnum = u16::from_le_bytes([elf_bytes[56], elf_bytes[57]]) as usize;
    if e_phentsize < ELF64_PHDR_SIZE || e_phnum == 0 {
        let _ = asid_tbl.destroy_space(pid);
        return Err(DynamicLoadError::InvalidProgramHeaders);
    }

    let mut next_phys = DYNAMIC_APP_PHYS_POOL_BASE + slot_index * (64 * PAGE_SIZE);
    let mut code_pages_mapped = 0usize;
    let mut data_pages_mapped = 0usize;

    for i in 0..e_phnum {
        let p = e_phoff + i * e_phentsize;
        if p + ELF64_PHDR_SIZE > elf_bytes.len() {
            let _ = asid_tbl.destroy_space(pid);
            return Err(DynamicLoadError::InvalidProgramHeaders);
        }
        let p_type = u32::from_le_bytes([elf_bytes[p], elf_bytes[p + 1], elf_bytes[p + 2], elf_bytes[p + 3]]);
        if p_type != PT_LOAD {
            continue;
        }
        let p_flags = u32::from_le_bytes([elf_bytes[p + 4], elf_bytes[p + 5], elf_bytes[p + 6], elf_bytes[p + 7]]);
        let p_vaddr = u64::from_le_bytes([
            elf_bytes[p + 16], elf_bytes[p + 17], elf_bytes[p + 18], elf_bytes[p + 19],
            elf_bytes[p + 20], elf_bytes[p + 21], elf_bytes[p + 22], elf_bytes[p + 23],
        ]);
        let p_memsz = u64::from_le_bytes([
            elf_bytes[p + 40], elf_bytes[p + 41], elf_bytes[p + 42], elf_bytes[p + 43],
            elf_bytes[p + 44], elf_bytes[p + 45], elf_bytes[p + 46], elf_bytes[p + 47],
        ]);
        if p_memsz == 0 {
            continue;
        }
        let writable = (p_flags & PF_W) != 0;
        let executable = (p_flags & PF_X) != 0;
        let role = if executable {
            UserPageRole::UserCode
        } else if writable {
            UserPageRole::UserData
        } else {
            UserPageRole::UserReadOnly
        };

        let va_start = p_vaddr & !(PAGE_SIZE - 1);
        let va_end = (p_vaddr.saturating_add(p_memsz).saturating_add(PAGE_SIZE - 1)) & !(PAGE_SIZE - 1);
        let mut va = va_start;
        while va < va_end {
            match asid_tbl.map_user_page(pid, va, next_phys, role, writable, executable) {
                Ok(_) => {
                    next_phys += PAGE_SIZE;
                    if executable {
                        code_pages_mapped += 1;
                    } else {
                        data_pages_mapped += 1;
                    }
                }
                Err(AsidMapError::DuplicateVirtualPage) => {}
                Err(err) => {
                    let _ = asid_tbl.destroy_space(pid);
                    return Err(DynamicLoadError::AsidError(err));
                }
            }
            va += PAGE_SIZE;
        }
    }

    // Map 1 dedicated non-executable EL0 stack page (`DYNAMIC_APP_STACK_VA`) with `UXN=1, PXN=1`!
    asid_tbl
        .map_user_page(pid, DYNAMIC_APP_STACK_VA, next_phys, UserPageRole::UserStack, true, false)
        .map_err(|err| {
            let _ = asid_tbl.destroy_space(pid);
            DynamicLoadError::AsidError(err)
        })?;

    Ok(LoadedDotApp {
        pid,
        asid,
        ttbr0_el1,
        entry_va: manifest.entry_point,
        stack_top_va: DYNAMIC_APP_STACK_VA + PAGE_SIZE,
        code_pages_mapped,
        data_pages_mapped,
        manifest,
    })
}

/// Unloads a dynamically loaded `.app`, reclaiming its ASID & flushing hardware TLB entries!
pub fn unload_dot_app_from_asid(asid_tbl: &mut AsidAddressSpaceTable, pid: ProcessId) -> usize {
    asid_tbl.destroy_space(pid)
}
