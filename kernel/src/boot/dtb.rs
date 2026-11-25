//! ARM64 Flattened Device Tree (FDT / DTB) early header parser for smartphones & QEMU `virt`.

/*
 Oke, karena NitrogenOS fokus 100% buat HP (Smartphone ARM64), kita wajib kenal sama yang namanya
 Device Tree Blob (DTB / FDT)! Di dunia HP (Snapdragon, Dimensity, Exynos, Tensor), gak ada BIOS/ACPI
 kayak PC — bootloader HP (ABL / U-Boot / Fastboot) ngasih tahu kernel soal ukuran RAM, jumlah core
 CPU, layar, touchscreen, dan sensor lewat file biner DTB yang alamat fisiknya ditaruh di register `x0`!

 NOTE: Saat ini baru mem-parsing header FDT 40-byte (`0xD00D_FEED` big-endian) untuk memastikan
       validitas DTB & total ukurannya tanpa alokasi heap.
 FUTURE FIX: Tambah node walker (`/memory`, `/cpus`, `/soc/touchscreen`, `/soc/npu`) biar kernel
             otomatis mendeteksi RAM asli & driver HP yang terpasang secara dinamis.
                "Smartphone ARM64 tulen!"
                                                    - 20/11/2026: RozukenZ
 */

/// Standard Flattened Device Tree magic number (`0xD00D_FEED`, stored big-endian in memory).
pub const FDT_MAGIC: u32 = 0xD00D_FEED;

/// Standard QEMU `virt` fallback physical base where the ARM64 DTB resides before `0x4008_0000`.
pub const QEMU_VIRT_DTB_ADDR: usize = 0x4000_0000;

/// Minimum byte length of an FDT header (10 x 32-bit big-endian words = 40 bytes).
pub const FDT_HEADER_SIZE: usize = 40;

/// Errors returned when validating an ARM64 Device Tree Blob.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DtbError {
    NullOrUnalignedPointer,
    TruncatedBuffer,
    InvalidMagic(u32),
    InvalidTotalSize(u32),
}

/// Decoded header metadata from a real ARM64 Flattened Device Tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DtbHeader {
    pub magic: u32,
    pub total_size: u32,
    pub off_dt_struct: u32,
    pub off_dt_strings: u32,
    pub version: u32,
    pub last_comp_version: u32,
    pub boot_cpuid_phys: u32,
}

impl DtbHeader {
    /// Parses an FDT header safely from a raw byte slice (ideal for unit tests & verified memory).
    pub fn parse_bytes(bytes: &[u8]) -> Result<Self, DtbError> {
        if bytes.len() < FDT_HEADER_SIZE {
            return Err(DtbError::TruncatedBuffer);
        }

        /*
         CONTOH BUG ENDIANNESS KLASIK DI ARM64 (DIKOMEN BUAT BELAJAR):
         // let magic = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
         //
         // KENAPA INI SELALU GAGAL BACA DTB HP:
         // Meskipun CPU HP ARM64 jalan dalam mode Little-Endian, spesifikasi Flattened Device Tree
         // (FDT) mewajibkan SEMUA angka di header DTB disimpan dalam format Big-Endian!
         // Kalau dibaca pakai `from_le_bytes`, `0xD00DFEED` malah terbaca `0xEDFE0DD0`!
         */
        let magic = read_be_u32(bytes, 0);
        if magic != FDT_MAGIC {
            return Err(DtbError::InvalidMagic(magic));
        }

        let total_size = read_be_u32(bytes, 4);
        if (total_size as usize) < FDT_HEADER_SIZE {
            return Err(DtbError::InvalidTotalSize(total_size));
        }

        Ok(Self {
            magic,
            total_size,
            off_dt_struct: read_be_u32(bytes, 8),
            off_dt_strings: read_be_u32(bytes, 12),
            version: read_be_u32(bytes, 20),
            last_comp_version: read_be_u32(bytes, 24),
            boot_cpuid_phys: read_be_u32(bytes, 28),
        })
    }

    /// Probes an aligned physical address handed off by an ARM64 bootloader (`x0` or `0x4000_0000`).
    ///
    /// # Safety
    /// `phys_addr` must point to readable, 4-byte aligned physical RAM containing a bootloader FDT
    /// (or mapped RAM safe to read 40 bytes from during early EL1 bring-up).
    pub unsafe fn probe_physical_addr(phys_addr: usize) -> Result<Self, DtbError> {
        if phys_addr == 0 || (phys_addr & 0x3) != 0 {
            return Err(DtbError::NullOrUnalignedPointer);
        }

        // Read 10 aligned 32-bit words via volatile loads (safe even with MMU disabled!).
        let mut raw = [0u8; FDT_HEADER_SIZE];
        let base = phys_addr as *const u32;
        for word_idx in 0..10 {
            let word_ne = core::ptr::read_volatile(base.add(word_idx));
            let bytes = word_ne.to_ne_bytes();
            let off = word_idx * 4;
            raw[off..off + 4].copy_from_slice(&bytes);
        }
        Self::parse_bytes(&raw)
    }
}

/// Standard FDT structure block tokens (all stored big-endian).
pub const FDT_BEGIN_NODE: u32 = 0x0000_0001;
pub const FDT_END_NODE: u32 = 0x0000_0002;
pub const FDT_PROP: u32 = 0x0000_0003;
pub const FDT_NOP: u32 = 0x0000_0004;
pub const FDT_END: u32 = 0x0000_0009;

/// Physical RAM range extracted from a smartphone Device Tree `/memory` node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DtbMemoryRange {
    pub base: u64,
    pub size: u64,
}

impl DtbHeader {
    /// Walks the FDT structure block in `blob` to locate the first `/memory` (or `memory@...`)
    /// node's 64-bit `reg` property (`base`, `size`), just like real ARM64 smartphone kernels.
    pub fn find_memory_region(&self, blob: &[u8]) -> Option<DtbMemoryRange> {
        let struct_off = self.off_dt_struct as usize;
        let strings_off = self.off_dt_strings as usize;
        if struct_off >= blob.len() || strings_off >= blob.len() {
            return None;
        }

        let mut cursor = struct_off;
        let mut depth: usize = 0;
        let mut in_memory_node = false;

        while cursor + 4 <= blob.len() {
            let token = read_be_u32(blob, cursor);
            cursor += 4;

            match token {
                FDT_BEGIN_NODE => {
                    let name_start = cursor;
                    while cursor < blob.len() && blob[cursor] != 0 {
                        cursor += 1;
                    }
                    if cursor >= blob.len() {
                        return None;
                    }
                    let name = core::str::from_utf8(&blob[name_start..cursor]).unwrap_or("");
                    cursor = align_up_4(cursor + 1);
                    depth += 1;
                    // Top-level memory node is depth 2 (`/` is depth 1, `memory@...` is depth 2).
                    if depth == 2 && (name == "memory" || name.starts_with("memory@")) {
                        in_memory_node = true;
                    }
                }
                FDT_END_NODE => {
                    if depth == 2 {
                        in_memory_node = false;
                    }
                    depth = depth.saturating_sub(1);
                }
                FDT_PROP => {
                    if cursor + 8 > blob.len() {
                        return None;
                    }
                    let prop_len = read_be_u32(blob, cursor) as usize;
                    let name_off = read_be_u32(blob, cursor + 4) as usize;
                    cursor += 8;

                    let val_end = cursor.checked_add(prop_len)?;
                    if val_end > blob.len() {
                        return None;
                    }

                    if in_memory_node && prop_len >= 16 {
                        if let Some(prop_name) = read_cstr(blob, strings_off.checked_add(name_off)?) {
                            if prop_name == "reg" {
                                let base = read_be_u64(blob, cursor);
                                let size = read_be_u64(blob, cursor + 8);
                                return Some(DtbMemoryRange { base, size });
                            }
                        }
                    }

                    cursor = align_up_4(val_end);
                }
                FDT_NOP => {}
                FDT_END => break,
                _ => return None,
            }
        }
        None
    }
}

#[inline]
const fn align_up_4(val: usize) -> usize {
    (val + 3) & !3
}

fn read_cstr(bytes: &[u8], start: usize) -> Option<&str> {
    if start >= bytes.len() {
        return None;
    }
    let mut end = start;
    while end < bytes.len() && bytes[end] != 0 {
        end += 1;
    }
    if end >= bytes.len() {
        return None;
    }
    core::str::from_utf8(&bytes[start..end]).ok()
}

#[inline]
fn read_be_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

#[inline]
fn read_be_u64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_be_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
        bytes[offset + 4],
        bytes[offset + 5],
        bytes[offset + 6],
        bytes[offset + 7],
    ])
}
