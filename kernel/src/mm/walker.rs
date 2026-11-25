//! Stage-6 4-Level Virtual Page Table Walker & Higher-Half Direct Map (HHDM) abstraction.

use crate::mm::frame_allocator::{BitmapFrameAllocator, PhysFrame};
use crate::mm::paging::{MapError, PageFlags, PageTable, VirtAddr};
use crate::mm::{PhysAddr, PAGE_SIZE};

/*
 Oke, kalau di Stage-2 kemarin `Stage2LeafMapper` baru sanggup megang 1 tabel L1 (jendela 2 MiB),
 sekarang kita naik kelas ke Full 4-Level Page Table Walker (`PML4 -> PDPT -> PD -> PT`)!
 Dengan ini NitrogenOS bisa memetakan alamat virtual 48-bit mana pun — baik area userspace bawah
 (`0x0000_0000_0040_0000`) maupun area kernel higher-half (`0xFFFF_FFFF_8000_0000`) sekaligus,
 tetap dengan aturan W^X super ketat!

 NOTE: Tabel-tabel intermediate (P3, P2, P1) disimpan di arena internal `MAX_PAGE_TABLES = 16`
       biar 100% aman dari UB saat dites di host tanpa dereferensi alamat fisik mentah.
 FUTURE FIX: Setelah bootloader Limine/UEFI menyerahkan HHDM nyata dan CR3/TTBR1 aktif, ganti
             arena statis ini dengan alokasi frame fisik langsung lewat `DirectMapOffset::phys_to_virt`.
                "Naik kasta 4-level!"
                                                    - 20/11/2026: RozukenZ
 */

/// Default Higher-Half Direct Map (HHDM) base virtual address where physical RAM is linearly mapped.
pub const DEFAULT_HHDM_OFFSET: u64 = 0xFFFF_8000_0000_0000;

/// Kernel higher-half virtual base address (`-2 GiB` canonical top window).
pub const KERNEL_HIGHER_HALF_BASE: u64 = 0xFFFF_FFFF_8000_0000;

/// Maximum page table nodes (1 root PML4 + up to 15 intermediate/leaf tables) in the Stage-6 arena.
pub const MAX_PAGE_TABLES: usize = 16;

/// Helper translating between physical RAM addresses and the kernel's Higher-Half Direct Map.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirectMapOffset(u64);

impl DirectMapOffset {
    pub const fn new(offset: u64) -> Self {
        Self(offset)
    }

    pub const fn default_hhdm() -> Self {
        Self(DEFAULT_HHDM_OFFSET)
    }

    /// Converts a physical address into its linearly-mapped kernel higher-half virtual address.
    pub const fn phys_to_virt(self, phys: PhysAddr) -> VirtAddr {
        VirtAddr::new(self.0.wrapping_add(phys.as_u64()))
    }

    /// Converts a higher-half direct-mapped virtual address back to its physical address.
    pub const fn virt_to_phys(self, virt: VirtAddr) -> Option<PhysAddr> {
        /*
         KODE LAMA YANG KENA ERROR `E0658` (DIKOMEN BUAT BELAJAR):
         // virt.as_u64().checked_sub(self.0).map(PhysAddr::new)
         //
         // KENAPA ERROR DI RUST STABLE (`E0658`):
         // Method `Option::map` memakai closure/function pointer generic dan belum stabil sebagai
         // `const fn` di Rust stable. Di dalam `const fn`, pakai `match` manual jauh lebih aman
         // dan 100% didukung oleh compiler!
         */
        match virt.as_u64().checked_sub(self.0) {
            Some(phys) => Some(PhysAddr::new(phys)),
            None => None,
        }
    }
}

/// Arena-backed 4-level hardware-compatible page table walker (`P4 -> P3 -> P2 -> P1`).
pub struct FourLevelPageTable {
    tables: [PageTable; MAX_PAGE_TABLES],
    allocated_tables: usize,
    mapped_leaf_pages: usize,
}

impl FourLevelPageTable {
    /// Creates a new 4-level page table with slot `0` reserved as the root PML4 / L0 table.
    pub const fn new() -> Self {
        const EMPTY_TABLE: PageTable = PageTable::new();
        Self {
            tables: [EMPTY_TABLE; MAX_PAGE_TABLES],
            allocated_tables: 1, // Slot 0 = Root P4 table
            mapped_leaf_pages: 0,
        }
    }

    /// Maps any canonical 48-bit virtual address (lower-half user OR higher-half kernel)
    /// to `frame`, creating intermediate P3/P2/P1 tables on demand while enforcing W^X.
    pub fn map_4k(
        &mut self,
        virt: VirtAddr,
        frame: PhysFrame,
        flags: PageFlags,
    ) -> Result<(), MapError> {
        if !virt.is_canonical() {
            return Err(MapError::NonCanonicalAddress);
        }
        if flags.is_wx_violation() {
            return Err(MapError::WxPolicyViolation);
        }

        /*
         CONTOH DEREFERENSI ALAMAT FISIK LANGSUNG YANG BIKIN PAGE FAULT (DIKOMEN BUAT BELAJAR):
         // let p3_table = unsafe { &mut *(p4_entry.frame().start_address().as_u64() as *mut PageTable) };
         //
         // KENAPA INI LANGSUNG CRASH DI HIGHER-HALF KERNEL:
         // Begitu MMU nyala dan identity mapping bawah dilepas, alamat fisik mentah (misal 0x102000)
         // gak lagi valid sebagai pointer virtual! Di hardware nyata kita WAJIB menambahkan
         // `DirectMapOffset` (HHDM) dulu, sedangkan di arena Stage-6 ini slot index tabel disimpan
         // di entry frame supaya aman dites di host maupun bare-metal.
         */
        let intermediate_flags = if flags.contains(PageFlags::USER_ACCESSIBLE) {
            PageFlags::PRESENT
                .union(PageFlags::WRITABLE)
                .union(PageFlags::USER_ACCESSIBLE)
        } else {
            PageFlags::PRESENT.union(PageFlags::WRITABLE)
        };

        let p3_slot = self.ensure_next_table(0, virt.p4_index(), intermediate_flags)?;
        let p2_slot = self.ensure_next_table(p3_slot, virt.p3_index(), intermediate_flags)?;
        let p1_slot = self.ensure_next_table(p2_slot, virt.p2_index(), intermediate_flags)?;

        let leaf = self.tables[p1_slot]
            .entry_mut(virt.p1_index())
            .ok_or(MapError::NonCanonicalAddress)?;
        if leaf.is_present() {
            return Err(MapError::AlreadyMapped);
        }

        leaf.set_frame(frame, flags.union(PageFlags::PRESENT));
        self.mapped_leaf_pages += 1;
        Ok(())
    }

    /// Allocates a fresh physical frame from `allocator` and maps it through all 4 levels.
    pub fn map_new_4k(
        &mut self,
        virt: VirtAddr,
        flags: PageFlags,
        allocator: &mut BitmapFrameAllocator,
    ) -> Result<PhysFrame, MapError> {
        if !virt.is_canonical() {
            return Err(MapError::NonCanonicalAddress);
        }
        if flags.is_wx_violation() {
            return Err(MapError::WxPolicyViolation);
        }
        if self.translate(virt).is_some() {
            return Err(MapError::AlreadyMapped);
        }
        let frame = allocator.allocate_frame().ok_or(MapError::OutOfFrames)?;
        if let Err(err) = self.map_4k(virt, frame, flags) {
            let _ = allocator.deallocate_frame(frame);
            return Err(err);
        }
        Ok(frame)
    }

    /// Walks all 4 levels (`P4 -> P3 -> P2 -> P1`) and resolves `virt` to a physical address.
    pub fn translate(&self, virt: VirtAddr) -> Option<PhysAddr> {
        if !virt.is_canonical() {
            return None;
        }
        let p3_slot = self.next_table_slot(0, virt.p4_index())?;
        let p2_slot = self.next_table_slot(p3_slot, virt.p3_index())?;
        let p1_slot = self.next_table_slot(p2_slot, virt.p2_index())?;
        let leaf = self.tables[p1_slot].entry(virt.p1_index())?;
        let frame = leaf.frame()?;
        Some(PhysAddr::new(
            frame.start_address().as_u64() + virt.page_offset(),
        ))
    }

    /// Unmaps a 4 KiB leaf page and returns its physical frame.
    pub fn unmap_4k(&mut self, virt: VirtAddr) -> Result<PhysFrame, MapError> {
        if !virt.is_canonical() {
            return Err(MapError::NonCanonicalAddress);
        }
        let p3_slot = self
            .next_table_slot(0, virt.p4_index())
            .ok_or(MapError::NotMapped)?;
        let p2_slot = self
            .next_table_slot(p3_slot, virt.p3_index())
            .ok_or(MapError::NotMapped)?;
        let p1_slot = self
            .next_table_slot(p2_slot, virt.p2_index())
            .ok_or(MapError::NotMapped)?;
        let leaf = self.tables[p1_slot]
            .entry_mut(virt.p1_index())
            .ok_or(MapError::NotMapped)?;
        let frame = leaf.frame().ok_or(MapError::NotMapped)?;
        leaf.clear();
        self.mapped_leaf_pages = self.mapped_leaf_pages.saturating_sub(1);
        Ok(frame)
    }

    pub const fn allocated_table_count(&self) -> usize {
        self.allocated_tables
    }

    pub const fn mapped_leaf_pages(&self) -> usize {
        self.mapped_leaf_pages
    }

    fn next_table_slot(&self, table_slot: usize, entry_idx: usize) -> Option<usize> {
        let entry = self.tables[table_slot].entry(entry_idx)?;
        let frame = entry.frame()?;
        let child_slot = frame.number() as usize;
        if child_slot < self.allocated_tables {
            Some(child_slot)
        } else {
            None
        }
    }

    fn ensure_next_table(
        &mut self,
        table_slot: usize,
        entry_idx: usize,
        flags: PageFlags,
    ) -> Result<usize, MapError> {
        if let Some(existing) = self.next_table_slot(table_slot, entry_idx) {
            // Upgrade parent directory entry with USER_ACCESSIBLE if a user page shares this subtree.
            if flags.contains(PageFlags::USER_ACCESSIBLE) {
                if let Some(entry) = self.tables[table_slot].entry_mut(entry_idx) {
                    let merged = entry.flags().union(PageFlags::USER_ACCESSIBLE);
                    entry.set_frame(PhysFrame::from_number(existing as u64), merged);
                }
            }
            return Ok(existing);
        }

        if self.allocated_tables >= MAX_PAGE_TABLES {
            return Err(MapError::OutOfFrames);
        }
        let new_slot = self.allocated_tables;
        self.allocated_tables += 1;
        self.tables[new_slot].zero();

        let parent_entry = self.tables[table_slot]
            .entry_mut(entry_idx)
            .ok_or(MapError::NonCanonicalAddress)?;
        parent_entry.set_frame(
            PhysFrame::from_number(new_slot as u64),
            flags.union(PageFlags::PRESENT),
        );
        Ok(new_slot)
    }
}

/// Ensures `PAGE_SIZE` remains 4096 bytes for the 4-level 9-bit-per-level index math.
const _: () = assert!(PAGE_SIZE == 4096);
