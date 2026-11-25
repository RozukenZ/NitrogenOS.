//! Stage-2 virtual memory paging abstraction & hardware W^X (Write XOR Execute) policy.

use crate::mm::frame_allocator::{BitmapFrameAllocator, PhysFrame};
use crate::mm::{PhysAddr, PAGE_SIZE};

/*
 Jadi Gini ini dibawah ini adalah fondasi Paging & Virtual Memory (4-level page table ala x86_64
 yang nanti juga gampang dipetakan ke descriptor TTBR1_EL1 di AArch64). Selain menerjemahkan
 alamat virtual ke fisik, modul ini langsung menegakkan aturan W^X (halaman memori TIDAK BOLEH
 Writable sekaligus Executable) biar aplikasi crack/trojan gak gampang inject shellcode.

 NOTE: Ini masih pakai Stage2LeafMapper (1 tabel L1 = 512 halaman = 2 MiB) supaya bisa dites
       langsung di host tanpa harus mengaktifkan register CR3 / TTBR1_EL1 beneran dulu.
 FUTURE FIX: Sambungkan full 4-level walker (PML4 -> PDPT -> PD -> PT) dan pindah kernel ke
             higher-half virtual address (0xFFFF_FFFF_8000_0000) pas Stage-3 MMU aktif.
                "Cihuuuuy"
                                                    - 20/11/2026: RozukenZ
 */

/// Strongly-typed 64-bit canonical virtual address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct VirtAddr(u64);

impl VirtAddr {
    pub const fn new(addr: u64) -> Self {
        Self(addr)
    }

    pub const fn as_u64(self) -> u64 {
        self.0
    }

    /// Checks 48-bit canonical form (bits 48..63 must sign-extend bit 47).
    pub const fn is_canonical(self) -> bool {
        let upper = self.0 >> 47;
        upper == 0 || upper == 0x1_FFFF
    }

    pub const fn is_page_aligned(self) -> bool {
        (self.0 & (PAGE_SIZE - 1)) == 0
    }

    pub const fn page_offset(self) -> u64 {
        self.0 & (PAGE_SIZE - 1)
    }

    pub const fn p4_index(self) -> usize {
        ((self.0 >> 39) & 0x1FF) as usize
    }

    pub const fn p3_index(self) -> usize {
        ((self.0 >> 30) & 0x1FF) as usize
    }

    pub const fn p2_index(self) -> usize {
        ((self.0 >> 21) & 0x1FF) as usize
    }

    pub const fn p1_index(self) -> usize {
        ((self.0 >> 12) & 0x1FF) as usize
    }
}

/// Hardware-aligned page permission flags (64-bit descriptor bitmask).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(transparent)]
pub struct PageFlags(u64);

impl PageFlags {
    pub const EMPTY: Self = Self(0);
    pub const PRESENT: Self = Self(1 << 0);
    pub const WRITABLE: Self = Self(1 << 1);
    pub const USER_ACCESSIBLE: Self = Self(1 << 2);
    pub const WRITE_THROUGH: Self = Self(1 << 3);
    pub const NO_CACHE: Self = Self(1 << 4);
    pub const NO_EXECUTE: Self = Self(1 << 63);

    pub const fn from_bits(bits: u64) -> Self {
        Self(bits)
    }

    pub const fn bits(self) -> u64 {
        self.0
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Returns `true` if a page would be both writable and executable (violates W^X security).
    pub const fn is_wx_violation(self) -> bool {
        self.contains(Self::WRITABLE) && !self.contains(Self::NO_EXECUTE)
    }

    /// Safe preset for kernel/user data pages (Present + Writable + No-Execute).
    pub const fn data_rw() -> Self {
        Self::PRESENT.union(Self::WRITABLE).union(Self::NO_EXECUTE)
    }

    /// Safe preset for read-only executable code pages (Present, not Writable).
    pub const fn code_rx() -> Self {
        Self::PRESENT
    }
}

/// Single 64-bit Page Table Entry (PTE).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(transparent)]
pub struct PageTableEntry(u64);

impl PageTableEntry {
    const PHYS_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

    pub const fn unused() -> Self {
        Self(0)
    }

    pub const fn is_present(self) -> bool {
        (self.0 & PageFlags::PRESENT.bits()) != 0
    }

    pub const fn flags(self) -> PageFlags {
        PageFlags::from_bits(self.0 & !Self::PHYS_ADDR_MASK)
    }

    pub const fn frame(self) -> Option<PhysFrame> {
        if self.is_present() {
            Some(PhysFrame::containing_address(PhysAddr::new(
                self.0 & Self::PHYS_ADDR_MASK,
            )))
        } else {
            None
        }
    }

    pub fn set_frame(&mut self, frame: PhysFrame, flags: PageFlags) {
        let phys = frame.start_address().as_u64() & Self::PHYS_ADDR_MASK;
        self.0 = phys | (flags.bits() & !Self::PHYS_ADDR_MASK);
    }

    pub fn clear(&mut self) {
        self.0 = 0;
    }
}

/// 4 KiB-aligned hardware Page Table containing 512 entries.
#[derive(Clone, Copy)]
#[repr(C, align(4096))]
pub struct PageTable {
    entries: [PageTableEntry; 512],
}

impl PageTable {
    pub const fn new() -> Self {
        Self {
            entries: [PageTableEntry::unused(); 512],
        }
    }

    pub fn zero(&mut self) {
        for entry in &mut self.entries {
            entry.clear();
        }
    }

    pub fn entry(&self, index: usize) -> Option<PageTableEntry> {
        self.entries.get(index).copied()
    }

    pub fn entry_mut(&mut self, index: usize) -> Option<&mut PageTableEntry> {
        self.entries.get_mut(index)
    }
}

/// Errors returned while mapping or unmapping virtual pages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MapError {
    NonCanonicalAddress,
    AlreadyMapped,
    NotMapped,
    OutOfFrames,
    WxPolicyViolation,
}

/*
 Jadi Gini ini dibawah ini adalah Stage2LeafMapper buat mapping 512 halaman (2 MiB window)
 pakai PageTable L1 dan BitmapFrameAllocator. Kenapa W^X langsung ditolak disini? Biar gak
 ada bug diam-diam yang bikin halaman bisa ditulis sekaligus dieksekusi (celah favorit malware).

 NOTE: Baru menangani level L1 (p1_index), belum bikin hierarki P4/P3/P2 di fisik langsung.
 FUTURE FIX: Ganti jadi RecursivePageTable / OffsetPageTable penuh setelah CR3 & TTBR1 aktif.
                "Cihuuuuy"
                                                    - 20/11/2026: RozukenZ
 */
pub struct Stage2LeafMapper {
    l1_table: PageTable,
    mapped_count: usize,
}

impl Stage2LeafMapper {
    pub const fn new() -> Self {
        Self {
            l1_table: PageTable::new(),
            mapped_count: 0,
        }
    }

    /// Maps `virt` to a specific `frame` while enforcing canonical address and W^X security.
    pub fn map_page(
        &mut self,
        virt: VirtAddr,
        frame: PhysFrame,
        flags: PageFlags,
    ) -> Result<(), MapError> {
        if !virt.is_canonical() {
            return Err(MapError::NonCanonicalAddress);
        }

        /*
         CONTOH KODE LAMA / TIDAK AMAN (DIKOMEN BUAT BELAJAR):
         // self.l1_table.entries[virt.p1_index()].set_frame(frame, flags);
         //
         // KENAPA INI BERBAHAYA / ERROR LOGIC:
         // 1. Tidak cek `flags.is_wx_violation()`, sehingga halaman bisa WRITABLE + EXECUTABLE
         //    sekaligus -> celah empuk buat trojan/crack menaruh shellcode langsung di RAM!
         // 2. Tidak cek `entry.is_present()`, jadi mapping lama bisa tertimpa diam-diam (memory leak!).
         */
        if flags.is_wx_violation() {
            return Err(MapError::WxPolicyViolation);
        }

        let idx = virt.p1_index();
        let entry = &mut self.l1_table.entries[idx];
        if entry.is_present() {
            return Err(MapError::AlreadyMapped);
        }

        entry.set_frame(frame, flags.union(PageFlags::PRESENT));
        self.mapped_count += 1;
        Ok(())
    }

    /// Allocates a fresh physical frame from `allocator` and maps it at `virt`.
    pub fn map_new_frame(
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
        if self.l1_table.entries[virt.p1_index()].is_present() {
            return Err(MapError::AlreadyMapped);
        }
        let frame = allocator.allocate_frame().ok_or(MapError::OutOfFrames)?;
        self.l1_table.entries[virt.p1_index()].set_frame(frame, flags.union(PageFlags::PRESENT));
        self.mapped_count += 1;
        Ok(frame)
    }

    /// Unmaps `virt` and returns the previously mapped physical frame.
    pub fn unmap_page(&mut self, virt: VirtAddr) -> Result<PhysFrame, MapError> {
        if !virt.is_canonical() {
            return Err(MapError::NonCanonicalAddress);
        }
        let entry = &mut self.l1_table.entries[virt.p1_index()];
        let frame = entry.frame().ok_or(MapError::NotMapped)?;
        entry.clear();
        self.mapped_count = self.mapped_count.saturating_sub(1);
        Ok(frame)
    }

    /// Translates a virtual address (preserving its 12-bit page offset) to a physical address.
    pub fn translate(&self, virt: VirtAddr) -> Option<PhysAddr> {
        if !virt.is_canonical() {
            return None;
        }
        let frame = self.l1_table.entries[virt.p1_index()].frame()?;
        Some(PhysAddr::new(
            frame.start_address().as_u64() + virt.page_offset(),
        ))
    }

    pub const fn mapped_pages(&self) -> usize {
        self.mapped_count
    }
}
