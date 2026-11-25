//! Early boot handoff contract between the smartphone bootloader/firmware and `nitrogen-kernel`.

pub mod dtb;

use crate::drivers::mobile::MobileSocProfile;
use crate::mm::{MemoryKind, MemoryRegion, PhysAddr};

/// Magic signature (`"NITROGEN"` in ASCII hex) verifying a valid [`BootInfo`] handoff.
pub const BOOT_INFO_MAGIC: u64 = 0x4E49_5452_4F47_454E;

/// Maximum number of memory map entries accepted during Stage-0 early boot.
pub const MAX_BOOT_MEMORY_REGIONS: usize = 32;

/// Target CPU architecture reported at boot handoff.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum BootArch {
    X86_64 = 1,
    AArch64 = 2,
    Unknown = 0,
}

/// Optional linear framebuffer descriptor handed off by firmware/bootloader.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct FramebufferInfo {
    pub base_addr: u64,
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub bits_per_pixel: u8,
}

/// Errors returned when validating bootloader handoff data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootError {
    InvalidMagic(u64),
    UnsupportedArch,
    RegionCountOutOfBounds(usize),
}

/// Fixed-size, `no_std`-friendly boot descriptor consumed by `nitrogen_kernel_main`.
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct BootInfo {
    pub magic: u64,
    pub arch: BootArch,
    pub soc: MobileSocProfile,
    pub dtb_addr: usize,
    pub region_count: usize,
    pub memory_regions: [MemoryRegion; MAX_BOOT_MEMORY_REGIONS],
    pub framebuffer: Option<FramebufferInfo>,
}

impl BootInfo {
    /// Creates a minimal, valid bootstrap [`BootInfo`] (smartphone-first defaults on ARM64).
    pub const fn minimal(arch: BootArch) -> Self {
        let base_addr = match arch {
            BootArch::AArch64 => 0x4008_0000,
            BootArch::X86_64 | BootArch::Unknown => 0x0010_0000,
        };
        let mut regions = [MemoryRegion::empty(); MAX_BOOT_MEMORY_REGIONS];
        regions[0] = MemoryRegion {
            base: PhysAddr::new(base_addr),
            length: 16 * 1024 * 1024,
            kind: MemoryKind::Usable,
        };
        Self {
            magic: BOOT_INFO_MAGIC,
            arch,
            soc: MobileSocProfile::Arm64MobileVirt,
            dtb_addr: 0,
            region_count: 1,
            memory_regions: regions,
            framebuffer: None,
        }
    }

    /// Creates a Smartphone ARM64 [`BootInfo`] carrying the bootloader's physical DTB address.
    pub const fn mobile_arm64(dtb_addr: usize, soc: MobileSocProfile) -> Self {
        let mut info = Self::minimal(BootArch::AArch64);
        info.dtb_addr = dtb_addr;
        info.soc = soc;
        info
    }

    /// Appends a physical memory region descriptor if capacity permits.
    pub fn push_region(&mut self, region: MemoryRegion) -> bool {
        if self.region_count >= MAX_BOOT_MEMORY_REGIONS {
            return false;
        }
        self.memory_regions[self.region_count] = region;
        self.region_count += 1;
        true
    }

    /// Returns the slice of valid memory regions populated by the bootloader.
    pub fn regions(&self) -> &[MemoryRegion] {
        let count = if self.region_count <= MAX_BOOT_MEMORY_REGIONS {
            self.region_count
        } else {
            MAX_BOOT_MEMORY_REGIONS
        };
        &self.memory_regions[..count]
    }

    /// Validates magic header, architecture support, and region bounds.
    pub fn validate(&self) -> Result<(), BootError> {
        if self.magic != BOOT_INFO_MAGIC {
            return Err(BootError::InvalidMagic(self.magic));
        }
        if matches!(self.arch, BootArch::Unknown) {
            return Err(BootError::UnsupportedArch);
        }
        if self.region_count > MAX_BOOT_MEMORY_REGIONS {
            return Err(BootError::RegionCountOutOfBounds(self.region_count));
        }
        Ok(())
    }
}
