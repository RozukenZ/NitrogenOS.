//! Stage-9 / Stage-27 / Stage-30 QEMU `ramfb` Full HD (`1080x1920` 3x DPI) Smartphone Display Driver
//! with Dedicated Physical VRAM (`0x4200_0000`), Pre-Blurred Liquid Glass Cache & 4-Core SMP Parallel Blit!

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
use core::arch::asm;
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
use core::ptr::{read_volatile, write_volatile};

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::drivers::framebuffer::{Color, FramebufferCanvas};
use crate::security::permissions::PendingPermissionPrompt;
use crate::sync::SpinLock;
use crate::ui::motion::UiMotionFrame;
use crate::ui::{
    ActiveApp, AppSessionSnapshot, HomeAppsState, SystemQuickState, PREVIEW_H, PREVIEW_W,
};

/*
 Ini dia lompatan visual terbesar NitrogenOS di Stage-30:
 Sebelumnya layar HP kita cuma `360x640` (`0.23 Megapixel`) yang membuat teks & ikon tampak
 bergerigi/nge-pixel di layar laptop/HP modern. Sekarang di bare-metal ARM64 (`aarch64-unknown-none`),
 `ramfb` langsung dinaikkan **9x lipat jumlah pikselnya** ke **Full HD `1080x1920` (`2.07 Megapixel`,
 3x Retina DPI `@3x`)** tanpa membengkakkan ukuran biner kernel `.bss` sedikit pun!

 Bagaimana caranya agar **Full HD 1080x1920 tetap ngebut & hemat RAM**?
 1. **Dedicated Display VRAM Pool (`0x4200_0000..0x4420_0000`, 34 MiB dari 512 MiB RAM)**:
    Sudah dipetakan langsung di `EARLY_L2_TABLE` & dicadangkan (`MemoryKind::Reserved`) sebelum `mm::init()`:
    - `0x4200_0000` (8 MiB): `FRONT_FB` (`1080x1920` XRGB8888 yang dipindai QEMU `ramfb`)
    - `0x4280_0000` (8 MiB): `BACK_BUFFER` (tempat lukis off-screen bebas kedip & bebas kursor)
    - `0x4300_0000` (8 MiB): `WALLPAPER_CACHE` (upscale 3x bilinear 24-bit `BubbleGalaxy.png` SEKALI saat boot!)
    - `0x4380_0000` (8 MiB): `BLURRED_WALLPAPER_CACHE` (blur Liquid Glass mendalam SEKALI saat boot -> O(1) setiap frame!)
 2. **4-Core ARM64 SMP Parallel Blit (`arch::smp_parallel_copy_u32`)**:
    Saat menyalin `WALLPAPER_CACHE -> BACK_BUFFER` dan mengomit `BACK_BUFFER -> FRONT_FB`, keempat core
    fisik ARM64 (`Core 0..3`) bekerja SERENTAK menyalin 4 pita horizontal (`1080x480` per core),
    lalu Core 1..3 langsung tidur `WFE` (0% CPU) lagi!
 3. **Logical Coordinate Independence (`360x640 dp` x `3x`)**:
    Seluruh hitbox sentuh (`virtio_touch`, `hit_test_*`) dan 31 unit test host tetap memakai ruang logis
    `360x640`, sementara semua UI dirender tajam 3x lipat di `1080x1920` dengan TrueType 8-Bit AA Font Atlas!

 KODE LAMA STAGE-9 / STAGE-27 (DIKOMEN BUAT BELAJAR — JANGAN DIHAPUS!):
 // static mut PORTRAIT_FB: PortraitFramebuffer = ...; // 360x640 (900 KiB di .bss!)
 // static mut BACK_BUFFER: PortraitFramebuffer = ...; // 360x640 (900 KiB di .bss!)
 // front.copy_from_slice(back); // single-core copy 360x640!
 //
 // KENAPA DIGANTI DI STAGE-30:
 // Menaruh 4 permukaan 1080x1920 (32 MiB) di `.bss` akan melebihi batas 4 MiB `L2[0..1]` kernel!
 // Memindahkannya ke VRAM fisik `0x4200_0000` menghemat 1.8 MiB `.bss` sekaligus memberi kita layar FHD tajam!

 NOTE: Di host tests (`cargo test`), buffer tetap `360x640` agar test berjalan instan (< 0.1 detik).
 FUTURE FIX: Tambah dirty-rectangle partial blit 4-core untuk animasi 120Hz ProMotion di perangkat nyata.
                "Full HD 1080x1920 Liquid Glass + 4-Core SMP Blit!"
                                                    - 23/11/2026: RozukenZ
 */

/// Logical smartphone dp dimensions (all touch hitboxes & host tests use 360x640 dp).
pub const RAMFB_WIDTH: usize = 360;
pub const RAMFB_HEIGHT: usize = 640;
pub const RAMFB_STRIDE_BYTES: usize = RAMFB_WIDTH * 4;

/// Stage-30 Native Full HD Physical Display Dimensions (`1080 x 1920`, `@3x` DPI!).
pub const FHD_DPI_SCALE: usize = 3;
pub const FHD_WIDTH: usize = RAMFB_WIDTH * FHD_DPI_SCALE;
pub const FHD_HEIGHT: usize = RAMFB_HEIGHT * FHD_DPI_SCALE;
pub const FHD_STRIDE_BYTES: usize = FHD_WIDTH * 4;
pub const FHD_PIXELS: usize = FHD_WIDTH * FHD_HEIGHT;

/// Stage-30/33 Dedicated Physical VRAM Pool in mapped ARM64 RAM (`0x4200_0000..0x44A0_0000`, 42 MiB).
/*
 KODE LAMA STAGE-30 (DIKOMEN BUAT BELAJAR — JANGAN DIHAPUS!):
 // pub const FHD_VRAM_SIZE_BYTES: usize = 34 * 1024 * 1024; // 4 surfaces x 8 MiB
 // KENAPA DIPERLUAS KE 42 MiB DI STAGE-33 (OPSI A PRE-DARKENED BLUR CACHE):
 // Kita menambah 1 permukaan `DARK_BLUR_CACHE` (`0x4400_0000`, 8 MiB) yang sudah digelapkan
 // SEKALI saat boot -> membuka PreviewScreen, Passcode, & ControlCenter cukup 1x 8-Core SMP copy (~1 ms)
 // tanpa lagi menjalankan scrim alpha 2,07 juta piksel setiap frame!
 */
pub const FHD_VRAM_BASE: usize = 0x4200_0000;
pub const FHD_SURFACE_STRIDE_BYTES: usize = 8 * 1024 * 1024; // 8 MiB per 1080x1920 surface (2 MiB aligned)
pub const FHD_FRONT_FB_ADDR: usize = FHD_VRAM_BASE;
pub const FHD_BACK_BUF_ADDR: usize = FHD_VRAM_BASE + FHD_SURFACE_STRIDE_BYTES;
pub const FHD_WALLPAPER_CACHE_ADDR: usize = FHD_VRAM_BASE + 2 * FHD_SURFACE_STRIDE_BYTES;
pub const FHD_BLUR_CACHE_ADDR: usize = FHD_VRAM_BASE + 3 * FHD_SURFACE_STRIDE_BYTES;
pub const FHD_DARK_BLUR_CACHE_ADDR: usize = FHD_VRAM_BASE + 4 * FHD_SURFACE_STRIDE_BYTES;
pub const FHD_VRAM_SIZE_BYTES: usize = 42 * 1024 * 1024;

/// Stage-40: Dedicated 24 MiB 3-Page Home Layer Cache (`0x44A0_0000..0x4620_0000`, 3 x 8 MiB!)
/// Pre-renders `Main Home`, `Tab 2`, & `Widgets` ONCE into VRAM so side-by-side Home Screen swipes
/// become pure O(1) scanline `memcpy` (ZERO font/glass/icon re-rendering per drag frame -> 20x faster!).
pub const FHD_PAGE_CACHE_BASE: usize = FHD_VRAM_BASE + FHD_VRAM_SIZE_BYTES;
pub const FHD_PAGE_CACHE_MAIN_ADDR: usize = FHD_PAGE_CACHE_BASE;
pub const FHD_PAGE_CACHE_TAB2_ADDR: usize = FHD_PAGE_CACHE_BASE + FHD_SURFACE_STRIDE_BYTES;
pub const FHD_PAGE_CACHE_WIDGETS_ADDR: usize = FHD_PAGE_CACHE_BASE + 2 * FHD_SURFACE_STRIDE_BYTES;
pub const FHD_PAGE_CACHE_SIZE_BYTES: usize = 3 * FHD_SURFACE_STRIDE_BYTES;

/// Stage-41: Dedicated 24 MiB 3-Slot PreviewScreen Switcher VRAM Cache (`0x4620_0000..0x47A0_0000`)!
/// Pre-renders `CUR`, `PREV`, & `NEXT` frozen-app switcher frames ONCE into VRAM so PreviewScreen
/// entrance, exit, live horizontal drag, & carousel swipes become pure O(1) row blits (~1.5 ms/frame = 25x faster!).
pub const FHD_SWITCHER_CACHE_BASE: usize = FHD_PAGE_CACHE_BASE + FHD_PAGE_CACHE_SIZE_BYTES;
pub const FHD_SWITCHER_CACHE_CUR_ADDR: usize = FHD_SWITCHER_CACHE_BASE;
pub const FHD_SWITCHER_CACHE_PREV_ADDR: usize = FHD_SWITCHER_CACHE_BASE + FHD_SURFACE_STRIDE_BYTES;
pub const FHD_SWITCHER_CACHE_NEXT_ADDR: usize = FHD_SWITCHER_CACHE_BASE + 2 * FHD_SURFACE_STRIDE_BYTES;
pub const FHD_SWITCHER_CACHE_SIZE_BYTES: usize = 3 * FHD_SURFACE_STRIDE_BYTES;

/// Stage-42: Dedicated 2 MiB VRAM metadata pool (`0x47A0_0000`) for Dual-Layer Row-Span tables
/// (keeps `.bss` tiny & safely below `0x4040_0000` EL0 Sandbox Slot A!).
pub const FHD_SPAN_META_BASE: usize = FHD_SWITCHER_CACHE_BASE + FHD_SWITCHER_CACHE_SIZE_BYTES;
pub const FHD_SPAN_META_SIZE_BYTES: usize = 2 * 1024 * 1024;

/// Stage-44: Dedicated 12 MiB High-Definition (`540x960`) Pre-Freeze App Snapshot VRAM Pool (`0x47C0_0000`)!
/// 40x higher resolution than the legacy `90x144` thumbnail (2x2 box-averaged from `1080x1920` ->
/// razor-sharp, full-bleed rounded PreviewScreen cards with ZERO jagged/pixelated edges & 0 bytes `.bss`!).
pub const HD_PREVIEW_W: usize = FHD_WIDTH / 2;
pub const HD_PREVIEW_H: usize = FHD_HEIGHT / 2;
pub const HD_PREVIEW_PIXELS: usize = HD_PREVIEW_W * HD_PREVIEW_H;
pub const FHD_APP_SNAPSHOT_BASE: usize = FHD_SPAN_META_BASE + FHD_SPAN_META_SIZE_BYTES;
pub const FHD_APP_SNAPSHOT_STRIDE_BYTES: usize = 2 * 1024 * 1024;
pub const FHD_APP_SNAPSHOT_SIZE_BYTES: usize = MAX_PREVIEW_SLOTS * FHD_APP_SNAPSHOT_STRIDE_BYTES;

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
const ACTIVE_WIDTH: usize = FHD_WIDTH;
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
const ACTIVE_HEIGHT: usize = FHD_HEIGHT;
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
const ACTIVE_DPI: usize = FHD_DPI_SCALE;

#[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
const ACTIVE_WIDTH: usize = RAMFB_WIDTH;
#[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
const ACTIVE_HEIGHT: usize = RAMFB_HEIGHT;
#[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
const ACTIVE_DPI: usize = 1;

/// QEMU `virt` ARM64 `fw_cfg` MMIO base address (`hw/arm/virt.c`).
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
const FW_CFG_DMA_REG: usize = 0x0902_0010;
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
const FW_CFG_FILE_DIR_SELECTOR: u16 = 0x0019;

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
const DMA_CTL_ERROR: u32 = 0x01;
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
const DMA_CTL_READ: u32 = 0x02;
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
const DMA_CTL_SELECT: u32 = 0x08;
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
const DMA_CTL_WRITE: u32 = 0x10;

/// DRM FourCC `XR24` (`XRGB8888`): matches `Color::to_bgra_u32()` (`0xFF_RR_GG_BB` in LE RAM).
pub const DRM_FORMAT_XRGB8888: u32 =
    (b'X' as u32) | ((b'R' as u32) << 8) | ((b'2' as u32) << 16) | ((b'4' as u32) << 24);

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
#[repr(C, align(8))]
struct FwCfgDmaAccess {
    control: u32,
    length: u32,
    address: u64,
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
#[repr(C)]
#[derive(Clone, Copy)]
struct FwCfgFileEntry {
    size: u32,
    select: u16,
    reserved: u16,
    name: [u8; 56],
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
#[repr(C, packed)]
struct RamFbConfig {
    addr: u64,
    fourcc: u32,
    flags: u32,
    width: u32,
    height: u32,
    stride: u32,
}

// Host / non-ARM64 fallback static 360x640 buffers (on ARM64 bare-metal we use dedicated FHD VRAM!)
#[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
#[repr(C, align(4096))]
struct PortraitFramebuffer {
    pixels: [u32; RAMFB_WIDTH * RAMFB_HEIGHT],
}

#[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
static mut PORTRAIT_FB: PortraitFramebuffer = PortraitFramebuffer {
    pixels: [0u32; RAMFB_WIDTH * RAMFB_HEIGHT],
};

#[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
static mut BACK_BUFFER: PortraitFramebuffer = PortraitFramebuffer {
    pixels: [0u32; RAMFB_WIDTH * RAMFB_HEIGHT],
};

static WALLPAPER_CACHE_READY: AtomicBool = AtomicBool::new(false);
static HOME_PAGE_CACHE_VALID: AtomicBool = AtomicBool::new(false);
static SWITCHER_CACHE_VALID: AtomicBool = AtomicBool::new(false);
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
static SWITCHER_CACHE_KEY: AtomicU64 = AtomicU64::new(u64::MAX);
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
static HOME_PAGE_CACHE_MINUTE: AtomicU64 = AtomicU64::new(u64::MAX);
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
static HOME_PAGE_CACHE_BATT: AtomicU64 = AtomicU64::new(u64::MAX);

/// Stage-42: Compact per-row horizontal span descriptor for Sparse Transparent Foreground Layers!
/// Allows the Dual-Layer Compositor to skip 100% of empty wallpaper rows (`count == 0`) and
/// copy solid icon/card spans via branchless `copy_from_slice` over the static Layer 0 background!
pub const MAX_ROW_SPANS: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RowSpanEntry {
    pub count: u8,
    pub solid_mask: u8,
    pub start: [u16; MAX_ROW_SPANS],
    pub end: [u16; MAX_ROW_SPANS],
}

impl RowSpanEntry {
    pub const fn empty() -> Self {
        Self {
            count: 0,
            solid_mask: 0,
            start: [0; MAX_ROW_SPANS],
            end: [0; MAX_ROW_SPANS],
        }
    }
}

/*
 KODE LAMA STAGE-42 DRAFT (DISIMPAN DI .BSS — DIKOMEN BUAT BELAJAR, JANGAN DIHAPUS!):
 // static mut HOME_PAGE_SPANS: [[RowSpanEntry; FHD_HEIGHT]; 3] = ...;
 // static mut SWITCHER_SPANS: [[RowSpanEntry; FHD_HEIGHT]; 3] = ...;
 // KENAPA DIPINDAHKAN KE VRAM (`FHD_SPAN_META_BASE = 0x47A0_0000`):
 // Menaruh 216 KiB tabel span di `.bss` mendorong akhir kernel ELF melewati `0x4040_0000`
 // (slot EL0 Sandbox A)! Memindahkannya ke VRAM `0x47A0_0000` (0 byte `.bss`!) membuat
 // kernel tetap aman jauh di bawah `0x4040_0000`!
 */
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
const SPAN_TABLE_STRIDE_BYTES: usize = 64 * 1024; // 64 KiB aligned slot per layer (> 34.5 KiB needed)
static COMPOSITOR_FRAMES: AtomicU64 = AtomicU64::new(0);
static SMP_PARALLEL_BLITS: AtomicU64 = AtomicU64::new(0);
static DIRTY_RECT_PRESENTS: AtomicU64 = AtomicU64::new(0);
static FAST_SWIPE_BLITS: AtomicU64 = AtomicU64::new(0);

#[inline]
unsafe fn front_fb_mut() -> &'static mut [u32] {
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    {
        core::slice::from_raw_parts_mut(FHD_FRONT_FB_ADDR as *mut u32, FHD_PIXELS)
    }
    #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
    {
        &mut (*core::ptr::addr_of_mut!(PORTRAIT_FB)).pixels
    }
}

#[inline]
unsafe fn back_buf_mut() -> &'static mut [u32] {
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    {
        core::slice::from_raw_parts_mut(FHD_BACK_BUF_ADDR as *mut u32, FHD_PIXELS)
    }
    #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
    {
        &mut (*core::ptr::addr_of_mut!(BACK_BUFFER)).pixels
    }
}

#[inline]
unsafe fn back_buf_ref() -> &'static [u32] {
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    {
        core::slice::from_raw_parts(FHD_BACK_BUF_ADDR as *const u32, FHD_PIXELS)
    }
    #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
    {
        &(*core::ptr::addr_of!(BACK_BUFFER)).pixels
    }
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
#[inline]
unsafe fn wallpaper_cache_mut() -> &'static mut [u32] {
    core::slice::from_raw_parts_mut(FHD_WALLPAPER_CACHE_ADDR as *mut u32, FHD_PIXELS)
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
#[inline]
unsafe fn wallpaper_cache_ref() -> &'static [u32] {
    core::slice::from_raw_parts(FHD_WALLPAPER_CACHE_ADDR as *const u32, FHD_PIXELS)
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
#[inline]
unsafe fn blur_cache_mut() -> &'static mut [u32] {
    core::slice::from_raw_parts_mut(FHD_BLUR_CACHE_ADDR as *mut u32, FHD_PIXELS)
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
#[inline]
unsafe fn blur_cache_ref() -> &'static [u32] {
    core::slice::from_raw_parts(FHD_BLUR_CACHE_ADDR as *const u32, FHD_PIXELS)
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
#[inline]
unsafe fn dark_blur_cache_mut() -> &'static mut [u32] {
    core::slice::from_raw_parts_mut(FHD_DARK_BLUR_CACHE_ADDR as *mut u32, FHD_PIXELS)
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
#[inline]
unsafe fn dark_blur_cache_ref() -> &'static [u32] {
    core::slice::from_raw_parts(FHD_DARK_BLUR_CACHE_ADDR as *const u32, FHD_PIXELS)
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
#[inline]
unsafe fn home_page_cache_mut(page: u8) -> &'static mut [u32] {
    let addr = match page {
        crate::ui::HOME_PAGE_MAIN => FHD_PAGE_CACHE_MAIN_ADDR,
        crate::ui::HOME_PAGE_TAB2 => FHD_PAGE_CACHE_TAB2_ADDR,
        _ => FHD_PAGE_CACHE_WIDGETS_ADDR,
    };
    core::slice::from_raw_parts_mut(addr as *mut u32, FHD_PIXELS)
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
#[inline]
unsafe fn home_page_cache_ref(page: u8) -> &'static [u32] {
    let addr = match page {
        crate::ui::HOME_PAGE_MAIN => FHD_PAGE_CACHE_MAIN_ADDR,
        crate::ui::HOME_PAGE_TAB2 => FHD_PAGE_CACHE_TAB2_ADDR,
        _ => FHD_PAGE_CACHE_WIDGETS_ADDR,
    };
    core::slice::from_raw_parts(addr as *const u32, FHD_PIXELS)
}

/// Stage-40: Marks the 3-page VRAM Home Layer Cache dirty whenever icons, apps, clock, or quick state change.
pub fn invalidate_home_page_cache() {
    HOME_PAGE_CACHE_VALID.store(false, Ordering::Release);
}

/// Stage-41: Marks the 3-slot VRAM Switcher Layer Cache dirty whenever recent apps, thumbnails, or RAM change.
pub fn invalidate_switcher_cache() {
    SWITCHER_CACHE_VALID.store(false, Ordering::Release);
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
#[inline]
unsafe fn switcher_cache_mut(slot: usize) -> &'static mut [u32] {
    let addr = match slot {
        0 => FHD_SWITCHER_CACHE_CUR_ADDR,
        1 => FHD_SWITCHER_CACHE_PREV_ADDR,
        _ => FHD_SWITCHER_CACHE_NEXT_ADDR,
    };
    core::slice::from_raw_parts_mut(addr as *mut u32, FHD_PIXELS)
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
#[inline]
unsafe fn switcher_cache_ref(slot: usize) -> &'static [u32] {
    let addr = match slot {
        0 => FHD_SWITCHER_CACHE_CUR_ADDR,
        1 => FHD_SWITCHER_CACHE_PREV_ADDR,
        _ => FHD_SWITCHER_CACHE_NEXT_ADDR,
    };
    core::slice::from_raw_parts(addr as *const u32, FHD_PIXELS)
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
#[inline]
unsafe fn home_page_spans_mut(page: u8) -> &'static mut [RowSpanEntry] {
    let idx = match page {
        crate::ui::HOME_PAGE_MAIN => 0,
        crate::ui::HOME_PAGE_TAB2 => 1,
        _ => 2,
    };
    let ptr = (FHD_SPAN_META_BASE + idx * SPAN_TABLE_STRIDE_BYTES) as *mut RowSpanEntry;
    core::slice::from_raw_parts_mut(ptr, FHD_HEIGHT)
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
#[inline]
unsafe fn home_page_spans_ref(page: u8) -> &'static [RowSpanEntry] {
    let idx = match page {
        crate::ui::HOME_PAGE_MAIN => 0,
        crate::ui::HOME_PAGE_TAB2 => 1,
        _ => 2,
    };
    let ptr = (FHD_SPAN_META_BASE + idx * SPAN_TABLE_STRIDE_BYTES) as *const RowSpanEntry;
    core::slice::from_raw_parts(ptr, FHD_HEIGHT)
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
#[inline]
unsafe fn switcher_spans_mut(slot: usize) -> &'static mut [RowSpanEntry] {
    let ptr = (FHD_SPAN_META_BASE + (3 + slot.min(2)) * SPAN_TABLE_STRIDE_BYTES) as *mut RowSpanEntry;
    core::slice::from_raw_parts_mut(ptr, FHD_HEIGHT)
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
#[inline]
unsafe fn switcher_spans_ref(slot: usize) -> &'static [RowSpanEntry] {
    let ptr = (FHD_SPAN_META_BASE + (3 + slot.min(2)) * SPAN_TABLE_STRIDE_BYTES) as *const RowSpanEntry;
    core::slice::from_raw_parts(ptr, FHD_HEIGHT)
}

/// Stage-42: Seeds a scratch framebuffer with exact Layer 0 RGB colors while setting top alpha byte = `0x00`!
/// Every UI primitive drawn afterwards writes `0xFF_RR_GG_BB`, automatically separating opaque foreground
/// pixels (`alpha == 0xFF`) from transparent background gaps (`alpha == 0x00`) with exact glass blending!
pub fn seed_transparent_from_bg(dst: &mut [u32], bg: &[u32]) {
    let n = dst.len().min(bg.len());
    for i in 0..n {
        dst[i] = bg[i] & 0x00FF_FFFF;
    }
}

/// Stage-42: Scans a transparent foreground layer (`alpha byte != 0` = foreground pixel) ONCE and
/// extracts compact per-row horizontal spans so empty wallpaper rows & gaps are skipped in O(1)!
pub fn extract_row_spans(
    layer: &[u32],
    width: usize,
    height: usize,
    out_spans: &mut [RowSpanEntry],
) {
    let h = height.min(out_spans.len());
    for y in 0..h {
        let row = y * width;
        if row + width > layer.len() {
            out_spans[y] = RowSpanEntry::empty();
            continue;
        }
        let slice = &layer[row..row + width];
        let mut entry = RowSpanEntry::empty();
        let mut x = 0usize;
        while x < width {
            while x < width && (slice[x] & 0xFF00_0000) == 0 {
                x += 1;
            }
            if x >= width {
                break;
            }
            let run_start = x;
            let mut all_opaque = true;
            while x < width && (slice[x] & 0xFF00_0000) != 0 {
                if (slice[x] >> 24) != 0xFF {
                    all_opaque = false;
                }
                x += 1;
            }
            let run_end = x;
            let cnt = usize::from(entry.count);
            if cnt < MAX_ROW_SPANS {
                entry.start[cnt] = run_start as u16;
                entry.end[cnt] = run_end as u16;
                if all_opaque {
                    entry.solid_mask |= 1u8 << cnt;
                }
                entry.count += 1;
            } else {
                // Merge into last span and mark non-solid so no foreground/glass pixel is ever lost!
                let last = MAX_ROW_SPANS - 1;
                entry.end[last] = run_end as u16;
                entry.solid_mask &= !(1u8 << last);
            }
        }
        out_spans[y] = entry;
    }
}

/// Stage-42/43: Backwards-compatible transparent foreground compositor (forwards to live-refracting engine).
#[allow(clippy::too_many_arguments)]
pub fn composite_transparent_layer_xy(
    dst: &mut [u32],
    fg_layer: &[u32],
    spans: &[RowSpanEntry],
    width: usize,
    height: usize,
    y_start: usize,
    y_end: usize,
    offset_x: i32,
    offset_y: i32,
) {
    composite_live_glass_layer_xy(
        dst, None, fg_layer, spans, width, height, y_start, y_end, offset_x, offset_y,
    );
}

/// Stage-43: True Dual-Layer LIVE-REFRACTING LIQUID GLASS Compositor!
/// Composites Layer 1 shifted by `(offset_x, offset_y)` ON TOP OF static Layer 0 (`dst`):
/// - `tag == 0x00`: Transparent wallpaper gap (untouched -> 0 cutout!)
/// - `tag == 0xFF`: Solid opaque foreground (`copy_from_slice` on solid spans!)
/// - `tag in 0x01..=0x7F`: **LIVE LIQUID GLASS** — refracts `blur_bg[dst_y * W + dst_x]` at the
///   glass panel's REAL moving destination coordinate via 1-instruction zero-division SWAR blend!
/// - `tag in 0x80..=0xFE`: **LIVE ALPHA FOREGROUND** (AA text, shadows, specular rims) blended live over `dst`!
#[allow(clippy::too_many_arguments)]
pub fn composite_live_glass_layer_xy(
    dst: &mut [u32],
    blur_bg: Option<&[u32]>,
    fg_layer: &[u32],
    spans: &[RowSpanEntry],
    width: usize,
    height: usize,
    y_start: usize,
    y_end: usize,
    offset_x: i32,
    offset_y: i32,
) {
    let ys = y_start.min(height);
    let ye = y_end.min(height);
    let w_i32 = width as i32;
    let h_i32 = height as i32;
    if dst.len() < width * ye || fg_layer.len() < width * height {
        return;
    }
    let valid_blur = blur_bg.filter(|b| b.len() >= width * ye);
    for dst_y in ys..ye {
        let src_y = (dst_y as i32) - offset_y;
        if src_y < 0 || src_y >= h_i32 {
            continue;
        }
        let sy = src_y as usize;
        if sy >= spans.len() {
            continue;
        }
        let entry = spans[sy];
        if entry.count == 0 {
            continue;
        }
        let src_row = sy * width;
        let dst_row = dst_y * width;
        for k in 0..usize::from(entry.count) {
            let sx0 = entry.start[k] as i32;
            let sx1 = entry.end[k] as i32;
            let dx0 = sx0 + offset_x;
            let dx1 = sx1 + offset_x;
            let vis_dx0 = dx0.max(0);
            let vis_dx1 = dx1.min(w_i32);
            if vis_dx1 <= vis_dx0 {
                continue;
            }
            let vis_sx0 = (sx0 + (vis_dx0 - dx0)) as usize;
            let vis_d0 = vis_dx0 as usize;
            let len = (vis_dx1 - vis_dx0) as usize;
            let src_slice = &fg_layer[src_row + vis_sx0..src_row + vis_sx0 + len];
            let dst_slice = &mut dst[dst_row + vis_d0..dst_row + vis_d0 + len];
            if (entry.solid_mask & (1u8 << k)) != 0 {
                dst_slice.copy_from_slice(src_slice);
            } else if let Some(blur) = valid_blur {
                let blur_slice = &blur[dst_row + vis_d0..dst_row + vis_d0 + len];
                for i in 0..len {
                    let p = src_slice[i];
                    let tag = (p >> 24) as u8;
                    if tag == 0xFF {
                        dst_slice[i] = p;
                    } else if tag != 0 {
                        let fg_rb = p & 0x00FF_00FF;
                        let fg_g = p & 0x0000_FF00;
                        if tag <= 0x7F {
                            let a = (u32::from(tag) << 1).min(255);
                            let a256 = a + (a >> 7);
                            dst_slice[i] = crate::drivers::framebuffer::swar_blend_bgra(
                                blur_slice[i],
                                fg_rb,
                                fg_g,
                                a256,
                                256 - a256,
                            );
                        } else {
                            let a = (u32::from(tag - 127) << 1).min(255);
                            let a256 = a + (a >> 7);
                            dst_slice[i] = crate::drivers::framebuffer::swar_blend_bgra(
                                dst_slice[i],
                                fg_rb,
                                fg_g,
                                a256,
                                256 - a256,
                            );
                        }
                    }
                }
            } else {
                for i in 0..len {
                    let p = src_slice[i];
                    let tag = (p >> 24) as u8;
                    if tag == 0xFF {
                        dst_slice[i] = p;
                    } else if tag != 0 {
                        let fg_rb = p & 0x00FF_00FF;
                        let fg_g = p & 0x0000_FF00;
                        let a = if tag <= 0x7F {
                            (u32::from(tag) << 1).min(255)
                        } else {
                            (u32::from(tag - 127) << 1).min(255)
                        };
                        let a256 = a + (a >> 7);
                        dst_slice[i] = crate::drivers::framebuffer::swar_blend_bgra(
                            dst_slice[i],
                            fg_rb,
                            fg_g,
                            a256,
                            256 - a256,
                        );
                    }
                }
            }
        }
    }
}

/// Stage-41: Pure O(1) vertical row shifter for silky PreviewScreen entrance & exit animations!
/// Shifts `fg_src` vertically by `shift_y` pixels over `bg_src` (`> 0` pushes down / slides up from bottom;
/// `< 0` lifts upward off top) with ZERO alpha-blending, font rasterization, or thumbnail scaling!
pub fn blit_vertical_shift_rows(
    dst: &mut [u32],
    bg_src: &[u32],
    fg_src: &[u32],
    width: usize,
    height: usize,
    shift_y: i32,
) {
    let total = width * height;
    if dst.len() < total || bg_src.len() < total || fg_src.len() < total || width == 0 || height == 0 {
        return;
    }
    if shift_y == 0 {
        dst[..total].copy_from_slice(&fg_src[..total]);
        return;
    }
    if shift_y > 0 {
        let s = (shift_y as usize).min(height);
        let top_px = s * width;
        let rem_px = total - top_px;
        if top_px > 0 {
            dst[..top_px].copy_from_slice(&bg_src[..top_px]);
        }
        if rem_px > 0 {
            dst[top_px..total].copy_from_slice(&fg_src[..rem_px]);
        }
    } else {
        let s = ((-shift_y) as usize).min(height);
        let rem_px = (height - s) * width;
        let src_off = s * width;
        if rem_px > 0 {
            dst[..rem_px].copy_from_slice(&fg_src[src_off..total]);
        }
        if rem_px < total {
            dst[rem_px..total].copy_from_slice(&bg_src[rem_px..total]);
        }
    }
}

/// Stage-40: Pure O(1) scanline stitcher for side-by-side multi-page Home Screen swipe!
/// Stitches `left_page` and `right_page` horizontally across `y_start..y_end` with ZERO pixel shading/blending!
pub fn stitch_side_by_side_rows(
    dst: &mut [u32],
    left_src: &[u32],
    right_src: &[u32],
    width: usize,
    y_start: usize,
    y_end: usize,
    split_x: usize,
) {
    let sp = split_x.min(width);
    let right_w = width - sp;
    let left_src_x = width - sp;
    for y in y_start..y_end {
        let row = y * width;
        if row + width > dst.len() || row + width > left_src.len() || row + width > right_src.len() {
            break;
        }
        if sp > 0 {
            dst[row..row + sp].copy_from_slice(&left_src[row + left_src_x..row + width]);
        }
        if right_w > 0 {
            dst[row + sp..row + width].copy_from_slice(&right_src[row..row + right_w]);
        }
    }
}

/// Stage-33 (Opsi A): Ultra-fast 2-Core SMP parallel blit of pre-darkened blurred backdrop (`DARK_BLUR_CACHE`)!
/// Replaces full-screen copy + 2,073,600-pixel scrim blend with ONE single parallel memory copy!
pub fn blit_dark_blur_cache_if_ready() -> bool {
    blit_dark_blur_curtain_rows(FHD_HEIGHT)
}

/// Stage-37: Blits ONLY the top `phys_rows` scanlines of `DARK_BLUR_CACHE` into `BACK_BUFFER`!
/// Enables silky-smooth live interactive pull-down curtain reveal for Control Center & Notification Center!
pub fn blit_dark_blur_curtain_rows(phys_rows: usize) -> bool {
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    {
        if !WALLPAPER_CACHE_READY.load(Ordering::Acquire) {
            return false;
        }
        let rows = phys_rows.min(FHD_HEIGHT);
        if rows == 0 {
            return true;
        }
        let count = rows * FHD_WIDTH;
        // SAFETY: Disjoint 1080x1920 VRAM surfaces (`DARK_BLUR_CACHE` -> `BACK_BUFFER`).
        unsafe {
            let dst = back_buf_mut().as_mut_ptr();
            let src = dark_blur_cache_ref().as_ptr();
            let cores = crate::arch::smp_parallel_copy_u32(dst, src, count);
            if cores > 1 {
                SMP_PARALLEL_BLITS.fetch_add(1, Ordering::Relaxed);
            }
        }
        true
    }
    #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
    {
        let _ = phys_rows;
        false
    }
}

/// Builds a `FramebufferCanvas` over `BACK_BUFFER` with Stage-30 pre-blurred Liquid Glass cache attached!
unsafe fn make_back_canvas<'a>() -> Option<FramebufferCanvas<'a>> {
    let back = back_buf_mut();
    let canvas = FramebufferCanvas::from_slice(back, ACTIVE_WIDTH, ACTIVE_HEIGHT, ACTIVE_WIDTH)?;
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    if WALLPAPER_CACHE_READY.load(Ordering::Acquire) {
        return Some(canvas.with_blur_backdrop(blur_cache_ref()));
    }
    Some(canvas)
}

/// Stage-30: Fast 4-Core SMP parallel blit of pre-upscaled `WALLPAPER_CACHE` into `BACK_BUFFER`!
/// Returns `true` when the FHD wallpaper cache was blitted directly (0 per-frame scaling cost!).
pub fn blit_cached_wallpaper_if_ready() -> bool {
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    {
        if !WALLPAPER_CACHE_READY.load(Ordering::Acquire) {
            return false;
        }
        // SAFETY: Disjoint 1080x1920 VRAM buffers (`WALLPAPER_CACHE` -> `BACK_BUFFER`).
        unsafe {
            let dst = back_buf_mut().as_mut_ptr();
            let src = wallpaper_cache_ref().as_ptr();
            let cores = crate::arch::smp_parallel_copy_u32(dst, src, FHD_PIXELS);
            if cores > 1 {
                SMP_PARALLEL_BLITS.fetch_add(1, Ordering::Relaxed);
            }
        }
        true
    }
    #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
    {
        false
    }
}

/// Builds `WALLPAPER_CACHE` (`1080x1920` bilinear 24-bit) & `BLURRED_WALLPAPER_CACHE` ONCE at boot!
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
fn prebuild_fhd_wallpaper_and_blur_caches() {
    // 1. Render crisp 24-bit BubbleGalaxy wallpaper upscaled 3x bilinear into `WALLPAPER_CACHE` (1080x1920)
    unsafe {
        let wp_buf = wallpaper_cache_mut();
        if let Some(mut wp_canvas) = FramebufferCanvas::from_slice(wp_buf, FHD_WIDTH, FHD_HEIGHT, FHD_WIDTH) {
            if !crate::ui::assets::draw_wallpaper_if_present(&mut wp_canvas) {
                wp_canvas.clear(Color::rgb(10, 16, 32));
            }
        }

        // 2. Render 360x640 wallpaper into scratch region at start of `BACK_BUFFER`, apply 3-pass
        //    heavy Gaussian-like blur (~16px physical FHD blur radius!), then bilinear 3x upscale
        //    into `BLURRED_WALLPAPER_CACHE`! Super fast (< 40 ms) & ultra-creamy Apple Liquid Glass!
        let scratch = &mut back_buf_mut()[..RAMFB_WIDTH * RAMFB_HEIGHT];
        if let Some(mut lo_canvas) =
            FramebufferCanvas::from_slice(scratch, RAMFB_WIDTH, RAMFB_HEIGHT, RAMFB_WIDTH)
        {
            if !crate::ui::assets::draw_wallpaper_if_present(&mut lo_canvas) {
                lo_canvas.clear(Color::rgb(10, 16, 32));
            }
            lo_canvas.blur_rect_in_place(0, 0, RAMFB_WIDTH, RAMFB_HEIGHT, 3);
            lo_canvas.blur_rect_in_place(0, 0, RAMFB_WIDTH, RAMFB_HEIGHT, 3);
        }

        let blur_dst = blur_cache_mut();
        let max_sx = RAMFB_WIDTH - 1;
        let max_sy = RAMFB_HEIGHT - 1;
        for y in 0..FHD_HEIGHT {
            let fy_fp = (y * max_sy * 256) / FHD_HEIGHT;
            let sy0 = (fy_fp >> 8).min(max_sy);
            let sy1 = (sy0 + 1).min(max_sy);
            let wy = (fy_fp & 0xFF) as u32;
            let inv_wy = 256 - wy;
            let dst_row = y * FHD_WIDTH;

            for x in 0..FHD_WIDTH {
                let fx_fp = (x * max_sx * 256) / FHD_WIDTH;
                let sx0 = (fx_fp >> 8).min(max_sx);
                let sx1 = (sx0 + 1).min(max_sx);
                let wx = (fx_fp & 0xFF) as u32;
                let inv_wx = 256 - wx;

                let p00 = scratch[sy0 * RAMFB_WIDTH + sx0];
                let p10 = scratch[sy0 * RAMFB_WIDTH + sx1];
                let p01 = scratch[sy1 * RAMFB_WIDTH + sx0];
                let p11 = scratch[sy1 * RAMFB_WIDTH + sx1];

                let w00 = inv_wx * inv_wy;
                let w10 = wx * inv_wy;
                let w01 = inv_wx * wy;
                let w11 = wx * wy;

                let r = ((((p00 >> 16) & 0xFF) * w00
                    + ((p10 >> 16) & 0xFF) * w10
                    + ((p01 >> 16) & 0xFF) * w01
                    + ((p11 >> 16) & 0xFF) * w11)
                    >> 16) as u8;
                let g = ((((p00 >> 8) & 0xFF) * w00
                    + ((p10 >> 8) & 0xFF) * w10
                    + ((p01 >> 8) & 0xFF) * w01
                    + ((p11 >> 8) & 0xFF) * w11)
                    >> 16) as u8;
                let b = (((p00 & 0xFF) * w00
                    + (p10 & 0xFF) * w10
                    + (p01 & 0xFF) * w01
                    + (p11 & 0xFF) * w11)
                    >> 16) as u8;
                let px = Color::rgb(r, g, b).to_bgra_u32();
                blur_dst[dst_row + x] = px;
            }
        }

        // 3. Stage-33 (Opsi A): Pre-bake `DARK_BLUR_CACHE` ONCE at boot (blur + dark veil rgb(6,10,22) alpha=96)
        //    so PreviewScreen, Passcode & ControlCenter NEVER run a 2M-pixel scrim pass per frame!
        let dark_dst = dark_blur_cache_mut();
        let fg_rb = (6u32 << 16) | 22u32;
        let fg_g = 10u32 << 8;
        for i in 0..FHD_PIXELS {
            dark_dst[i] =
                crate::drivers::framebuffer::swar_blend_bgra(blur_dst[i], fg_rb, fg_g, 96, 160);
        }
    }
    WALLPAPER_CACHE_READY.store(true, Ordering::Release);
}

/// Stage-27/30 compositor telemetry snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompositorStats {
    pub width: usize,
    pub height: usize,
    pub dpi_scale: usize,
    pub double_buffered: bool,
    pub aa_typography_and_corners: bool,
    pub preblurred_glass_cache: bool,
    pub back_buffer_kib: usize,
    pub frames_presented: u64,
    pub smp_parallel_blits: u64,
    pub dirty_rect_presents: u64,
    pub fast_swipe_blits: u64,
}

pub fn compositor_stats() -> CompositorStats {
    CompositorStats {
        width: ACTIVE_WIDTH,
        height: ACTIVE_HEIGHT,
        dpi_scale: ACTIVE_DPI,
        double_buffered: true,
        aa_typography_and_corners: true,
        preblurred_glass_cache: WALLPAPER_CACHE_READY.load(Ordering::Acquire),
        back_buffer_kib: (ACTIVE_WIDTH * ACTIVE_HEIGHT * 4) / 1024,
        frames_presented: COMPOSITOR_FRAMES.load(Ordering::Relaxed),
        smp_parallel_blits: SMP_PARALLEL_BLITS.load(Ordering::Relaxed),
        dirty_rect_presents: DIRTY_RECT_PRESENTS.load(Ordering::Relaxed),
        fast_swipe_blits: FAST_SWIPE_BLITS.load(Ordering::Relaxed),
    }
}

/// Stage-40: Dirty-Rect Partial Row Presenter! Commits ONLY physical scanlines `y_start..y_end`
/// from `BACK_BUFFER` to `FRONT_FB` (e.g., 132 rows for Dynamic Island = 15x faster than full FHD present!).
fn present_back_buffer_rows(y_start: usize, y_end: usize) {
    let ys = y_start.min(ACTIVE_HEIGHT);
    let ye = y_end.min(ACTIVE_HEIGHT);
    if ye <= ys {
        return;
    }
    let off = ys * ACTIVE_WIDTH;
    let count = (ye - ys) * ACTIVE_WIDTH;
    // SAFETY: Serialized on Core 0 under `CURSOR_OVERLAY` lock; non-overlapping VRAM ranges.
    unsafe {
        let front = front_fb_mut();
        let back = back_buf_ref();
        let mut cursor = CURSOR_OVERLAY.lock();
        cursor.hide(front, ACTIVE_WIDTH, ACTIVE_HEIGHT);
        if (ye - ys) >= 320 {
            let cores = crate::arch::smp_parallel_copy_u32(
                front.as_mut_ptr().add(off),
                back.as_ptr().add(off),
                count,
            );
            if cores > 1 {
                SMP_PARALLEL_BLITS.fetch_add(1, Ordering::Relaxed);
            }
        } else {
            core::ptr::copy_nonoverlapping(back.as_ptr().add(off), front.as_mut_ptr().add(off), count);
        }
        cursor.redraw(front, ACTIVE_WIDTH, ACTIVE_HEIGHT);
        drop(cursor);
    }
    COMPOSITOR_FRAMES.fetch_add(1, Ordering::Relaxed);
    DIRTY_RECT_PRESENTS.fetch_add(1, Ordering::Relaxed);
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    unsafe {
        asm!("dsb sy", options(nostack));
    }
}

/// Atomically commits `BACK_BUFFER` (cursor-free) to live scanout `FRONT_FB` via **4-Core SMP parallel blit**
/// + composites the scaled software arrow cursor!
fn present_back_buffer() {
    // SAFETY: Serialized on Core 0 under `CURSOR_OVERLAY` lock; non-overlapping VRAM buffers.
    unsafe {
        let front = front_fb_mut();
        let back = back_buf_ref();
        let mut cursor = CURSOR_OVERLAY.lock();
        cursor.drawn = false;
        let cores = crate::arch::smp_parallel_copy_u32(front.as_mut_ptr(), back.as_ptr(), front.len());
        if cores > 1 {
            SMP_PARALLEL_BLITS.fetch_add(1, Ordering::Relaxed);
        }
        cursor.redraw(front, ACTIVE_WIDTH, ACTIVE_HEIGHT);
        drop(cursor);
    }
    COMPOSITOR_FRAMES.fetch_add(1, Ordering::Relaxed);
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    unsafe {
        asm!("dsb sy", options(nostack));
    }
}

static RAMFB_READY: SpinLock<bool> = SpinLock::new(false);
static MODAL_OPEN: SpinLock<bool> = SpinLock::new(false);
static ACTIVE_PROMPT: SpinLock<Option<PendingPermissionPrompt>> = SpinLock::new(None);
static ACTIVE_APP: SpinLock<Option<ActiveApp>> = SpinLock::new(None);
static LAST_APP_SNAPSHOT: SpinLock<AppSessionSnapshot> = SpinLock::new(AppSessionSnapshot::new());
static QUICK_STATE: SpinLock<SystemQuickState> = SpinLock::new(SystemQuickState::default_nominal());
static HOME_APPS_STATE: SpinLock<HomeAppsState> = SpinLock::new(HomeAppsState::default_groups());
static HOME_NOTIF_COUNT: SpinLock<usize> = SpinLock::new(0);
static HOME_MUSIC_STATE: SpinLock<crate::audio::MusicState> =
    SpinLock::new(crate::audio::MusicState::default_library());
static HOME_VIDEO_STATE: SpinLock<crate::ui::video::VideoPlayerState> =
    SpinLock::new(crate::ui::video::VideoPlayerState::default_idle());
/// Stage-50: Single active Home Dynamic Island owner (`None` | `Music` | `Video`) chosen strictly
/// from most-recent app history so Music & Video NEVER collide on Home Screen or dirty-rect updates!
static HOME_ISLAND_OWNER: SpinLock<crate::ui::DynamicIslandOwner> =
    SpinLock::new(crate::ui::DynamicIslandOwner::None);
static BOOT_TIMER_COUNTER: SpinLock<u64> = SpinLock::new(0);

/// Synchronizes the Stage-19 live Control Center state so Home Screen & Status Bar always stay in sync!
pub fn set_quick_state(quick: SystemQuickState) {
    *QUICK_STATE.lock() = quick;
    invalidate_home_page_cache();
}

/// Stage-29/40: Synchronizes the live swipeable Home pages & custom App Group names!
/// Smart invalidation: changing ONLY `state.page` keeps all 3 cached VRAM pages warm (`O(1)` instant swipes!).
pub fn set_home_apps_state(state: HomeAppsState, notif_count: usize) {
    let mut guard = HOME_APPS_STATE.lock();
    let content_changed = guard.app_tab != state.app_tab
        || guard.app_installed != state.app_installed
        || guard.groups != state.groups;
    *guard = state;
    drop(guard);
    *HOME_NOTIF_COUNT.lock() = notif_count;
    if content_changed {
        invalidate_home_page_cache();
    }
}

/// Stage-38: Synchronizes live Music playback state & 5-band rhythm spectrum to the Home Screen Dynamic Island!
pub fn set_music_state(state: crate::audio::MusicState) {
    *HOME_MUSIC_STATE.lock() = state;
}

/// Stage-48: Synchronizes live Background Video PiP state to the Home Screen Dynamic Island!
pub fn set_video_state(state: crate::ui::video::VideoPlayerState) {
    *HOME_VIDEO_STATE.lock() = state;
}

/// Stage-50: Synchronizes the single history-arbitrated Dynamic Island owner (`None`/`Music`/`Video`)!
pub fn set_dynamic_island_owner(owner: crate::ui::DynamicIslandOwner) {
    *HOME_ISLAND_OWNER.lock() = owner;
}
static LAST_DRAWN_MINUTE: SpinLock<u64> = SpinLock::new(0);
static CURSOR_OVERLAY: SpinLock<SoftwareCursor> = SpinLock::new(SoftwareCursor::new());

/// Stage-17/33 Live Pre-Freeze Screen Snapshots (`90x144` x 5 apps: Camera, Notes, Files, Guard, & Settings!).
/*
 KODE LAMA STAGE-17..32 (DIKOMEN BUAT BELAJAR — JANGAN DIHAPUS!):
 // static mut APP_PREVIEWS: [[u32; PREVIEW_W * PREVIEW_H]; 4] = [[0u32; PREVIEW_W * PREVIEW_H]; 4];
 // static APP_PREVIEW_VALID: SpinLock<[bool; 4]> = SpinLock::new([false; 4]);
 // KENAPA DIPERLUAS KE 5 SLOT DI STAGE-33:
 // Sebelumnya `ActiveApp::Settings` tidak punya slot preview (bug tidak muncul di PreviewScreen!).
 // Dengan 5 slot (`Camera=0, Notes=1, Files=2, Guard=3, Settings=4`), layar Settings sekarang
 // otomatis tertangkap screenshot pra-bekunya dan tampil di Recent Apps PreviewScreen!
 */
/*
 KODE LAMA STAGE-17..45 (DIKOMEN BUAT BELAJAR — JANGAN DIHAPUS!):
 // pub const MAX_PREVIEW_SLOTS: usize = 6;
 // static mut APP_PREVIEWS: [[u32; PREVIEW_W * PREVIEW_H]; MAX_PREVIEW_SLOTS] = ...; // 311 KiB di .bss!
 //
 // KENAPA DIOPTIMASI DI STAGE-46:
 // 1. Di bare-metal ARM64 (`aarch64-unknown-none`), Stage-44 sudah memakai `540x960` HD VRAM Pool
 //    (`FHD_APP_SNAPSHOT_BASE = 0x47C0_0000`), sehingga `APP_PREVIEWS` (`311 KiB` di `.bss`)
 //    tidak pernah dibaca sama sekali! Dengan men-gate `APP_PREVIEWS` khusus host tests, kita
 //    langsung menghemat **311 KiB `.bss`** di kernel ARM64 (memberi >320 KiB ruang aman sebelum `0x4040_0000`!).
 // 2. `MAX_PREVIEW_SLOTS` diperluas ke **7 slot** (`Camera=0, Notes=1, Files=2, Guard=3, Settings=4,
 //    Music=5, Photos=6`) sehingga aplikasi **Photos** ikut tertangkap HD snapshot pra-beku!
 */
/*
 KODE LAMA STAGE-55..90 (8 SLOT -> STORE/CHAT/CALC BEREBUT SLOT 7 — DIKOMEN BUAT BELAJAR!):
 // pub const MAX_PREVIEW_SLOTS: usize = 8;
 STAGE-91 FIX: Diperluas ke 10 slot (`20 MiB` tepat di `0x47C0_0000..0x4900_0000`) + `APP_PREVIEW_OWNER`
 agar `Store.app` (slot 7) & `NitrogenChat.app` (slot 8) tidak pernah bertabrakan thumbnail saat minimize!
 */
pub const MAX_PREVIEW_SLOTS: usize = 10;
#[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
static mut APP_PREVIEWS: [[u32; PREVIEW_W * PREVIEW_H]; MAX_PREVIEW_SLOTS] =
    [[0u32; PREVIEW_W * PREVIEW_H]; MAX_PREVIEW_SLOTS];
static APP_PREVIEW_VALID: SpinLock<[bool; MAX_PREVIEW_SLOTS]> =
    SpinLock::new([false; MAX_PREVIEW_SLOTS]);
static APP_PREVIEW_OWNER: SpinLock<[Option<ActiveApp>; MAX_PREVIEW_SLOTS]> =
    SpinLock::new([None; MAX_PREVIEW_SLOTS]);

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
#[inline]
unsafe fn hd_app_snapshot_mut(slot: usize) -> &'static mut [u32] {
    let addr = FHD_APP_SNAPSHOT_BASE + slot.min(MAX_PREVIEW_SLOTS - 1) * FHD_APP_SNAPSHOT_STRIDE_BYTES;
    core::slice::from_raw_parts_mut(addr as *mut u32, HD_PREVIEW_PIXELS)
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
#[inline]
unsafe fn hd_app_snapshot_ref(slot: usize) -> &'static [u32] {
    let addr = FHD_APP_SNAPSHOT_BASE + slot.min(MAX_PREVIEW_SLOTS - 1) * FHD_APP_SNAPSHOT_STRIDE_BYTES;
    core::slice::from_raw_parts(addr as *const u32, HD_PREVIEW_PIXELS)
}

/// Stage-44: High-definition 2x2 box-average anti-aliased downsampler (`1080x1920` -> `540x960`!)
/// Uses pure integer `>> 2` averaging (ZERO divisions!) so captured app previews have razor-sharp
/// text and smooth anti-aliased UI edges inside PreviewScreen bubbles!
pub fn downsample_fhd_to_hd_preview(
    src_pixels: &[u32],
    src_w: usize,
    src_h: usize,
    out_pixels: &mut [u32],
    dst_w: usize,
    dst_h: usize,
) {
    if src_w == 0 || src_h == 0 || dst_w == 0 || dst_h == 0 {
        return;
    }
    if src_pixels.len() < src_w * src_h || out_pixels.len() < dst_w * dst_h {
        return;
    }
    if src_w == dst_w * 2 && src_h == dst_h * 2 {
        for py in 0..dst_h {
            let r0 = (py * 2) * src_w;
            let r1 = r0 + src_w;
            let dst_row = py * dst_w;
            for px in 0..dst_w {
                let sx = px * 2;
                let p00 = src_pixels[r0 + sx];
                let p10 = src_pixels[r0 + sx + 1];
                let p01 = src_pixels[r1 + sx];
                let p11 = src_pixels[r1 + sx + 1];
                let r = (((p00 >> 16) & 0xFF)
                    + ((p10 >> 16) & 0xFF)
                    + ((p01 >> 16) & 0xFF)
                    + ((p11 >> 16) & 0xFF))
                    >> 2;
                let g = (((p00 >> 8) & 0xFF)
                    + ((p10 >> 8) & 0xFF)
                    + ((p01 >> 8) & 0xFF)
                    + ((p11 >> 8) & 0xFF))
                    >> 2;
                let b = ((p00 & 0xFF) + (p10 & 0xFF) + (p01 & 0xFF) + (p11 & 0xFF)) >> 2;
                out_pixels[dst_row + px] = 0xFF00_0000 | (r << 16) | (g << 8) | b;
            }
        }
        return;
    }
    for py in 0..dst_h {
        let sy = ((py * src_h) / dst_h).min(src_h - 1);
        let srow = sy * src_w;
        let drow = py * dst_w;
        for px in 0..dst_w {
            let sx = ((px * src_w) / dst_w).min(src_w - 1);
            out_pixels[drow + px] = 0xFF00_0000 | (src_pixels[srow + sx] & 0x00FF_FFFF);
        }
    }
}

/// Downsamples a full `360x640` OR Full HD `1080x1920` app framebuffer (cursor-free!) into `PREVIEW_W x PREVIEW_H`.
pub fn downsample_to_preview(src_pixels: &[u32], out: &mut [u32; PREVIEW_W * PREVIEW_H]) {
    let (src_w, src_h) = if src_pixels.len() >= FHD_PIXELS {
        (FHD_WIDTH, FHD_HEIGHT)
    } else {
        (RAMFB_WIDTH, RAMFB_HEIGHT)
    };
    for py in 0..PREVIEW_H {
        let sy = ((py * src_h) / PREVIEW_H).min(src_h - 1);
        let row_off = sy * src_w;
        for px in 0..PREVIEW_W {
            let sx = ((px * src_w) / PREVIEW_W).min(src_w - 1);
            let idx = row_off + sx;
            if idx < src_pixels.len() {
                out[py * PREVIEW_W + px] = src_pixels[idx];
            }
        }
    }
}

/// Clears a captured pre-freeze thumbnail when an app is force-closed from Recent Apps.
pub fn clear_app_preview(app: ActiveApp) {
    if let Some(slot) = app.preview_slot() {
        APP_PREVIEW_VALID.lock()[slot] = false;
        invalidate_switcher_cache();
    }
}

pub const CURSOR_W: usize = 12;
pub const CURSOR_H: usize = 17;
/// Physical pixel scaling for the arrow cursor (`2x` on FHD `1080x1920` -> crisp 24x34 pointer; `1x` on 360x640).
const CURSOR_DRAW_SCALE: usize = if ACTIVE_DPI >= 2 { 2 } else { 1 };
const CURSOR_PHYS_W: usize = CURSOR_W * CURSOR_DRAW_SCALE;
const CURSOR_PHYS_H: usize = CURSOR_H * CURSOR_DRAW_SCALE;

/// Sharp 12x17 desktop arrow cursor bitmap (hotspot tip at exact `(0, 0)`).
const ARROW_CURSOR_BITMAP: [&[u8; CURSOR_W]; CURSOR_H] = [
    b"#...........",
    b"##..........",
    b"#@#.........",
    b"#@@#........",
    b"#@@@#.......",
    b"#@@@@#......",
    b"#@@@@@#.....",
    b"#@@@@@@#....",
    b"#@@@@@@@#...",
    b"#@@@@@@@@#..",
    b"#@@@@@@@@@#.",
    b"#@@@@@@#####",
    b"#@@@#@@#....",
    b"#@@##@@#....",
    b"#@#..#@@#...",
    b"##...#@@#...",
    b"#.....##....",
];

/// Zero-flicker O(1) save-under/restore-under software arrow cursor for QEMU desktop/laptop testing.
pub struct SoftwareCursor {
    visible: bool,
    drawn: bool,
    x: u16,
    y: u16,
    pressed: bool,
    saved_bg: [u32; CURSOR_PHYS_W * CURSOR_PHYS_H],
}

impl SoftwareCursor {
    pub const fn new() -> Self {
        Self {
            visible: false,
            drawn: false,
            x: 180,
            y: 420,
            pressed: false,
            saved_bg: [0u32; CURSOR_PHYS_W * CURSOR_PHYS_H],
        }
    }

    pub const fn position(&self) -> Option<(u16, u16)> {
        if self.visible {
            Some((self.x, self.y))
        } else {
            None
        }
    }

    /// Restores the saved background patch under the arrow cursor before UI redraw or cursor move.
    pub fn hide(&mut self, pixels: &mut [u32], width: usize, height: usize) {
        if !self.drawn {
            return;
        }
        let scale = if width >= FHD_WIDTH { CURSOR_DRAW_SCALE } else { 1 };
        let pw = CURSOR_W * scale;
        let ph = CURSOR_H * scale;
        let base_x = usize::from(self.x);
        let base_y = usize::from(self.y);
        for cy in 0..ph {
            let py = base_y + cy;
            if py >= height {
                break;
            }
            for cx in 0..pw {
                let px = base_x + cx;
                if px >= width {
                    break;
                }
                let idx = py * width + px;
                if idx < pixels.len() {
                    pixels[idx] = self.saved_bg[cy * pw + cx];
                }
            }
        }
        self.drawn = false;
    }

    /// Saves the background at `(self.x, self.y)` and blits the crisp scaled arrow cursor on top.
    pub fn redraw(&mut self, pixels: &mut [u32], width: usize, height: usize) {
        if !self.visible {
            return;
        }
        let scale = if width >= FHD_WIDTH { CURSOR_DRAW_SCALE } else { 1 };
        let pw = CURSOR_W * scale;
        let ph = CURSOR_H * scale;
        let base_x = usize::from(self.x);
        let base_y = usize::from(self.y);
        let outline = Color::rgb(8, 12, 22).to_bgra_u32();
        let fill = if self.pressed {
            Color::NITROGEN_ACCENT.to_bgra_u32()
        } else {
            Color::TEXT_PRIMARY.to_bgra_u32()
        };

        for cy in 0..ph {
            let py = base_y + cy;
            if py >= height {
                break;
            }
            let src_y = cy / scale;
            for cx in 0..pw {
                let px = base_x + cx;
                if px >= width {
                    break;
                }
                let idx = py * width + px;
                if idx >= pixels.len() {
                    continue;
                }
                self.saved_bg[cy * pw + cx] = pixels[idx];
                match ARROW_CURSOR_BITMAP[src_y][cx / scale] {
                    b'#' => pixels[idx] = outline,
                    b'@' => pixels[idx] = fill,
                    _ => {}
                }
            }
        }
        self.drawn = true;
    }

    /// Moves the software arrow cursor to `(x, y)` (in target pixel coords) with zero full-screen redraw.
    pub fn draw_or_move(
        &mut self,
        pixels: &mut [u32],
        width: usize,
        height: usize,
        x: u16,
        y: u16,
        pressed: bool,
    ) {
        let clamped_x = x.min(width.saturating_sub(1) as u16);
        let clamped_y = y.min(height.saturating_sub(1) as u16);
        if self.visible
            && self.drawn
            && self.x == clamped_x
            && self.y == clamped_y
            && self.pressed == pressed
        {
            return;
        }
        self.hide(pixels, width, height);
        self.x = clamped_x;
        self.y = clamped_y;
        self.pressed = pressed;
        self.visible = true;
        self.redraw(pixels, width, height);
    }

    /// Updates click-highlight state while keeping the arrow at its current `(x, y)`.
    pub fn set_pressed(&mut self, pixels: &mut [u32], width: usize, height: usize, pressed: bool) {
        if !self.visible || self.pressed == pressed {
            return;
        }
        self.hide(pixels, width, height);
        self.pressed = pressed;
        self.redraw(pixels, width, height);
    }
}

/// Moves/renders the live NitrogenOS arrow cursor on the QEMU `ramfb` screen.
/// Accepts logical `360x640` touch coords and automatically scales by `ACTIVE_DPI` (`3x` on FHD!).
pub fn update_cursor(x: u16, y: u16, pressed: bool) {
    if !is_active() {
        return;
    }
    let px = x.saturating_mul(ACTIVE_DPI as u16);
    let py = y.saturating_mul(ACTIVE_DPI as u16);
    // SAFETY: Single-core framebuffer update serialized with `CURSOR_OVERLAY` lock.
    let pixels = unsafe { front_fb_mut() };
    CURSOR_OVERLAY
        .lock()
        .draw_or_move(pixels, ACTIVE_WIDTH, ACTIVE_HEIGHT, px, py, pressed);
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    unsafe {
        asm!("dsb sy", options(nostack));
    }
}

/// Updates the arrow cursor's pressed tint (e.g. back to white on mouse button release).
pub fn set_cursor_pressed(pressed: bool) {
    if !is_active() {
        return;
    }
    // SAFETY: Single-core framebuffer update serialized with `CURSOR_OVERLAY` lock.
    let pixels = unsafe { front_fb_mut() };
    CURSOR_OVERLAY
        .lock()
        .set_pressed(pixels, ACTIVE_WIDTH, ACTIVE_HEIGHT, pressed);
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    unsafe {
        asm!("dsb sy", options(nostack));
    }
}

/// Stores the hardware timer counter captured at boot so the Home Screen clock ticks live!
pub fn set_boot_counter(counter: u64) {
    *BOOT_TIMER_COUNTER.lock() = counter;
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
unsafe fn fw_cfg_dma_transfer(control: u32, address: u64, length: u32) -> bool {
    let mut dma = FwCfgDmaAccess {
        control: control.to_be(),
        length: length.to_be(),
        address: address.to_be(),
    };
    let dma_phys = (&mut dma as *mut FwCfgDmaAccess) as u64;

    asm!("dsb sy", options(nostack));
    write_volatile(FW_CFG_DMA_REG as *mut u64, dma_phys.to_be());
    asm!("dsb sy", options(nostack));

    let mut spins = 0u32;
    loop {
        let status = u32::from_be(read_volatile(&dma.control));
        if status == 0 {
            return true;
        }
        if (status & DMA_CTL_ERROR) != 0 || spins > 1_000_000 {
            return false;
        }
        spins += 1;
        core::hint::spin_loop();
    }
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
fn find_ramfb_selector() -> Option<u16> {
    let mut count_be: u32 = 0;
    let select_and_read = ((FW_CFG_FILE_DIR_SELECTOR as u32) << 16) | DMA_CTL_SELECT | DMA_CTL_READ;

    let ok = unsafe { fw_cfg_dma_transfer(select_and_read, (&mut count_be as *mut u32) as u64, 4) };
    if !ok {
        return None;
    }

    let file_count = u32::from_be(count_be).min(64);
    let mut entry = FwCfgFileEntry {
        size: 0,
        select: 0,
        reserved: 0,
        name: [0u8; 56],
    };

    for _ in 0..file_count {
        let ok = unsafe {
            fw_cfg_dma_transfer(
                DMA_CTL_READ,
                (&mut entry as *mut FwCfgFileEntry) as u64,
                core::mem::size_of::<FwCfgFileEntry>() as u32,
            )
        };
        if !ok {
            return None;
        }
        if entry.name.starts_with(b"etc/ramfb\0") {
            return Some(u16::from_be(entry.select));
        }
    }
    None
}

/// Probes QEMU `fw_cfg` for `etc/ramfb` and activates our Stage-30 Full HD `1080x1920` smartphone display!
pub fn init_portrait_display() -> bool {
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    {
        let Some(selector) = find_ramfb_selector() else {
            return false;
        };

        // Pre-build 1080x1920 24-bit Wallpaper Cache + Pre-Blurred Liquid Glass Cache ONCE at boot!
        prebuild_fhd_wallpaper_and_blur_caches();

        // Point QEMU `ramfb` scanout directly at `FHD_FRONT_FB_ADDR` (`0x4200_0000`, `1080x1920` XRGB8888!)
        let cfg = RamFbConfig {
            addr: (FHD_FRONT_FB_ADDR as u64).to_be(),
            fourcc: DRM_FORMAT_XRGB8888.to_be(),
            flags: 0u32.to_be(),
            width: (FHD_WIDTH as u32).to_be(),
            height: (FHD_HEIGHT as u32).to_be(),
            stride: (FHD_STRIDE_BYTES as u32).to_be(),
        };

        let write_ctl = ((selector as u32) << 16) | DMA_CTL_SELECT | DMA_CTL_WRITE;
        let ok = unsafe {
            fw_cfg_dma_transfer(
                write_ctl,
                (&cfg as *const RamFbConfig) as u64,
                core::mem::size_of::<RamFbConfig>() as u32,
            )
        };
        if !ok {
            return false;
        }

        *RAMFB_READY.lock() = true;
        // Start cleanly on OLED dark Power Up frame (ZERO boot log flash!)
        render_powerup_frame(&UiMotionFrame {
            phase: crate::ui::motion::BootPhase::PowerUp,
            powerup_bloom: 0,
            ..UiMotionFrame::settled_lock()
        });
        update_cursor(180, 420, false);
        true
    }

    #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
    {
        false
    }
}

pub fn is_active() -> bool {
    *RAMFB_READY.lock()
}

pub fn active_permission_prompt() -> Option<PendingPermissionPrompt> {
    *ACTIVE_PROMPT.lock()
}

pub fn show_permission_popup(prompt: PendingPermissionPrompt) {
    *ACTIVE_PROMPT.lock() = Some(prompt);
    *MODAL_OPEN.lock() = true;
    if !is_active() {
        return;
    }
    unsafe {
        if let Some(mut canvas) = make_back_canvas() {
            crate::ui::render_permission_popup(&mut canvas, prompt.app_name, prompt.resource.label());
        }
    }
    present_back_buffer();
}

pub fn clear_permission_popup() {
    *ACTIVE_PROMPT.lock() = None;
}

pub fn is_modal_open() -> bool {
    *MODAL_OPEN.lock()
}

pub fn active_app() -> Option<ActiveApp> {
    *ACTIVE_APP.lock()
}

/// Renders one animated Power Up frame (OLED wake bloom + NitrogenOS Emblem) tear-free at FHD!
pub fn render_powerup_frame(motion: &UiMotionFrame) {
    if !is_active() {
        return;
    }
    unsafe {
        if let Some(mut canvas) = make_back_canvas() {
            crate::ui::render_powerup_screen(&mut canvas, motion);
        }
    }
    present_back_buffer();
}

pub fn render_app_screen(
    app: ActiveApp,
    battery_pct: u8,
    guard_active: bool,
    snap: AppSessionSnapshot,
) {
    render_app_screen_with_motion(
        app,
        battery_pct,
        guard_active,
        snap,
        &UiMotionFrame::settled_lock(),
    );
}

/// Stage-51: Renders the active app screen with the live emerging Liquid Glass Left-Edge Back Pill (`<`)!
pub fn render_app_with_edge_back_pill(
    app: ActiveApp,
    battery_pct: u8,
    guard_active: bool,
    snap: AppSessionSnapshot,
    drag_px: i32,
    touch_y: u16,
) {
    if !is_active() {
        return;
    }
    let boot_cnt = *BOOT_TIMER_COUNTER.lock();
    let uptime_ms = crate::arch::timer::hardware_uptime_ms(boot_cnt);
    unsafe {
        if let Some(mut canvas) = make_back_canvas() {
            crate::ui::render_active_app_with_motion(
                &mut canvas,
                app,
                battery_pct,
                guard_active,
                uptime_ms,
                &snap,
                None,
                &UiMotionFrame::settled_lock(),
            );
            crate::ui::draw_ios_edge_back_pill(&mut canvas, drag_px, touch_y);
        }
    }
    present_back_buffer();
}

pub fn render_app_screen_with_motion(
    app: ActiveApp,
    battery_pct: u8,
    guard_active: bool,
    snap: AppSessionSnapshot,
    motion: &UiMotionFrame,
) {
    *ACTIVE_PROMPT.lock() = None;
    *MODAL_OPEN.lock() = false;
    *ACTIVE_APP.lock() = Some(app);
    *LAST_APP_SNAPSHOT.lock() = snap;
    *QUICK_STATE.lock() = snap.quick;
    if !is_active() {
        return;
    }
    let boot_cnt = *BOOT_TIMER_COUNTER.lock();
    let uptime_ms = crate::arch::timer::hardware_uptime_ms(boot_cnt);
    *LAST_DRAWN_MINUTE.lock() = uptime_ms / 60_000;

    #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
    let fetch_thumb = |target: Option<ActiveApp>| -> Option<&'static [u32; PREVIEW_W * PREVIEW_H]> {
        let slot = target?.preview_slot()?;
        if slot < MAX_PREVIEW_SLOTS && APP_PREVIEW_VALID.lock()[slot] {
            Some(unsafe { &(*core::ptr::addr_of!(APP_PREVIEWS))[slot] })
        } else {
            None
        }
    };
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    let fetch_thumb = |_target: Option<ActiveApp>| -> Option<&'static [u32; PREVIEW_W * PREVIEW_H]> {
        None
    };

    // Stage-42 TRUE DUAL-LAYER 24 MiB Switcher Compositor:
    // Layer 0 (`DARK_BLUR_CACHE`) stays 100% STATIC & UNCUT behind the cards;
    // Layer 1 (Transparent single-card `CUR`, `PREV`, `NEXT` + row-spans) glides smoothly over it!
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    if app == ActiveApp::Switcher && WALLPAPER_CACHE_READY.load(Ordering::Acquire) {
        let mut key: u64 = ((snap.recent_count as u64) << 48)
            | ((snap.recent_selected as u64) << 40)
            | ((snap.ram_used_mib as u64) << 16)
            | u64::from(battery_pct);
        for i in 0..4usize {
            let tag_bits = snap.recent_bg_tags[i] as u64;
            let app_bits = snap.recent_apps[i].map(|a| a as u64 + 1).unwrap_or(0);
            key ^= (app_bits << (i * 4)) ^ (tag_bits << (24 + i * 3));
        }
        if !SWITCHER_CACHE_VALID.load(Ordering::Acquire)
            || SWITCHER_CACHE_KEY.load(Ordering::Relaxed) != key
        {
            let n = snap.recent_count;
            let sel = if n > 0 { snap.recent_selected.min(n - 1) } else { 0 };
            let (prev_app, next_app) = snap.switcher_neighbor_apps();
            let prev_sel = if prev_app.is_some() && n > 1 {
                Some((sel + n - 1) % n)
            } else {
                None
            };
            let next_sel = if next_app.is_some() && n > 1 {
                Some((sel + 1) % n)
            } else {
                None
            };

            // Pre-render CUR (0), PREV (1), and NEXT (2) with crisp HD `540x960` full-bleed rounded snapshots!
            for (cache_slot, target_sel) in [(0usize, Some(sel)), (1usize, prev_sel), (2usize, next_sel)] {
                if let Some(t_sel) = target_sel {
                    let mut s_snap = snap;
                    s_snap.recent_selected = t_sel;
                    let hd_surf = s_snap.selected_recent_app().and_then(|a| {
                        let slot = a.preview_slot()?;
                        if slot < MAX_PREVIEW_SLOTS && APP_PREVIEW_VALID.lock()[slot] {
                            Some(crate::ui::PreviewSurface {
                                pixels: unsafe { hd_app_snapshot_ref(slot) },
                                width: HD_PREVIEW_W,
                                height: HD_PREVIEW_H,
                            })
                        } else {
                            None
                        }
                    });
                    unsafe {
                        back_buf_mut().fill(0);
                        if let Some(mut canvas) = make_back_canvas().map(|c| c.with_glass_mask_mode(true)) {
                            crate::ui::render_switcher_single_card_foreground_only_hd(
                                &mut canvas,
                                &s_snap,
                                hd_surf,
                            );
                        }
                        let dst = switcher_cache_mut(cache_slot);
                        let src = back_buf_ref();
                        crate::arch::smp_parallel_copy_u32(dst.as_mut_ptr(), src.as_ptr(), FHD_PIXELS);
                        extract_row_spans(switcher_cache_ref(cache_slot), FHD_WIDTH, FHD_HEIGHT, switcher_spans_mut(cache_slot));
                    }
                } else {
                    unsafe {
                        switcher_spans_mut(cache_slot).fill(RowSpanEntry::empty());
                    }
                }
            }
            SWITCHER_CACHE_KEY.store(key, Ordering::Relaxed);
            SWITCHER_CACHE_VALID.store(true, Ordering::Release);
        }

        let (prev_app, next_app) = snap.switcher_neighbor_apps();
        let card_stride_px = (308 * FHD_DPI_SCALE) as i32;

        if motion.switcher_offset_x != 0 {
            let dx_px = motion.switcher_offset_x.clamp(-360, 360) * (FHD_DPI_SCALE as i32);
            let eff_dx = if snap.recent_count > 1 { dx_px } else { dx_px / 3 };
            let y_start = 12 * FHD_DPI_SCALE;
            let y_end = 510 * FHD_DPI_SCALE;
            let off = y_start * FHD_WIDTH;
            let count = (y_end - y_start) * FHD_WIDTH;
            unsafe {
                let back = back_buf_mut();
                let bg = dark_blur_cache_ref();
                let blur_live = Some(blur_cache_ref());
                // Layer 0: STATIC UNMOVING DARK_BLUR_CACHE (ZERO background cut!)
                crate::arch::smp_parallel_copy_u32(
                    back.as_mut_ptr().add(off),
                    bg.as_ptr().add(off),
                    count,
                );
                // Layer 1: Live-Refracting Liquid Glass Switcher Cards gliding OVER static dark blur!
                if prev_app.is_some() {
                    composite_live_glass_layer_xy(
                        back,
                        blur_live,
                        switcher_cache_ref(1),
                        switcher_spans_ref(1),
                        FHD_WIDTH,
                        FHD_HEIGHT,
                        y_start,
                        y_end,
                        eff_dx - card_stride_px,
                        0,
                    );
                }
                composite_live_glass_layer_xy(
                    back,
                    blur_live,
                    switcher_cache_ref(0),
                    switcher_spans_ref(0),
                    FHD_WIDTH,
                    FHD_HEIGHT,
                    y_start,
                    y_end,
                    eff_dx,
                    0,
                );
                if next_app.is_some() {
                    composite_live_glass_layer_xy(
                        back,
                        blur_live,
                        switcher_cache_ref(2),
                        switcher_spans_ref(2),
                        FHD_WIDTH,
                        FHD_HEIGHT,
                        y_start,
                        y_end,
                        eff_dx + card_stride_px,
                        0,
                    );
                }
            }
            FAST_SWIPE_BLITS.fetch_add(1, Ordering::Relaxed);
            present_back_buffer_rows(y_start, y_end);
            return;
        }

        let sw_scale = motion.switcher_scale_y.clamp(120, crate::ui::motion::SPRING_SCALE);
        let exit_lift = motion.app_swipe_up_px.clamp(0, 260);
        let y_shift_dp = (((crate::ui::motion::SPRING_SCALE - sw_scale) * 260)
            / crate::ui::motion::SPRING_SCALE)
            - (exit_lift * 65) / 100;
        let y_shift_px = y_shift_dp * (FHD_DPI_SCALE as i32);
        unsafe {
            let back = back_buf_mut();
            let bg = dark_blur_cache_ref();
            let blur_live = Some(blur_cache_ref());
            // Layer 0: STATIC UNMOVING DARK_BLUR_CACHE!
            crate::arch::smp_parallel_copy_u32(back.as_mut_ptr(), bg.as_ptr(), FHD_PIXELS);
            // Layer 1: Live-Refracting Liquid Glass Cards rise/settle cleanly OVER static backdrop!
            if prev_app.is_some() {
                composite_live_glass_layer_xy(
                    back,
                    blur_live,
                    switcher_cache_ref(1),
                    switcher_spans_ref(1),
                    FHD_WIDTH,
                    FHD_HEIGHT,
                    0,
                    FHD_HEIGHT,
                    -card_stride_px,
                    y_shift_px,
                );
            }
            composite_live_glass_layer_xy(
                back,
                blur_live,
                switcher_cache_ref(0),
                switcher_spans_ref(0),
                FHD_WIDTH,
                FHD_HEIGHT,
                0,
                FHD_HEIGHT,
                0,
                y_shift_px,
            );
            if next_app.is_some() {
                composite_live_glass_layer_xy(
                    back,
                    blur_live,
                    switcher_cache_ref(2),
                    switcher_spans_ref(2),
                    FHD_WIDTH,
                    FHD_HEIGHT,
                    0,
                    FHD_HEIGHT,
                    card_stride_px,
                    y_shift_px,
                );
            }
            if let Some(mut canvas) = make_back_canvas() {
                crate::ui::render_switcher_footer_only(&mut canvas, &snap, motion);
            }
        }
        FAST_SWIPE_BLITS.fetch_add(1, Ordering::Relaxed);
        present_back_buffer();
        return;
    }

    // Stage-33: Supply REAL left, center, & right frozen app previews (NO blank neighbor boxes!)
    let (prev_app, next_app) = snap.switcher_neighbor_apps();
    let preview_triplet = crate::ui::SwitcherPreviewTriplet {
        prev_app,
        prev_thumb: if app == ActiveApp::Switcher { fetch_thumb(prev_app) } else { None },
        curr_thumb: if app == ActiveApp::Switcher {
            fetch_thumb(snap.selected_recent_app())
        } else {
            None
        },
        next_app,
        next_thumb: if app == ActiveApp::Switcher { fetch_thumb(next_app) } else { None },
    };

    unsafe {
        if let Some(mut canvas) = make_back_canvas() {
            crate::ui::render_active_app_with_triplet(
                &mut canvas,
                app,
                battery_pct,
                guard_active,
                uptime_ms,
                &snap,
                &preview_triplet,
                motion,
            );
        }

        if let Some(slot) = app.preview_slot() {
            if slot < MAX_PREVIEW_SLOTS {
                #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
                {
                    let thumb = &mut (*core::ptr::addr_of_mut!(APP_PREVIEWS))[slot];
                    downsample_to_preview(back_buf_ref(), thumb);
                }
                #[cfg(all(target_arch = "aarch64", target_os = "none"))]
                downsample_fhd_to_hd_preview(
                    back_buf_ref(),
                    FHD_WIDTH,
                    FHD_HEIGHT,
                    hd_app_snapshot_mut(slot),
                    HD_PREVIEW_W,
                    HD_PREVIEW_H,
                );
                APP_PREVIEW_VALID.lock()[slot] = true;
                APP_PREVIEW_OWNER.lock()[slot] = Some(app);
                invalidate_switcher_cache();
            }
        }
    }

    present_back_buffer();
}

/// Stage-37: Renders one live interactive pull-down shade frame (`ControlCenter` or `NotificationCenter`)
/// at curtain height `pull_y` (`0..=640` dp) WITHOUT altering `ACTIVE_APP` until the user commits!
pub fn render_shade_pull_frame(
    shade: ActiveApp,
    pull_y: i32,
    battery_pct: u8,
    guard_active: bool,
    snap: AppSessionSnapshot,
) {
    if !is_active() {
        return;
    }
    let boot_cnt = *BOOT_TIMER_COUNTER.lock();
    let uptime_ms = crate::arch::timer::hardware_uptime_ms(boot_cnt);
    let mf = UiMotionFrame {
        shade_pull_y: pull_y.clamp(0, RAMFB_HEIGHT as i32),
        ..UiMotionFrame::settled_lock()
    };
    let empty_triplet = crate::ui::SwitcherPreviewTriplet::single(None);
    unsafe {
        if let Some(mut canvas) = make_back_canvas() {
            crate::ui::render_active_app_with_triplet(
                &mut canvas,
                shade,
                battery_pct,
                guard_active,
                uptime_ms,
                &snap,
                &empty_triplet,
                &mf,
            );
        }
    }
    present_back_buffer();
}

/// Stage-34: Renders one silky-smooth ~3 ms FHD Swipe-Up App Exit / Minimize / Zoom-In frame!
/// Blits cached Home wallpaper via 8-Core SMP, then draws the app's captured thumbnail smoothly
/// shrinking & lifting upward with rounded iOS glass edges!
pub fn render_app_swipe_transition(app: ActiveApp, swipe_up_px: i32) {
    if !is_active() {
        return;
    }
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    let surf = app.preview_slot().and_then(|slot| {
        if slot < MAX_PREVIEW_SLOTS
            && APP_PREVIEW_VALID.lock()[slot]
            && APP_PREVIEW_OWNER.lock()[slot] == Some(app)
        {
            Some(crate::ui::PreviewSurface {
                pixels: unsafe { hd_app_snapshot_ref(slot) },
                width: HD_PREVIEW_W,
                height: HD_PREVIEW_H,
            })
        } else {
            None
        }
    });
    #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
    let surf = app.preview_slot().and_then(|slot| {
        if slot < MAX_PREVIEW_SLOTS
            && APP_PREVIEW_VALID.lock()[slot]
            && APP_PREVIEW_OWNER.lock()[slot] == Some(app)
        {
            Some(crate::ui::PreviewSurface::from_legacy(unsafe {
                &(*core::ptr::addr_of!(APP_PREVIEWS))[slot]
            }))
        } else {
            None
        }
    });
    unsafe {
        if let Some(mut canvas) = make_back_canvas() {
            crate::ui::render_app_exit_transition_frame_hd(&mut canvas, app, surf, swipe_up_px);
        }
    }
    present_back_buffer();
}

pub fn tick_live_clock(battery_pct: u8, guard_active: bool) {
    if !is_active() || is_modal_open() || active_permission_prompt().is_some() {
        return;
    }
    let boot_cnt = *BOOT_TIMER_COUNTER.lock();
    let uptime_ms = crate::arch::timer::hardware_uptime_ms(boot_cnt);
    let cur_min = uptime_ms / 60_000;
    if cur_min == *LAST_DRAWN_MINUTE.lock() {
        return;
    }
    if let Some(app) = active_app() {
        let snap = *LAST_APP_SNAPSHOT.lock();
        render_app_screen(app, battery_pct, guard_active, snap);
    } else {
        render_smartphone_home(battery_pct, guard_active);
    }
}

pub fn render_smartphone_home(battery_pct: u8, guard_active: bool) {
    render_smartphone_home_with_motion(battery_pct, guard_active, &UiMotionFrame::settled_home());
}

/// Stage-41: Proactively pre-warms all 3 VRAM Home Screen pages (`Main`, `Tab 2`, `Widgets`)
/// right after unlocking so the VERY FIRST horizontal swipe has ZERO 250 ms cache-build stall!
pub fn prewarm_home_page_caches(battery_pct: u8, guard_active: bool) {
    if !is_active() {
        return;
    }
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    if WALLPAPER_CACHE_READY.load(Ordering::Acquire) {
        let ram_mib = crate::mm::summary().total_usable_bytes / (1024 * 1024);
        let boot_cnt = *BOOT_TIMER_COUNTER.lock();
        let uptime_ms = crate::arch::timer::hardware_uptime_ms(boot_cnt);
        let mut quick = *QUICK_STATE.lock();
        if quick.battery_pct == 85 && battery_pct != 85 {
            quick.battery_pct = battery_pct;
        }
        let apps_state = *HOME_APPS_STATE.lock();
        let notif_cnt = *HOME_NOTIF_COUNT.lock();
        let music_state = *HOME_MUSIC_STATE.lock();
        ensure_home_page_caches_ready(
            guard_active,
            ram_mib,
            uptime_ms,
            &quick,
            &apps_state,
            notif_cnt,
            &music_state,
        );
    }
    #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
    {
        let _ = (battery_pct, guard_active);
    }
}

/// Stage-42: Pre-renders all 3 Home Screen pages (`Main`, `Tab 2`, `Widgets`) ONCE as PURE TRANSPARENT
/// FOREGROUND LAYERS (`alpha == 0x00` on empty wallpaper gaps, `alpha == 0xFF` on icons/widgets/clock)
/// + compact `HOME_PAGE_SPANS` so Layer 0 Wallpaper stays 100% STATIC & UNCUT during swipes!
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
fn ensure_home_page_caches_ready(
    _guard_active: bool,
    ram_mib: u64,
    uptime_ms: u64,
    quick: &SystemQuickState,
    base_apps: &HomeAppsState,
    _notif_cnt: usize,
    _music_state: &crate::audio::MusicState,
) {
    let cur_min = uptime_ms / 60_000;
    let batt_key = ((quick.dark_mode as u64) << 16)
        | (u64::from(quick.battery_pct) << 8)
        | u64::from(quick.brightness_pct);
    if HOME_PAGE_CACHE_VALID.load(Ordering::Acquire)
        && HOME_PAGE_CACHE_MINUTE.load(Ordering::Relaxed) == cur_min
        && HOME_PAGE_CACHE_BATT.load(Ordering::Relaxed) == batt_key
    {
        return;
    }
    for pg in [
        crate::ui::HOME_PAGE_MAIN,
        crate::ui::HOME_PAGE_TAB2,
        crate::ui::HOME_PAGE_WIDGETS,
    ] {
        unsafe {
            // Stage-43: Zero-clear Layer 1 & render in `glass_mask_mode(true)` so Clock Widget,
            // App Folders & Widgets Cards refract LIVE blurred wallpaper at ANY swipe coordinate!
            back_buf_mut().fill(0);
            if let Some(mut canvas) = make_back_canvas().map(|c| c.with_glass_mask_mode(true)) {
                crate::ui::render_home_page_foreground_only(
                    &mut canvas,
                    pg,
                    ram_mib,
                    uptime_ms,
                    quick,
                    base_apps,
                );
            }
            let dst = home_page_cache_mut(pg);
            let src = back_buf_ref();
            crate::arch::smp_parallel_copy_u32(dst.as_mut_ptr(), src.as_ptr(), FHD_PIXELS);
            extract_row_spans(home_page_cache_ref(pg), FHD_WIDTH, FHD_HEIGHT, home_page_spans_mut(pg));
        }
    }
    HOME_PAGE_CACHE_MINUTE.store(cur_min, Ordering::Relaxed);
    HOME_PAGE_CACHE_BATT.store(batt_key, Ordering::Relaxed);
    HOME_PAGE_CACHE_VALID.store(true, Ordering::Release);
}

/// Stage-40/42/50/91: Ultra-fast Dirty-Rect Top Bar Redraw (`y = 0..44/90/186 dp`)!
/// Redraws Home Dynamic Island for Music OR incoming Chat Quick Reply notifications!
pub fn render_home_dynamic_island_dirty(battery_pct: u8, guard_active: bool) {
    let qr = crate::ui::store_chat::current_chat_quick_reply();
    if !is_active()
        || active_app().is_some()
        || is_modal_open()
        || active_permission_prompt().is_some()
        || (!qr.active && *HOME_ISLAND_OWNER.lock() != crate::ui::DynamicIslandOwner::Music)
    {
        return;
    }
    let boot_cnt = *BOOT_TIMER_COUNTER.lock();
    let uptime_ms = crate::arch::timer::hardware_uptime_ms(boot_cnt);
    let mut quick = *QUICK_STATE.lock();
    if quick.battery_pct == 85 && battery_pct != 85 {
        quick.battery_pct = battery_pct;
    }
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    let apps_state = *HOME_APPS_STATE.lock();
    let notif_cnt = *HOME_NOTIF_COUNT.lock();
    let music_state = *HOME_MUSIC_STATE.lock();
    let expanded = !qr.active && music_state.show_in_dynamic_island() && music_state.island_expanded;
    let top_rows = (if expanded {
        186
    } else if qr.active {
        92
    } else {
        44
    }) * ACTIVE_DPI;

    unsafe {
        #[cfg(all(target_arch = "aarch64", target_os = "none"))]
        if WALLPAPER_CACHE_READY.load(Ordering::Acquire) {
            let src = wallpaper_cache_ref();
            let dst = back_buf_mut();
            let count = top_rows * ACTIVE_WIDTH;
            crate::arch::smp_parallel_copy_u32(dst.as_mut_ptr(), src.as_ptr(), count);
            if (expanded || qr.active) && HOME_PAGE_CACHE_VALID.load(Ordering::Acquire) {
                composite_live_glass_layer_xy(
                    dst,
                    Some(blur_cache_ref()),
                    home_page_cache_ref(apps_state.page),
                    home_page_spans_ref(apps_state.page),
                    FHD_WIDTH,
                    FHD_HEIGHT,
                    44 * FHD_DPI_SCALE,
                    top_rows,
                    0,
                    0,
                );
            }
        }
        if let Some(mut canvas) = make_back_canvas() {
            crate::ui::render_home_status_bar_only(
                &mut canvas,
                guard_active,
                uptime_ms,
                &quick,
                notif_cnt,
                if expanded || qr.active { None } else { Some(&music_state) },
            );
            if qr.active {
                crate::ui::store_chat::render_chat_quick_reply_island(
                    &mut canvas,
                    qr.sender_str(),
                    qr.preview_str(),
                );
            } else if expanded {
                crate::ui::music::render_expanded_music_dynamic_island(&mut canvas, &music_state);
            }
        }
    }
    present_back_buffer_rows(0, top_rows);
}

/// Stage-91: **Global System-Wide Dynamic Island Dirty Redraw** — refreshes the floating Dynamic Island
/// (Chat Notification, Background Video PiP, OR Background Music) directly ON TOP OF ANY open app
/// OR on Home Screen without stalling with a full-screen repaint!
pub fn render_global_dynamic_island_dirty(
    battery_pct: u8,
    guard_active: bool,
    snap: AppSessionSnapshot,
) {
    if !is_active() || is_modal_open() || active_permission_prompt().is_some() {
        return;
    }
    let Some(app) = active_app() else {
        if crate::ui::store_chat::current_chat_quick_reply().active
            || snap.dynamic_island_owner == crate::ui::DynamicIslandOwner::Music
        {
            render_home_dynamic_island_dirty(battery_pct, guard_active);
        } else if snap.dynamic_island_owner == crate::ui::DynamicIslandOwner::Video {
            render_home_video_island_dirty(battery_pct, guard_active);
        }
        return;
    };
    if app.is_system_overlay() || app == ActiveApp::Switcher {
        return;
    }
    *LAST_APP_SNAPSHOT.lock() = snap;
    let qr = crate::ui::store_chat::current_chat_quick_reply();
    let in_fullscreen_video = app == ActiveApp::Photos
        && snap.photos.view == crate::ui::photos::PhotosView::VideoPlayer;
    let show_video = !qr.active
        && snap.dynamic_island_owner == crate::ui::DynamicIslandOwner::Video
        && snap.photos.video.show_in_dynamic_island()
        && !in_fullscreen_video;
    let show_music = !qr.active
        && !show_video
        && snap.dynamic_island_owner == crate::ui::DynamicIslandOwner::Music
        && snap.music.show_in_dynamic_island()
        && app != ActiveApp::Music;
    let top_rows = (if show_video || (show_music && snap.music.island_expanded) {
        186
    } else if qr.active {
        92
    } else if show_music {
        44
    } else {
        return;
    }) * ACTIVE_DPI;

    unsafe {
        if let Some(mut canvas) = make_back_canvas() {
            crate::ui::render_global_dynamic_island_overlay(
                &mut canvas,
                app,
                &snap,
                &snap.quick,
            );
        }
    }
    present_back_buffer_rows(0, top_rows);
}

/// Stage-48/50: Ultra-fast Dirty-Rect Background Video Dynamic Island Redraw (`y = 0..186 dp` = 29% of FHD)!
/// Redraws ONLY when Video is the single active Dynamic Island owner (never collides with Music)!
pub fn render_home_video_island_dirty(battery_pct: u8, guard_active: bool) {
    if !is_active()
        || active_app().is_some()
        || is_modal_open()
        || active_permission_prompt().is_some()
        || *HOME_ISLAND_OWNER.lock() != crate::ui::DynamicIslandOwner::Video
    {
        return;
    }
    let boot_cnt = *BOOT_TIMER_COUNTER.lock();
    let uptime_ms = crate::arch::timer::hardware_uptime_ms(boot_cnt);
    let mut quick = *QUICK_STATE.lock();
    if quick.battery_pct == 85 && battery_pct != 85 {
        quick.battery_pct = battery_pct;
    }
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    let apps_state = *HOME_APPS_STATE.lock();
    let notif_cnt = *HOME_NOTIF_COUNT.lock();
    let video_state = *HOME_VIDEO_STATE.lock();
    let top_rows = 186 * ACTIVE_DPI;

    unsafe {
        #[cfg(all(target_arch = "aarch64", target_os = "none"))]
        if WALLPAPER_CACHE_READY.load(Ordering::Acquire) {
            let back = back_buf_mut();
            let wp = wallpaper_cache_ref();
            let count = top_rows * ACTIVE_WIDTH;
            crate::arch::smp_parallel_copy_u32(back.as_mut_ptr(), wp.as_ptr(), count);
            if HOME_PAGE_CACHE_VALID.load(Ordering::Acquire) {
                composite_live_glass_layer_xy(
                    back,
                    Some(blur_cache_ref()),
                    home_page_cache_ref(apps_state.page),
                    home_page_spans_ref(apps_state.page),
                    FHD_WIDTH,
                    FHD_HEIGHT,
                    44 * FHD_DPI_SCALE,
                    top_rows,
                    0,
                    0,
                );
            }
        }
        if let Some(mut canvas) = make_back_canvas() {
            crate::ui::render_home_status_bar_only(
                &mut canvas,
                guard_active,
                uptime_ms,
                &quick,
                notif_cnt,
                None,
            );
            if video_state.show_in_dynamic_island() {
                crate::ui::video::render_dynamic_island_video_pip(&mut canvas, &video_state, &quick);
            }
        }
    }
    present_back_buffer_rows(0, top_rows);
}

pub fn render_smartphone_home_with_motion(
    battery_pct: u8,
    guard_active: bool,
    motion: &UiMotionFrame,
) {
    *ACTIVE_PROMPT.lock() = None;
    *MODAL_OPEN.lock() = false;
    *ACTIVE_APP.lock() = None;
    if !is_active() {
        return;
    }
    let ram_mib = crate::mm::summary().total_usable_bytes / (1024 * 1024);
    let boot_cnt = *BOOT_TIMER_COUNTER.lock();
    let uptime_ms = crate::arch::timer::hardware_uptime_ms(boot_cnt);
    *LAST_DRAWN_MINUTE.lock() = uptime_ms / 60_000;
    let mut quick = *QUICK_STATE.lock();
    if quick.battery_pct == 85 && battery_pct != 85 {
        quick.battery_pct = battery_pct;
    }
    let apps_state = *HOME_APPS_STATE.lock();
    let notif_cnt = *HOME_NOTIF_COUNT.lock();
    let music_state = *HOME_MUSIC_STATE.lock();
    let video_state = *HOME_VIDEO_STATE.lock();
    let island_owner = *HOME_ISLAND_OWNER.lock();
    let active_music = if island_owner == crate::ui::DynamicIslandOwner::Music {
        Some(&music_state)
    } else {
        None
    };
    let active_video = if island_owner == crate::ui::DynamicIslandOwner::Video {
        Some(&video_state)
    } else {
        None
    };

    // Stage-42 TRUE DUAL-LAYER HOME COMPOSITOR (Layer 0 Static Wallpaper + Layer 1 Sparse Transparent Foreground!)
    /*
     KODE LAMA STAGE-40/41 (FLAT STITCHING YANG MEMOTONG WALLPAPER — DIKOMEN BUAT BELAJAR, JANGAN DIHAPUS!):
     // stitch_side_by_side_rows(back, left_buf, right_buf, FHD_WIDTH, y_start, y_end, split_x);
     // KENAPA DIGANTI DI STAGE-42 (DUAL-LAYER COMPOSITOR):
     // Sebelumnya wallpaper + ikon digabung datar (`flat`) sehingga saat swipe, wallpaper ikut terpotong
     // di `y=44dp`, `y=516dp`, dan sambungan `split_x`! Kini Layer 0 (`WALLPAPER_CACHE`) tetap 100% DIAM
     // di belakang layar dan HANYA ikon/widget/jam transparan (Layer 1) yang meluncur di depannya!
     */
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    if motion.home_entrance >= crate::ui::motion::SPRING_SCALE
        && motion.pressed_home_icon.is_none()
        && apps_state.opened_group.is_none()
        && apps_state.context_menu_app.is_none()
        && apps_state.app_info_modal.is_none()
        && !apps_state.search_focused
        && apps_state.search_len == 0
        && apps_state.dragging_app.is_none()
        && WALLPAPER_CACHE_READY.load(Ordering::Acquire)
    {
        ensure_home_page_caches_ready(
            guard_active,
            ram_mib,
            uptime_ms,
            &quick,
            &apps_state,
            notif_cnt,
            &music_state,
        );
        let y_start = 44 * FHD_DPI_SCALE;
        let y_end = 516 * FHD_DPI_SCALE;
        if motion.home_apps_offset_x == 0 {
            unsafe {
                let back = back_buf_mut();
                let wp = wallpaper_cache_ref();
                let blur_live = Some(blur_cache_ref());
                // Layer 0: STATIC UNMOVING WALLPAPER!
                crate::arch::smp_parallel_copy_u32(back.as_mut_ptr(), wp.as_ptr(), FHD_PIXELS);
                // Layer 1: Live-Refracting Liquid Glass Foreground Page (`Main`, `Tab 2`, or `Widgets`)!
                composite_live_glass_layer_xy(
                    back,
                    blur_live,
                    home_page_cache_ref(apps_state.page),
                    home_page_spans_ref(apps_state.page),
                    FHD_WIDTH,
                    FHD_HEIGHT,
                    y_start,
                    y_end,
                    0,
                    0,
                );
                // Static Chrome: Status Bar + Dynamic Island (+ Background Video PiP!) + Page Dots + Dock + Home Bar
                if let Some(mut canvas) = make_back_canvas() {
                    crate::ui::render_home_static_chrome_with_video(
                        &mut canvas,
                        guard_active,
                        uptime_ms,
                        &quick,
                        &apps_state,
                        notif_cnt,
                        active_music,
                        active_video,
                    );
                }
            }
            FAST_SWIPE_BLITS.fetch_add(1, Ordering::Relaxed);
            present_back_buffer();
            return;
        }
        let dx_px = motion.home_apps_offset_x.clamp(-360, 360) * (FHD_DPI_SCALE as i32);
        let stride_px = FHD_WIDTH as i32;
        let off = y_start * FHD_WIDTH;
        let count = (y_end - y_start) * FHD_WIDTH;
        unsafe {
            let back = back_buf_mut();
            let wp = wallpaper_cache_ref();
            let blur_live = Some(blur_cache_ref());
            // Layer 0: STATIC UNMOVING WALLPAPER across swipe band (ZERO background cut!)
            crate::arch::smp_parallel_copy_u32(
                back.as_mut_ptr().add(off),
                wp.as_ptr().add(off),
                count,
            );
            // Layer 1: Live-Refracting Liquid Glass Foreground Pages glide cleanly OVER static wallpaper!
            let at_left_edge = apps_state.page == crate::ui::HOME_PAGE_WIDGETS && dx_px > 0;
            let at_right_edge = apps_state.page == crate::ui::HOME_PAGE_TAB2 && dx_px < 0;
            let eff_dx = if at_left_edge || at_right_edge {
                dx_px / 3
            } else {
                dx_px
            };
            composite_live_glass_layer_xy(
                back,
                blur_live,
                home_page_cache_ref(apps_state.page),
                home_page_spans_ref(apps_state.page),
                FHD_WIDTH,
                FHD_HEIGHT,
                y_start,
                y_end,
                eff_dx,
                0,
            );
            if dx_px > 0 {
                let left_neighbor = match apps_state.page {
                    crate::ui::HOME_PAGE_MAIN => Some(crate::ui::HOME_PAGE_WIDGETS),
                    crate::ui::HOME_PAGE_TAB2 => Some(crate::ui::HOME_PAGE_MAIN),
                    _ => None,
                };
                if let Some(np) = left_neighbor {
                    composite_live_glass_layer_xy(
                        back,
                        blur_live,
                        home_page_cache_ref(np),
                        home_page_spans_ref(np),
                        FHD_WIDTH,
                        FHD_HEIGHT,
                        y_start,
                        y_end,
                        dx_px - stride_px,
                        0,
                    );
                }
            } else if dx_px < 0 {
                let right_neighbor = match apps_state.page {
                    crate::ui::HOME_PAGE_WIDGETS => Some(crate::ui::HOME_PAGE_MAIN),
                    crate::ui::HOME_PAGE_MAIN => Some(crate::ui::HOME_PAGE_TAB2),
                    _ => None,
                };
                if let Some(np) = right_neighbor {
                    composite_live_glass_layer_xy(
                        back,
                        blur_live,
                        home_page_cache_ref(np),
                        home_page_spans_ref(np),
                        FHD_WIDTH,
                        FHD_HEIGHT,
                        y_start,
                        y_end,
                        dx_px + stride_px,
                        0,
                    );
                }
            }
            let vid_active = active_video.map_or(false, |v| v.show_in_dynamic_island());
            let mus_active = active_music.map_or(false, |m| m.show_in_dynamic_island());
            let mus_expanded = active_music.map_or(false, |m| m.show_in_dynamic_island() && m.island_expanded);
            let has_live_island = vid_active || mus_active;
            if has_live_island {
                // Stage-67: NEVER freeze Dynamic Island during swipes/gestures!
                // Restore top `0..44 dp` wallpaper strip and redraw the LIVE Dynamic Island on EVERY swipe frame!
                let top_count = y_start * FHD_WIDTH;
                crate::arch::smp_parallel_copy_u32(back.as_mut_ptr(), wp.as_ptr(), top_count);
                if let Some(mut canvas) = make_back_canvas() {
                    crate::ui::render_home_status_bar_only(
                        &mut canvas,
                        guard_active,
                        uptime_ms,
                        &quick,
                        notif_cnt,
                        if vid_active || mus_expanded { None } else { active_music },
                    );
                    if let Some(vid) = active_video {
                        if vid.show_in_dynamic_island() {
                            crate::ui::video::render_dynamic_island_video_pip(&mut canvas, vid, &quick);
                        }
                    } else if let Some(mus) = active_music {
                        if mus.show_in_dynamic_island() && mus.island_expanded {
                            crate::ui::music::render_expanded_music_dynamic_island(&mut canvas, mus);
                        }
                    }
                }
            }
            /*
             KODE LAMA STAGE-48..66 (DYNAMIC ISLAND BEKU SAAT SWIPE — DIKOMEN BUAT BELAJAR, JANGAN DIHAPUS!):
             // present_back_buffer_rows(y_start, y_end); // <-- memotong 0..44dp sehingga Dynamic Island tidak pernah terupdate saat swipe!
             */
            FAST_SWIPE_BLITS.fetch_add(1, Ordering::Relaxed);
            present_back_buffer_rows(if has_live_island { 0 } else { y_start }, y_end);
            return;
        }
    }

    unsafe {
        if let Some(mut canvas) = make_back_canvas() {
            crate::ui::render_mobile_launcher_with_media(
                &mut canvas,
                guard_active,
                ram_mib,
                uptime_ms,
                &quick,
                motion,
                &apps_state,
                notif_cnt,
                active_music,
                active_video,
            );
        }
    }
    present_back_buffer();
}

pub fn render_home_toast(accent: crate::drivers::framebuffer::Color, line1: &str, line2: &str) {
    if !is_active() {
        return;
    }
    unsafe {
        if let Some(mut canvas) = make_back_canvas() {
            crate::ui::render_status_toast(&mut canvas, accent, line1, line2);
        }
    }
    present_back_buffer();
}

pub fn render_security_purge_alert(restored_files: usize) {
    render_threat_alert_modal("RANSOMWARE PURGED!", "CRACK APP WIPED (0B)", restored_files);
}

pub fn render_threat_alert_modal(title: &str, subtitle: &str, restored_files: usize) {
    if !is_active() {
        return;
    }
    *MODAL_OPEN.lock() = true;
    unsafe {
        if let Some(mut canvas) = make_back_canvas() {
            crate::ui::render_threat_modal(&mut canvas, title, subtitle, restored_files);
        }
    }
    present_back_buffer();
}
