//! Stage-11 Shared VirtIO-MMIO v2 Transport Primitives (QEMU `virt` ARM64 `0x0A00_0000..`).

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
use core::arch::asm;
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
use core::ptr::{read_volatile, write_volatile};

/*
 Ini pondasi driver perangkat keras modern untuk HP/emulator ARM64: **VirtIO-MMIO v2**!
 Di QEMU `virt`, ada 32 slot perangkat VirtIO mulai alamat `0x0A00_0000` (jarak 0x200 byte).
 Satu modul transport ini dipakai bareng oleh:
 - `virtio_touch` (Device ID 18 = Layar Sentuh / Tablet Absolut 360x640!)
 - `virtio_blk`   (Device ID 2  = Penyimpanan Disk Persisten `nitrogen-storage.img`!)

 NOTE: Menggunakan spesifikasi VirtIO Modern v2 (`VERSION == 2` + fitur `VIRTIO_F_VERSION_1`).
 FUTURE FIX: Tambah dukungan VirtIO-Net (Wi-Fi/Data virtual) & VirtIO-GPU 3D di tahap selanjutnya.
                "Driver VirtIO modern masuk!"
                                                    - 20/11/2026: RozukenZ
 */

pub const VIRTIO_MMIO_BASE: usize = 0x0A00_0000;
pub const VIRTIO_MMIO_STRIDE: usize = 0x200;
pub const VIRTIO_MMIO_SLOTS: usize = 32;
pub const VIRTIO_MAGIC: u32 = 0x7472_6976; // "virt"

pub const VIRTIO_DEV_NET: u32 = 1;
pub const VIRTIO_DEV_BLK: u32 = 2;
pub const VIRTIO_DEV_INPUT: u32 = 18;
pub const VIRTIO_DEV_SND: u32 = 25;

// VirtIO-MMIO v2 register offsets
pub const REG_MAGIC: usize = 0x000;
pub const REG_VERSION: usize = 0x004;
pub const REG_DEVICE_ID: usize = 0x008;
pub const REG_DRIVER_FEATURES: usize = 0x020;
pub const REG_DRIVER_FEATURES_SEL: usize = 0x024;
pub const REG_QUEUE_SEL: usize = 0x030;
pub const REG_QUEUE_NUM_MAX: usize = 0x034;
pub const REG_QUEUE_NUM: usize = 0x038;
pub const REG_QUEUE_READY: usize = 0x044;
pub const REG_QUEUE_NOTIFY: usize = 0x050;
pub const REG_INTERRUPT_STATUS: usize = 0x060;
pub const REG_INTERRUPT_ACK: usize = 0x064;
pub const REG_STATUS: usize = 0x070;
pub const REG_QUEUE_DESC_LOW: usize = 0x080;
pub const REG_QUEUE_DESC_HIGH: usize = 0x084;
pub const REG_QUEUE_DRIVER_LOW: usize = 0x090;
pub const REG_QUEUE_DRIVER_HIGH: usize = 0x094;
pub const REG_QUEUE_DEVICE_LOW: usize = 0x0A0;
pub const REG_QUEUE_DEVICE_HIGH: usize = 0x0A4;
pub const REG_CONFIG_SPACE: usize = 0x100;

pub const STATUS_ACKNOWLEDGE: u32 = 1;
pub const STATUS_DRIVER: u32 = 2;
pub const STATUS_DRIVER_OK: u32 = 4;
pub const STATUS_FEATURES_OK: u32 = 8;

pub const DESC_F_NEXT: u16 = 1;
pub const DESC_F_WRITE: u16 = 2;

pub const QUEUE_SIZE: usize = 16;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct VirtqDesc {
    pub addr: u64,
    pub len: u32,
    pub flags: u16,
    pub next: u16,
}

impl VirtqDesc {
    pub const fn zero() -> Self {
        Self {
            addr: 0,
            len: 0,
            flags: 0,
            next: 0,
        }
    }
}

#[repr(C, align(2))]
#[derive(Clone, Copy)]
pub struct VirtqAvail {
    pub flags: u16,
    pub idx: u16,
    pub ring: [u16; QUEUE_SIZE],
    pub used_event: u16,
}

impl VirtqAvail {
    pub const fn zero() -> Self {
        Self {
            flags: 0,
            idx: 0,
            ring: [0; QUEUE_SIZE],
            used_event: 0,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct VirtqUsedElem {
    pub id: u32,
    pub len: u32,
}

impl VirtqUsedElem {
    pub const fn zero() -> Self {
        Self { id: 0, len: 0 }
    }
}

#[repr(C, align(4))]
#[derive(Clone, Copy)]
pub struct VirtqUsed {
    pub flags: u16,
    pub idx: u16,
    pub ring: [VirtqUsedElem; QUEUE_SIZE],
    pub avail_event: u16,
}

impl VirtqUsed {
    pub const fn zero() -> Self {
        Self {
            flags: 0,
            idx: 0,
            ring: [VirtqUsedElem::zero(); QUEUE_SIZE],
            avail_event: 0,
        }
    }
}

/// Complete page-aligned Virtqueue bundle (`desc` + `avail` + `used`) for one VirtIO device.
#[repr(C, align(4096))]
pub struct VirtQueueMem {
    pub desc: [VirtqDesc; QUEUE_SIZE],
    pub avail: VirtqAvail,
    pub used: VirtqUsed,
}

impl VirtQueueMem {
    pub const fn new() -> Self {
        Self {
            desc: [VirtqDesc::zero(); QUEUE_SIZE],
            avail: VirtqAvail::zero(),
            used: VirtqUsed::zero(),
        }
    }
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
#[inline]
pub unsafe fn mmio_read32(base: usize, offset: usize) -> u32 {
    read_volatile((base + offset) as *const u32)
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
#[inline]
pub unsafe fn mmio_write32(base: usize, offset: usize, val: u32) {
    write_volatile((base + offset) as *mut u32, val);
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
#[inline]
pub fn memory_barrier() {
    // SAFETY: Full system data synchronization barrier for VirtIO DMA rings.
    unsafe {
        asm!("dsb sy", options(nostack));
    }
}

/// Scans all 32 QEMU `virt` VirtIO-MMIO slots for a Modern v2 device matching `target_device_id`.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub fn find_virtio_mmio_device(target_device_id: u32) -> Option<usize> {
    for slot in 0..VIRTIO_MMIO_SLOTS {
        let base = VIRTIO_MMIO_BASE + slot * VIRTIO_MMIO_STRIDE;
        // SAFETY: `0x0A00_0000..0x0A00_3FFF` is mapped Device-nGnRnE MMIO in L1[0].
        unsafe {
            let magic = mmio_read32(base, REG_MAGIC);
            if magic != VIRTIO_MAGIC {
                continue;
            }
            let version = mmio_read32(base, REG_VERSION);
            let dev_id = mmio_read32(base, REG_DEVICE_ID);
            if version == 2 && dev_id == target_device_id {
                return Some(base);
            }
        }
    }
    None
}

/// Configures a single Virtqueue index (`0` = RX/default, `1` = TX) after `FEATURES_OK`.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub unsafe fn setup_modern_queue(
    base: usize,
    queue_idx: u32,
    queue_mem: *mut VirtQueueMem,
) -> bool {
    mmio_write32(base, REG_QUEUE_SEL, queue_idx);
    if mmio_read32(base, REG_QUEUE_NUM_MAX) < (QUEUE_SIZE as u32) {
        return false;
    }
    mmio_write32(base, REG_QUEUE_NUM, QUEUE_SIZE as u32);

    let desc_addr = core::ptr::addr_of!((*queue_mem).desc) as u64;
    let avail_addr = core::ptr::addr_of!((*queue_mem).avail) as u64;
    let used_addr = core::ptr::addr_of!((*queue_mem).used) as u64;

    mmio_write32(base, REG_QUEUE_DESC_LOW, desc_addr as u32);
    mmio_write32(base, REG_QUEUE_DESC_HIGH, (desc_addr >> 32) as u32);
    mmio_write32(base, REG_QUEUE_DRIVER_LOW, avail_addr as u32);
    mmio_write32(base, REG_QUEUE_DRIVER_HIGH, (avail_addr >> 32) as u32);
    mmio_write32(base, REG_QUEUE_DEVICE_LOW, used_addr as u32);
    mmio_write32(base, REG_QUEUE_DEVICE_HIGH, (used_addr >> 32) as u32);

    mmio_write32(base, REG_QUEUE_READY, 1);
    memory_barrier();
    true
}

/// Runs the VirtIO 1.2 Modern v2 handshake and wires Queue 0 (RX) + Queue 1 (TX) for `virtio-net`.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub unsafe fn init_modern_dual_queues(
    base: usize,
    rx_queue: *mut VirtQueueMem,
    tx_queue: *mut VirtQueueMem,
    driver_features_lo: u32,
) -> bool {
    mmio_write32(base, REG_STATUS, 0);
    memory_barrier();

    mmio_write32(base, REG_STATUS, STATUS_ACKNOWLEDGE);
    mmio_write32(base, REG_STATUS, STATUS_ACKNOWLEDGE | STATUS_DRIVER);

    mmio_write32(base, REG_DRIVER_FEATURES_SEL, 0);
    mmio_write32(base, REG_DRIVER_FEATURES, driver_features_lo);
    mmio_write32(base, REG_DRIVER_FEATURES_SEL, 1);
    mmio_write32(base, REG_DRIVER_FEATURES, 1); // VIRTIO_F_VERSION_1

    let feat_status = STATUS_ACKNOWLEDGE | STATUS_DRIVER | STATUS_FEATURES_OK;
    mmio_write32(base, REG_STATUS, feat_status);
    if (mmio_read32(base, REG_STATUS) & STATUS_FEATURES_OK) == 0 {
        return false;
    }

    if !setup_modern_queue(base, 0, rx_queue) || !setup_modern_queue(base, 1, tx_queue) {
        return false;
    }

    mmio_write32(base, REG_STATUS, feat_status | STATUS_DRIVER_OK);
    memory_barrier();
    true
}

/// Stage-38: Runs the VirtIO 1.2 Modern v2 handshake and wires 4 queues (Control, Event, TX, RX) for `virtio-sound`.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub unsafe fn init_modern_quad_queues(
    base: usize,
    q0: *mut VirtQueueMem,
    q1: *mut VirtQueueMem,
    q2: *mut VirtQueueMem,
    q3: *mut VirtQueueMem,
) -> bool {
    mmio_write32(base, REG_STATUS, 0);
    memory_barrier();

    mmio_write32(base, REG_STATUS, STATUS_ACKNOWLEDGE);
    mmio_write32(base, REG_STATUS, STATUS_ACKNOWLEDGE | STATUS_DRIVER);

    mmio_write32(base, REG_DRIVER_FEATURES_SEL, 0);
    mmio_write32(base, REG_DRIVER_FEATURES, 0);
    mmio_write32(base, REG_DRIVER_FEATURES_SEL, 1);
    mmio_write32(base, REG_DRIVER_FEATURES, 1); // VIRTIO_F_VERSION_1

    let feat_status = STATUS_ACKNOWLEDGE | STATUS_DRIVER | STATUS_FEATURES_OK;
    mmio_write32(base, REG_STATUS, feat_status);
    if (mmio_read32(base, REG_STATUS) & STATUS_FEATURES_OK) == 0 {
        return false;
    }

    if !setup_modern_queue(base, 0, q0)
        || !setup_modern_queue(base, 1, q1)
        || !setup_modern_queue(base, 2, q2)
        || !setup_modern_queue(base, 3, q3)
    {
        return false;
    }

    mmio_write32(base, REG_STATUS, feat_status | STATUS_DRIVER_OK);
    memory_barrier();
    true
}

/// Runs the VirtIO 1.2 Modern v2 handshake and wires Queue 0 to `queue_mem`.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub unsafe fn init_modern_queue0(base: usize, queue_mem: *mut VirtQueueMem) -> bool {
    // 1. Reset device
    mmio_write32(base, REG_STATUS, 0);
    memory_barrier();

    // 2. Acknowledge & Driver
    mmio_write32(base, REG_STATUS, STATUS_ACKNOWLEDGE);
    mmio_write32(base, REG_STATUS, STATUS_ACKNOWLEDGE | STATUS_DRIVER);

    /*
     CATATAN PENTING VIRTIO MODERN v2 (BUAT BELAJAR):
     // Kalau lupa menyalakan bit 32 (`VIRTIO_F_VERSION_1` lewat selector 1 -> value 1),
     // QEMU modern akan menolak bit `FEATURES_OK` dan device tidak mau aktif!
     */
    mmio_write32(base, REG_DRIVER_FEATURES_SEL, 0);
    mmio_write32(base, REG_DRIVER_FEATURES, 0);
    mmio_write32(base, REG_DRIVER_FEATURES_SEL, 1);
    mmio_write32(base, REG_DRIVER_FEATURES, 1); // VIRTIO_F_VERSION_1

    let feat_status = STATUS_ACKNOWLEDGE | STATUS_DRIVER | STATUS_FEATURES_OK;
    mmio_write32(base, REG_STATUS, feat_status);
    if (mmio_read32(base, REG_STATUS) & STATUS_FEATURES_OK) == 0 {
        return false;
    }

    // 3. Configure Virtqueue 0
    if !setup_modern_queue(base, 0, queue_mem) {
        return false;
    }

    // 4. Mark DRIVER_OK
    mmio_write32(base, REG_STATUS, feat_status | STATUS_DRIVER_OK);
    memory_barrier();
    true
}
