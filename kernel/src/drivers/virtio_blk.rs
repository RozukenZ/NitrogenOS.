//! Stage-11 VirtIO-Blk Persistent Smartphone Storage Driver (`virtio-blk-device`, 512B sectors).

use crate::sync::SpinLock;

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
use crate::arch::timer::{hardware_uptime_ms, read_hardware_counter};
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
use crate::drivers::virtio::{
    find_virtio_mmio_device, init_modern_queue0, memory_barrier, mmio_read32, mmio_write32,
    VirtQueueMem, VirtqDesc, DESC_F_NEXT, DESC_F_WRITE, QUEUE_SIZE, REG_CONFIG_SPACE,
    REG_INTERRUPT_ACK, REG_INTERRUPT_STATUS, REG_QUEUE_NOTIFY, VIRTIO_DEV_BLK,
};
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
use crate::kprintln;

/*
 Biar data foto, catatan user, & status paket NitrogenOS gak hilang begitu HP dimatikan (reboot),
 di Stage-11 ini kita langsung bikin driver **VirtIO-Blk** sungguhan!
 Driver ini membaca & menulis sektor 512-byte langsung ke file disk virtual `target\nitrogen-storage.img`
 memakai rantai 3 descriptor VirtIO (Header -> Data 512B -> Status Byte) — jadi data yang kamu
 simpan lewat `disk-save` atau ketuk ikon `NOTES` bakal TETAP ADA meski QEMU ditutup & dibuka lagi!

 NOTE: Semua field DMA (`header`, `data`, `status`, `desc`, `avail`) WAJIB ditulis dengan
       `write_volatile` + `dsb sy` supaya compiler LLVM (`opt-level = 1`) tidak pernah menghapus
       (Dead-Store Elimination) penulisan header/descriptor yang dibaca langsung oleh hardware QEMU!
 FUTURE FIX: Bangun filesystem persisten CoW (NitrogenFS) di atas `read_sector`/`write_sector`!
                "Volatile DMA anti-elision!"
                                                    - 20/11/2026: RozukenZ
 */

pub const SECTOR_SIZE: usize = 512;
pub const PERSISTENT_NOTE_MAGIC: [u8; 4] = *b"NBLK";

pub const VIRTIO_BLK_T_IN: u32 = 0; // Read from disk
pub const VIRTIO_BLK_T_OUT: u32 = 1; // Write to disk

/// Errors returned by persistent block storage operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlkError {
    DeviceNotReady,
    SectorOutOfRange,
    IoHardwareError(u8),
    Timeout,
    /// Stage-22: 128-bit EL1 AEAD authentication tag mismatch (disk bit-flip or offline tampering!).
    IntegrityTamperDetected,
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
#[repr(C)]
#[derive(Clone, Copy)]
struct VirtioBlkReqHeader {
    req_type: u32,
    reserved: u32,
    sector: u64,
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
#[repr(C, align(4096))]
struct BlkDmaBundle {
    header: VirtioBlkReqHeader,
    data: [u8; SECTOR_SIZE],
    status: u8,
}

struct BlkDriverState {
    base: Option<usize>,
    capacity_sectors: u64,
    #[allow(dead_code)]
    last_used_idx: u16,
}

static BLK_STATE: SpinLock<BlkDriverState> = SpinLock::new(BlkDriverState {
    base: None,
    capacity_sectors: 0,
    last_used_idx: 0,
});

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
static mut BLK_QUEUE: VirtQueueMem = VirtQueueMem::new();
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
static mut BLK_DMA: BlkDmaBundle = BlkDmaBundle {
    header: VirtioBlkReqHeader {
        req_type: 0,
        reserved: 0,
        sector: 0,
    },
    data: [0u8; SECTOR_SIZE],
    status: 0,
};

/// Probes QEMU `virt` VirtIO-MMIO for `virtio-blk-device` and reads its 512-byte sector capacity.
pub fn init() -> Option<u64> {
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    {
        let base = find_virtio_mmio_device(VIRTIO_DEV_BLK)?;
        // SAFETY: Single-core early boot initialization of static VirtIO-Blk queue 0.
        let capacity_sectors = unsafe {
            let q = core::ptr::addr_of_mut!(BLK_QUEUE);
            if !init_modern_queue0(base, q) {
                return None;
            }
            let cap_lo = mmio_read32(base, REG_CONFIG_SPACE) as u64;
            let cap_hi = mmio_read32(base, REG_CONFIG_SPACE + 4) as u64;
            (cap_hi << 32) | cap_lo
        };

        let mut st = BLK_STATE.lock();
        st.base = Some(base);
        st.capacity_sectors = capacity_sectors;
        st.last_used_idx = 0;
        Some(capacity_sectors)
    }

    #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
    {
        None
    }
}

pub fn capacity_kib() -> u64 {
    BLK_STATE.lock().capacity_sectors / 2
}

pub fn is_active() -> bool {
    BLK_STATE.lock().base.is_some()
}

/// Reads one 512-byte sector from the persistent VirtIO block disk.
pub fn read_sector(sector: u64, out: &mut [u8; SECTOR_SIZE]) -> Result<(), BlkError> {
    transfer_sector(VIRTIO_BLK_T_IN, sector, out)
}

/// Writes one 512-byte sector to the persistent VirtIO block disk (`nitrogen-storage.img`).
pub fn write_sector(sector: u64, data: &[u8; SECTOR_SIZE]) -> Result<(), BlkError> {
    let mut copy = *data;
    transfer_sector(VIRTIO_BLK_T_OUT, sector, &mut copy)
}

fn transfer_sector(req_type: u32, sector: u64, buf: &mut [u8; SECTOR_SIZE]) -> Result<(), BlkError> {
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    {
        let mut st = BLK_STATE.lock();
        let base = st.base.ok_or(BlkError::DeviceNotReady)?;
        if sector >= st.capacity_sectors {
            return Err(BlkError::SectorOutOfRange);
        }

        // SAFETY: Exclusive access guaranteed by `BLK_STATE` SpinLock; every DMA write is volatile.
        unsafe {
            let q = core::ptr::addr_of_mut!(BLK_QUEUE);
            let dma = core::ptr::addr_of_mut!(BLK_DMA);
            let hdr_ptr = core::ptr::addr_of_mut!((*dma).header);
            let data_ptr = core::ptr::addr_of_mut!((*dma).data) as *mut u8;
            let status_ptr = core::ptr::addr_of_mut!((*dma).status);

            /*
             KODE LAMA YANG KENA `IoHardwareError(255)` (DIKOMEN BUAT BELAJAR):
             // (*hdr) = VirtioBlkReqHeader { req_type, reserved: 0, sector };
             // (*q).desc[0].addr = hdr as u64;
             //
             // KENAPA WAJIB `write_volatile` DI DMA KERNEL:
             // Dengan `opt-level = 1`, LLVM melihat `BLK_REQ_HDR` hanya ditulis lalu tak pernah
             // dibaca lagi oleh Rust (karena yang membaca adalah hardware DMA QEMU!), sehingga
             // optimizer bisa mengabaikan/menunda penulisan ke RAM. Dengan `write_volatile`,
             // setiap byte descriptor & header dijamin 100% langsung masuk ke RAM sebelum notify!
             */
            core::ptr::write_volatile(
                hdr_ptr,
                VirtioBlkReqHeader {
                    req_type,
                    reserved: 0,
                    sector,
                },
            );
            if req_type == VIRTIO_BLK_T_OUT {
                for (i, &b) in buf.iter().enumerate() {
                    core::ptr::write_volatile(data_ptr.add(i), b);
                }
            }
            core::ptr::write_volatile(status_ptr, 0xFF);

            let desc_base = core::ptr::addr_of_mut!((*q).desc) as *mut VirtqDesc;
            core::ptr::write_volatile(
                desc_base.add(0),
                VirtqDesc {
                    addr: hdr_ptr as u64,
                    len: core::mem::size_of::<VirtioBlkReqHeader>() as u32,
                    flags: DESC_F_NEXT,
                    next: 1,
                },
            );
            core::ptr::write_volatile(
                desc_base.add(1),
                VirtqDesc {
                    addr: data_ptr as u64,
                    len: SECTOR_SIZE as u32,
                    flags: DESC_F_NEXT
                        | if req_type == VIRTIO_BLK_T_IN {
                            DESC_F_WRITE
                        } else {
                            0
                        },
                    next: 2,
                },
            );
            core::ptr::write_volatile(
                desc_base.add(2),
                VirtqDesc {
                    addr: status_ptr as u64,
                    len: 1,
                    flags: DESC_F_WRITE,
                    next: 0,
                },
            );

            // Synchronize with the live hardware `used.idx` BEFORE kicking QEMU so we always
            // wait specifically for THIS request's completion (prevents off-by-one ring desync!).
            let used_before = core::ptr::read_volatile(core::ptr::addr_of!((*q).used.idx));
            let expected_used = used_before.wrapping_add(1);

            let cur_avail = core::ptr::read_volatile(core::ptr::addr_of!((*q).avail.idx));
            let avail_slot = (cur_avail as usize) % QUEUE_SIZE;
            core::ptr::write_volatile(
                core::ptr::addr_of_mut!((*q).avail.ring[avail_slot]),
                0u16,
            );
            memory_barrier();
            core::ptr::write_volatile(
                core::ptr::addr_of_mut!((*q).avail.idx),
                cur_avail.wrapping_add(1),
            );
            memory_barrier();
            mmio_write32(base, REG_QUEUE_NOTIFY, 0);

            /*
             BUG NYATA YANG BARU KITA TANGKAP LIVE DI STAGE-12 (DIKOMEN BUAT BELAJAR):
             // let mut spins = 0u32;
             // while st.last_used_idx == read_volatile(&(*q).used.idx) {
             //     spins += 1;
             //     if spins > 2_000_000 { return Err(BlkError::Timeout); }
             // }
             //
             // KENAPA INI BIKIN `used_len=513 / status=255` (OFF-BY-ONE DESYNC!):
             // 2 juta spin kosong cuma butuh ~3 ms di QEMU TCG — lebih cepat dari 1 kali flush
             // disk NTFS Windows! Akibatnya write pertama kena Timeout sebelum `last_used_idx`
             // naik, lalu 2 ms kemudian QEMU selesai menulis (`used.idx` naik 1). Semua request
             // berikutnya langsung keluar loop lebih awal membaca hasil request sebelumnya dan
             // melihat `status = 0xFF` (255)! Solusinya: tunggu pakai ARM64 hardware timer (2000 ms)
             // dan bandingkan terhadap `expected_used = used_before + 1`!
             */
            let start_cnt = read_hardware_counter();
            while core::ptr::read_volatile(core::ptr::addr_of!((*q).used.idx)) != expected_used {
                if hardware_uptime_ms(start_cnt) >= 2000 {
                    return Err(BlkError::Timeout);
                }
                core::hint::spin_loop();
            }
            memory_barrier();

            let used_slot = (used_before as usize) % QUEUE_SIZE;
            let used_elem = core::ptr::read_volatile(core::ptr::addr_of!((*q).used.ring[used_slot]));
            st.last_used_idx = expected_used;

            let isr = mmio_read32(base, REG_INTERRUPT_STATUS);
            if isr != 0 {
                mmio_write32(base, REG_INTERRUPT_ACK, isr);
            }

            let status = core::ptr::read_volatile(status_ptr);
            if status != 0 {
                kprintln!(
                    "[disk][debug] req={} sector={} used_id={} used_len={} status={}",
                    req_type,
                    sector,
                    used_elem.id,
                    used_elem.len,
                    status
                );
                return Err(BlkError::IoHardwareError(status));
            }
            if req_type == VIRTIO_BLK_T_IN {
                for (i, byte) in buf.iter_mut().enumerate() {
                    *byte = core::ptr::read_volatile(data_ptr.add(i));
                }
            }
        }
        Ok(())
    }

    #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
    {
        let _ = (req_type, sector, buf);
        Err(BlkError::DeviceNotReady)
    }
}

/// Encodes a short persistent user note into a 512-byte sector tagged with `"NBLK"`.
pub fn encode_persistent_note_sector(note: &str) -> [u8; SECTOR_SIZE] {
    let mut sector = [0u8; SECTOR_SIZE];
    sector[0..4].copy_from_slice(&PERSISTENT_NOTE_MAGIC);
    let bytes = note.as_bytes();
    let len = bytes.len().min(SECTOR_SIZE - 8);
    sector[4..8].copy_from_slice(&(len as u32).to_le_bytes());
    sector[8..8 + len].copy_from_slice(&bytes[..len]);
    sector
}

/// Decodes a `"NBLK"`-tagged 512-byte sector back into a UTF-8 note slice (if present).
pub fn decode_persistent_note_sector(sector: &[u8; SECTOR_SIZE]) -> Option<&str> {
    if sector[0..4] != PERSISTENT_NOTE_MAGIC {
        return None;
    }
    let len = u32::from_le_bytes([sector[4], sector[5], sector[6], sector[7]]) as usize;
    if len > SECTOR_SIZE - 8 {
        return None;
    }
    core::str::from_utf8(&sector[8..8 + len]).ok()
}
