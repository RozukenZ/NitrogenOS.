//! Stage-11 VirtIO-Input Absolute Touchscreen Driver (`virtio-tablet-device`) for Portrait UI!

use crate::drivers::mobile::TouchInputEvent;
use crate::drivers::ramfb::{RAMFB_HEIGHT, RAMFB_WIDTH};
use crate::sync::SpinLock;

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
use crate::drivers::virtio::{
    find_virtio_mmio_device, init_modern_queue0, memory_barrier, mmio_read32, mmio_write32,
    VirtQueueMem, DESC_F_WRITE, QUEUE_SIZE, REG_INTERRUPT_ACK, REG_INTERRUPT_STATUS,
    REG_QUEUE_NOTIFY, VIRTIO_DEV_INPUT,
};

/*
 Sekarang layar potret 360x640 NitrogenOS bisa beneran DISENTUH / DIKLIK langsung pakai mouse
 di jendela QEMU Windows! Driver ini membaca paket `virtio_input_event` 8-byte (EV_ABS `0..32767`
 + EV_KEY `BTN_LEFT`/`BTN_TOUCH` + EV_SYN), lalu memetakannya presisi ke koordinat layar HP
 `(0..360, 0..640)` menjadi `TouchInputEvent::TouchDown`!

 NOTE: Menggunakan polling non-blocking di loop `NitrogenSH` supaya ketikan serial & sentuhan
       layar HP bisa dipakai berbarengan tanpa saling memblokir.
 FUTURE FIX: Pasang IRQ VirtIO-Input di GICv2 SPI + multi-touch pinch/swipe gesture recognizer.
                "Layar sentuh HP nyala!"
                                                    - 20/11/2026: RozukenZ
 */

pub const EV_SYN: u16 = 0x00;
pub const EV_KEY: u16 = 0x01;
pub const EV_ABS: u16 = 0x03;

pub const ABS_X: u16 = 0x00;
pub const ABS_Y: u16 = 0x01;
pub const BTN_LEFT: u16 = 0x110;
pub const BTN_TOUCH: u16 = 0x14A;

/// Linux / VirtIO-Input 8-byte raw hardware event packet.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtioInputEvent {
    pub ev_type: u16,
    pub code: u16,
    pub value: u32,
}

impl VirtioInputEvent {
    pub const fn zero() -> Self {
        Self {
            ev_type: 0,
            code: 0,
            value: 0,
        }
    }
}

/// Stateful decoder mapping raw VirtIO absolute coordinates (`0..=32767`) to portrait screen pixels.
pub struct TouchDecoder {
    last_x: u16,
    last_y: u16,
    moved: bool,
    pending_press: bool,
    pending_release: bool,
}

impl TouchDecoder {
    pub const fn new() -> Self {
        Self {
            last_x: 0,
            last_y: 0,
            moved: false,
            pending_press: false,
            pending_release: false,
        }
    }

    /// Feeds one raw `VirtioInputEvent` and returns a normalized [`TouchInputEvent`] on `EV_SYN`.
    pub fn feed(&mut self, ev: VirtioInputEvent) -> Option<TouchInputEvent> {
        match ev.ev_type {
            EV_ABS => {
                if ev.code == ABS_X {
                    self.last_x = scale_abs_coord(ev.value, RAMFB_WIDTH);
                    self.moved = true;
                } else if ev.code == ABS_Y {
                    self.last_y = scale_abs_coord(ev.value, RAMFB_HEIGHT);
                    self.moved = true;
                }
                None
            }
            EV_KEY if ev.code == BTN_LEFT || ev.code == BTN_TOUCH => {
                if ev.value != 0 {
                    self.pending_press = true;
                } else {
                    self.pending_release = true;
                }
                None
            }
            EV_SYN => {
                if self.pending_press {
                    self.pending_press = false;
                    self.moved = false;
                    Some(TouchInputEvent::TouchDown {
                        pointer_id: 0,
                        x: self.last_x,
                        y: self.last_y,
                    })
                } else if self.pending_release {
                    self.pending_release = false;
                    self.moved = false;
                    Some(TouchInputEvent::TouchUp { pointer_id: 0 })
                } else if self.moved {
                    // [Catatan Belajar] Sebelumnya `EV_SYN` saat hover/gerak mouse mengembalikan
                    // `None`, sehingga kursor panah di layar QEMU tidak bisa mengikuti posisi mouse
                    // laptop sebelum diklik! Sekarang langsung pancarkan `TouchMove` tiap koordinat berubah.
                    // } else { None }
                    self.moved = false;
                    Some(TouchInputEvent::TouchMove {
                        pointer_id: 0,
                        x: self.last_x,
                        y: self.last_y,
                    })
                } else {
                    None
                }
            }
            _ => None,
        }
    }
}

/// Converts VirtIO absolute axis (`0..=32767`) into `[0..max_pixels)` using pure integer math.
pub const fn scale_abs_coord(raw: u32, max_pixels: usize) -> u16 {
    let clamped = if raw > 32767 { 32767 } else { raw };
    ((clamped as u64 * max_pixels as u64) / 32768) as u16
}

struct TouchDriverState {
    base: Option<usize>,
    #[allow(dead_code)]
    last_used_idx: u16,
    #[allow(dead_code)]
    decoder: TouchDecoder,
}

static TOUCH_STATE: SpinLock<TouchDriverState> = SpinLock::new(TouchDriverState {
    base: None,
    last_used_idx: 0,
    decoder: TouchDecoder::new(),
});

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
static mut TOUCH_QUEUE: VirtQueueMem = VirtQueueMem::new();
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
static mut TOUCH_EVENTS: [VirtioInputEvent; QUEUE_SIZE] = [VirtioInputEvent::zero(); QUEUE_SIZE];

/// Probes QEMU `virt` VirtIO-MMIO for `virtio-tablet-device` and arms 16 RX event buffers.
pub fn init() -> bool {
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    {
        let Some(base) = find_virtio_mmio_device(VIRTIO_DEV_INPUT) else {
            return false;
        };

        // SAFETY: Single-core early boot initialization of static Virtqueue & event buffers.
        unsafe {
            let q = core::ptr::addr_of_mut!(TOUCH_QUEUE);
            if !init_modern_queue0(base, q) {
                return false;
            }

            let ev_base = core::ptr::addr_of_mut!(TOUCH_EVENTS) as *mut VirtioInputEvent;
            for i in 0..QUEUE_SIZE {
                (*q).desc[i].addr = ev_base.add(i) as u64;
                (*q).desc[i].len = core::mem::size_of::<VirtioInputEvent>() as u32;
                (*q).desc[i].flags = DESC_F_WRITE;
                (*q).desc[i].next = 0;
                (*q).avail.ring[i] = i as u16;
            }
            memory_barrier();
            (*q).avail.idx = QUEUE_SIZE as u16;
            memory_barrier();
            mmio_write32(base, REG_QUEUE_NOTIFY, 0);
        }

        let mut st = TOUCH_STATE.lock();
        st.base = Some(base);
        st.last_used_idx = 0;
        true
    }

    #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
    {
        false
    }
}

pub fn is_active() -> bool {
    TOUCH_STATE.lock().base.is_some()
}

/// Stage-47: O(1) non-consuming peek checking whether the user has queued a new touch/mouse event
/// in the VirtIO-Input used ring! Allows UI settle animations to IMMEDIATELY yield to new gestures
/// instead of forcing the user to wait for animations to finish!
pub fn has_pending_event() -> bool {
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    {
        let st = TOUCH_STATE.lock();
        if st.base.is_none() {
            return false;
        }
        // SAFETY: Read-only volatile check of `used.idx` written by VirtIO-Input DMA.
        unsafe {
            let q = core::ptr::addr_of!(TOUCH_QUEUE);
            memory_barrier();
            st.last_used_idx != core::ptr::read_volatile(&(*q).used.idx)
        }
    }
    #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
    {
        false
    }
}

/// Non-blocking poll for the next normalized touchscreen event from QEMU `virtio-tablet-device`.
pub fn poll_touch_event() -> Option<TouchInputEvent> {
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    {
        let mut st = TOUCH_STATE.lock();
        let base = st.base?;

        // SAFETY: Reads used ring written by QEMU DMA and recycles completed descriptor cleanly.
        unsafe {
            let q = core::ptr::addr_of_mut!(TOUCH_QUEUE);
            memory_barrier();

            let isr = mmio_read32(base, REG_INTERRUPT_STATUS);
            if isr != 0 {
                mmio_write32(base, REG_INTERRUPT_ACK, isr);
            }

            let mut recycled = false;
            let mut result = None;
            while st.last_used_idx != core::ptr::read_volatile(&(*q).used.idx) {
                let slot = (st.last_used_idx as usize) % QUEUE_SIZE;
                let elem = core::ptr::read_volatile(&(*q).used.ring[slot]);
                let desc_id = (elem.id as usize) % QUEUE_SIZE;
                let ev_ptr = (core::ptr::addr_of!(TOUCH_EVENTS) as *const VirtioInputEvent).add(desc_id);
                let ev = core::ptr::read_volatile(ev_ptr);

                st.last_used_idx = st.last_used_idx.wrapping_add(1);

                // Recycle descriptor back to the available ring (batch MMIO notify once outside loop!)
                let avail_slot = ((*q).avail.idx as usize) % QUEUE_SIZE;
                (*q).avail.ring[avail_slot] = desc_id as u16;
                memory_barrier();
                (*q).avail.idx = (*q).avail.idx.wrapping_add(1);
                recycled = true;

                if let Some(touch_ev) = st.decoder.feed(ev) {
                    result = Some(touch_ev);
                    break;
                }
            }
            /*
             KODE LAMA STAGE-11..35 (DIKOMEN BUAT BELAJAR — JANGAN DIHAPUS!):
             // mmio_write32(base, REG_QUEUE_NOTIFY, 0); // dipanggil di DALAM loop untuk tiap sub-paket ABS_X/ABS_Y/EV_SYN!
             // KENAPA DIGANTI DI STAGE-36:
             // Memanggil MMIO notify 3x per 1 gerak mouse menyebabkan 3x VM-exit QEMU yang
             // menumpuk overhead input seiring waktu. Dengan 1x notify batch setelah loop, overhead turun 3x!
             */
            if recycled {
                memory_barrier();
                mmio_write32(base, REG_QUEUE_NOTIFY, 0);
            }
            result
        }
    }

    #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
    {
        None
    }
}
