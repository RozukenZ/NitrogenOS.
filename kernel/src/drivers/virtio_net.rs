//! Stage-25 Real VirtIO-Net Modern v2 Hardware Network Driver (`virtio-net-device`, RX Q0 + TX Q1)!

use crate::sync::IrqSpinLock;

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
use crate::arch::timer::{hardware_uptime_ms, read_hardware_counter};
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
use crate::drivers::virtio::{
    find_virtio_mmio_device, init_modern_dual_queues, memory_barrier, mmio_read32, mmio_write32,
    VirtQueueMem, VirtqDesc, DESC_F_WRITE, QUEUE_SIZE, REG_CONFIG_SPACE, REG_INTERRUPT_ACK,
    REG_INTERRUPT_STATUS, REG_QUEUE_NOTIFY, VIRTIO_DEV_NET,
};

/*
 NitrogenOS finally grew a real hardware NIC on QEMU ARM64 — no more pretending localhost is the internet!
 `virtio_net` brings up `virtio-net-device` (Device ID = 1, Modern v2) with **2 split Virtqueues**:
 - **Queue 0 (RX)**: 8 DMA buffers (1536 bytes each) camping for incoming Ethernet frames (ARP Reply,
   UDP, DNS) from QEMU's virtual router (`10.0.2.2`).
 - **Queue 1 (TX)**: Yeets raw Ethernet frames wrapped in a 12-byte `VirtioNetHdr` via volatile DMA
   + `dsb sy` so LLVM can't silently optimize our packets into the void.

 NOTE: All DMA buffers sit 4096-byte aligned in `.bss` (zero heap — this ain't Electron).
 FUTURE FIX: Hook up VirtIO-Net SPI IRQ on GICv2 so RX packets kick the CPU out of `wfi`!
                "Hardware NIC alive — real Ethernet frames in flight!"
                                                    - 21/11/2026: RozukenZ
 */

pub const VIRTIO_NET_HDR_LEN: usize = 12;
pub const MAX_ETH_FRAME: usize = 1518;
pub const NET_BUF_SIZE: usize = VIRTIO_NET_HDR_LEN + MAX_ETH_FRAME; // 1530 bytes
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
const RX_SLOT_COUNT: usize = 8;

/// Standard VirtIO 1.2 Modern `virtio_net_hdr_v1` (12 bytes prepended to every RX/TX frame).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct VirtioNetHdr {
    pub flags: u8,
    pub gso_type: u8,
    pub hdr_len: u16,
    pub gso_size: u16,
    pub csum_start: u16,
    pub csum_offset: u16,
    pub num_buffers: u16,
}

impl VirtioNetHdr {
    pub const fn zero() -> Self {
        Self {
            flags: 0,
            gso_type: 0,
            hdr_len: 0,
            gso_size: 0,
            csum_start: 0,
            csum_offset: 0,
            num_buffers: 0,
        }
    }
}

struct NetDriverState {
    base: Option<usize>,
    mac: [u8; 6],
    #[allow(dead_code)]
    rx_last_used: u16,
    tx_packets: u64,
    rx_packets: u64,
}

static NET_STATE: IrqSpinLock<NetDriverState> = IrqSpinLock::new(NetDriverState {
    base: None,
    mac: [0x52, 0x54, 0x00, 0x4E, 0x4F, 0x53],
    rx_last_used: 0,
    tx_packets: 0,
    rx_packets: 0,
});

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
static mut NET_RX_QUEUE: VirtQueueMem = VirtQueueMem::new();
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
static mut NET_TX_QUEUE: VirtQueueMem = VirtQueueMem::new();

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
#[repr(C, align(4096))]
struct NetDmaBuffers {
    rx: [[u8; NET_BUF_SIZE]; RX_SLOT_COUNT],
    tx: [u8; NET_BUF_SIZE],
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
static mut NET_DMA: NetDmaBuffers = NetDmaBuffers {
    rx: [[0u8; NET_BUF_SIZE]; RX_SLOT_COUNT],
    tx: [0u8; NET_BUF_SIZE],
};

/// Probes QEMU `virt` for `virtio-net-device`, negotiates `VIRTIO_NET_F_MAC`, arms RX Q0 & TX Q1.
pub fn init() -> Option<[u8; 6]> {
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    {
        let base = find_virtio_mmio_device(VIRTIO_DEV_NET)?;
        // VIRTIO_NET_F_MAC = bit 5 (0x20)
        const VIRTIO_NET_F_MAC: u32 = 1 << 5;

        // SAFETY: Early single-core VirtIO-Net initialization of static DMA queues & buffers.
        let mac = unsafe {
            let rx_q = core::ptr::addr_of_mut!(NET_RX_QUEUE);
            let tx_q = core::ptr::addr_of_mut!(NET_TX_QUEUE);
            if !init_modern_dual_queues(base, rx_q, tx_q, VIRTIO_NET_F_MAC) {
                return None;
            }

            // Read real 6-byte hardware MAC address from VirtIO config space (`0x100..0x105`)!
            let mut m = [0u8; 6];
            for (i, byte) in m.iter_mut().enumerate() {
                *byte = core::ptr::read_volatile((base + REG_CONFIG_SPACE + i) as *const u8);
            }

            // Arm 8 RX buffers on Queue 0 so QEMU can deliver incoming Ethernet frames immediately!
            let dma = core::ptr::addr_of_mut!(NET_DMA);
            for i in 0..RX_SLOT_COUNT {
                let buf_addr = core::ptr::addr_of_mut!((*dma).rx[i]) as u64;
                core::ptr::write_volatile(
                    core::ptr::addr_of_mut!((*rx_q).desc[i]),
                    VirtqDesc {
                        addr: buf_addr,
                        len: NET_BUF_SIZE as u32,
                        flags: DESC_F_WRITE,
                        next: 0,
                    },
                );
                core::ptr::write_volatile(core::ptr::addr_of_mut!((*rx_q).avail.ring[i]), i as u16);
            }
            memory_barrier();
            core::ptr::write_volatile(
                core::ptr::addr_of_mut!((*rx_q).avail.idx),
                RX_SLOT_COUNT as u16,
            );
            memory_barrier();
            mmio_write32(base, REG_QUEUE_NOTIFY, 0);
            m
        };

        let mut st = NET_STATE.lock();
        st.base = Some(base);
        st.mac = mac;
        st.rx_last_used = 0;
        Some(mac)
    }

    #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
    {
        None
    }
}

pub fn is_active() -> bool {
    NET_STATE.lock().base.is_some()
}

pub fn mac_address() -> [u8; 6] {
    NET_STATE.lock().mac
}

pub fn packet_counters() -> (u64, u64) {
    let st = NET_STATE.lock();
    (st.tx_packets, st.rx_packets)
}

/// Transmits one raw Ethernet II frame synchronously over `virtio-net` TX Queue 1!
pub fn send_ethernet_frame(frame: &[u8]) -> bool {
    if frame.is_empty() || frame.len() > MAX_ETH_FRAME {
        return false;
    }

    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    {
        let mut st = NET_STATE.lock();
        let Some(base) = st.base else {
            return false;
        };

        // SAFETY: Serialized TX DMA under `NET_STATE` `IrqSpinLock` with volatile writes & barriers.
        let ok = unsafe {
            let tx_q = core::ptr::addr_of_mut!(NET_TX_QUEUE);
            let dma = core::ptr::addr_of_mut!(NET_DMA);
            let tx_ptr = core::ptr::addr_of_mut!((*dma).tx) as *mut u8;

            // 1. Zero 12-byte VirtioNetHdr + copy Ethernet frame bytes with volatile writes!
            for i in 0..VIRTIO_NET_HDR_LEN {
                core::ptr::write_volatile(tx_ptr.add(i), 0);
            }
            for (i, &b) in frame.iter().enumerate() {
                core::ptr::write_volatile(tx_ptr.add(VIRTIO_NET_HDR_LEN + i), b);
            }

            let total_len = (VIRTIO_NET_HDR_LEN + frame.len()) as u32;
            core::ptr::write_volatile(
                core::ptr::addr_of_mut!((*tx_q).desc[0]),
                VirtqDesc {
                    addr: tx_ptr as u64,
                    len: total_len,
                    flags: 0,
                    next: 0,
                },
            );

            let used_before = core::ptr::read_volatile(core::ptr::addr_of!((*tx_q).used.idx));
            let expected_used = used_before.wrapping_add(1);
            let cur_avail = core::ptr::read_volatile(core::ptr::addr_of!((*tx_q).avail.idx));
            let slot = (cur_avail as usize) % QUEUE_SIZE;
            core::ptr::write_volatile(core::ptr::addr_of_mut!((*tx_q).avail.ring[slot]), 0);
            memory_barrier();
            core::ptr::write_volatile(
                core::ptr::addr_of_mut!((*tx_q).avail.idx),
                cur_avail.wrapping_add(1),
            );
            memory_barrier();
            mmio_write32(base, REG_QUEUE_NOTIFY, 1);

            let start_cnt = read_hardware_counter();
            let mut done = false;
            loop {
                memory_barrier();
                let used_now = core::ptr::read_volatile(core::ptr::addr_of!((*tx_q).used.idx));
                if used_now == expected_used {
                    done = true;
                    break;
                }
                if hardware_uptime_ms(start_cnt) >= 500 {
                    break;
                }
                core::hint::spin_loop();
            }

            let isr = mmio_read32(base, REG_INTERRUPT_STATUS);
            if isr != 0 {
                mmio_write32(base, REG_INTERRUPT_ACK, isr);
            }
            done
        };

        if ok {
            st.tx_packets = st.tx_packets.saturating_add(1);
        }
        ok
    }

    #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
    {
        false
    }
}

/// Non-blocking poll for one received Ethernet II frame from `virtio-net` RX Queue 0!
pub fn poll_rx_frame(out: &mut [u8]) -> Option<usize> {
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    {
        let mut st = NET_STATE.lock();
        let base = st.base?;

        // SAFETY: Consumes one completed RX descriptor from Queue 0 and recycles it immediately.
        unsafe {
            let rx_q = core::ptr::addr_of_mut!(NET_RX_QUEUE);
            let dma = core::ptr::addr_of_mut!(NET_DMA);
            memory_barrier();

            let isr = mmio_read32(base, REG_INTERRUPT_STATUS);
            if isr != 0 {
                mmio_write32(base, REG_INTERRUPT_ACK, isr);
            }

            let used_idx = core::ptr::read_volatile(core::ptr::addr_of!((*rx_q).used.idx));
            if st.rx_last_used == used_idx {
                return None;
            }

            let ring_slot = (st.rx_last_used as usize) % QUEUE_SIZE;
            let elem = core::ptr::read_volatile(core::ptr::addr_of!((*rx_q).used.ring[ring_slot]));
            let desc_id = (elem.id as usize) % RX_SLOT_COUNT;
            let total_rx = (elem.len as usize).min(NET_BUF_SIZE);
            st.rx_last_used = st.rx_last_used.wrapping_add(1);

            let copied = if total_rx > VIRTIO_NET_HDR_LEN {
                let eth_len = (total_rx - VIRTIO_NET_HDR_LEN).min(out.len());
                let src = (core::ptr::addr_of!((*dma).rx[desc_id]) as *const u8).add(VIRTIO_NET_HDR_LEN);
                for i in 0..eth_len {
                    out[i] = core::ptr::read_volatile(src.add(i));
                }
                Some(eth_len)
            } else {
                None
            };

            // Recycle RX buffer back to Queue 0 available ring!
            let cur_avail = core::ptr::read_volatile(core::ptr::addr_of!((*rx_q).avail.idx));
            let avail_slot = (cur_avail as usize) % QUEUE_SIZE;
            core::ptr::write_volatile(
                core::ptr::addr_of_mut!((*rx_q).avail.ring[avail_slot]),
                desc_id as u16,
            );
            memory_barrier();
            core::ptr::write_volatile(
                core::ptr::addr_of_mut!((*rx_q).avail.idx),
                cur_avail.wrapping_add(1),
            );
            memory_barrier();
            mmio_write32(base, REG_QUEUE_NOTIFY, 0);

            if copied.is_some() {
                st.rx_packets = st.rx_packets.saturating_add(1);
            }
            copied
        }
    }

    #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
    {
        let _ = out;
        None
    }
}
