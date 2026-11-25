//! Stage-38/39 VirtIO-Sound 1.2 MMIO Hardware Audio Driver (`VIRTIO_DEV_SND = 25`)!
//! Streams pure 16-bit Stereo `44.1 kHz` PCM (real user MP3/MP4 IMA-ADPCM + Hi-Fi 808 Bass Synth!)
//! through a 4-period (`185 ms`) anti-underrun DMA ring with INSTANT `PCM_STOP + RELEASE` on Pause
//! (eliminates the Windows DirectSound looping-buzz glitch completely!).

use crate::audio::{IntegerMusicSynth, MusicTrack};
use crate::sync::SpinLock;

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
use core::ptr::{read_volatile, write_volatile};
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
use crate::drivers::virtio::{
    find_virtio_mmio_device, init_modern_quad_queues, memory_barrier, mmio_write32, VirtQueueMem,
    DESC_F_NEXT, DESC_F_WRITE, QUEUE_SIZE, REG_QUEUE_NOTIFY, VIRTIO_DEV_SND,
};

/*
 Stage-39 Perbaikan Audio Kritis (Fix Bug Suara Ngeloop Saat Pause & Suara Jernih Bebas Putus-Putus!):
 KODE LAMA STAGE-38 (DIKOMEN BUAT BELAJAR — JANGAN DIHAPUS!):
 // pub const PCM_PERIOD_FRAMES: usize = 1024; // hanya 23 ms x 2 slot = 46 ms (mudah underrun saat render FHD!)
 // init(): langsung kirim VIRTIO_SND_R_PCM_START saat boot!
 // pump(): if !playing { return; } // <-- BUG: DirectSound host terus memutar ulang 4096B buffer terakhir (ngeloop!)
 //
 // KENAPA DIPERBAIKI DI STAGE-39:
 // 1. Menaikkan ring ke 4 slot x 2048 stereo frames (8192B = 46.4 ms x 4 = 185 ms cushion!)
 //    sehingga render layar FHD 1080x1920 tidak pernah memutus/membuat suara berderak!
 // 2. Saat Pause (`playing == false`), driver langsung mengirim `PCM_STOP -> PCM_RELEASE -> SET_PARAMS -> PREPARE`
 //    + meng-nol-kan buffer DMA sehingga Windows DirectSound langsung HENNING SEKETIKA (0 suara ngeloop!).
 // 3. Saat Play (`playing == true`), driver memanggil `PCM_START` lalu mengisi seluruh 4 slot sekaligus!
 */

pub const VIRTIO_SND_R_PCM_SET_PARAMS: u32 = 0x0101;
pub const VIRTIO_SND_R_PCM_PREPARE: u32 = 0x0102;
pub const VIRTIO_SND_R_PCM_RELEASE: u32 = 0x0103;
pub const VIRTIO_SND_R_PCM_START: u32 = 0x0104;
pub const VIRTIO_SND_R_PCM_STOP: u32 = 0x0105;
pub const VIRTIO_SND_S_OK: u32 = 0x8000;

pub const VIRTIO_SND_PCM_FMT_S16: u8 = 5;
pub const VIRTIO_SND_PCM_RATE_44100: u8 = 6;

/// Stage-43: 5 ring slots x 3072 stereo frames (12288 B = 69.6 ms each) = **348 ms** anti-underrun buffer!
/// (Max descriptor index = `5 * 3 - 1 = 14 < QUEUE_SIZE (16)` — 100% safe!)
/*
 KODE LAMA STAGE-39 (DIKOMEN BUAT BELAJAR — JANGAN DIHAPUS!):
 // pub const TX_RING_SLOTS: usize = 4;
 // pub const PCM_PERIOD_FRAMES: usize = 2048; // 185 ms total (bisa habis saat animasi swipe > 185 ms!)
 // KENAPA DINAIKKAN DI STAGE-43:
 // Dinaikkan menjadi 5 x 3072 frame = 348 ms cushion + dipompa langsung di dalam `pace_animation_frame()`
 // dan `TouchMove` drag loop agar musik tetap 100% halus tanpa patah-patah saat swipe Home Screen!
 */
pub const TX_RING_SLOTS: usize = 5;
pub const PCM_PERIOD_FRAMES: usize = 3072;
pub const PCM_PERIOD_SAMPLES: usize = PCM_PERIOD_FRAMES * 2;
pub const PCM_PERIOD_BYTES: usize = PCM_PERIOD_SAMPLES * 2;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct VirtioSndPcmSetParams {
    pub code: u32,
    pub stream_id: u32,
    pub buffer_bytes: u32,
    pub period_bytes: u32,
    pub features: u32,
    pub channels: u8,
    pub format: u8,
    pub rate: u8,
    pub padding: u8,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct VirtioSndPcmHdr {
    pub code: u32,
    pub stream_id: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct VirtioSndStatus {
    pub code: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct VirtioSndPcmXfer {
    pub stream_id: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct VirtioSndPcmStatus {
    pub status: u32,
    pub latency_bytes: u32,
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
#[repr(C, align(4096))]
struct SndDmaBundle {
    ctrl_q: VirtQueueMem,
    event_q: VirtQueueMem,
    tx_q: VirtQueueMem,
    rx_q: VirtQueueMem,
    set_params: VirtioSndPcmSetParams,
    pcm_hdr: VirtioSndPcmHdr,
    ctrl_resp: VirtioSndStatus,
    tx_xfer: [VirtioSndPcmXfer; TX_RING_SLOTS],
    tx_pcm: [[i16; PCM_PERIOD_SAMPLES]; TX_RING_SLOTS],
    tx_resp: [VirtioSndPcmStatus; TX_RING_SLOTS],
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
static mut SND_DMA: SndDmaBundle = SndDmaBundle {
    ctrl_q: VirtQueueMem::new(),
    event_q: VirtQueueMem::new(),
    tx_q: VirtQueueMem::new(),
    rx_q: VirtQueueMem::new(),
    set_params: VirtioSndPcmSetParams {
        code: VIRTIO_SND_R_PCM_SET_PARAMS,
        stream_id: 0,
        buffer_bytes: (PCM_PERIOD_BYTES * TX_RING_SLOTS) as u32,
        period_bytes: PCM_PERIOD_BYTES as u32,
        features: 0,
        channels: 2,
        format: VIRTIO_SND_PCM_FMT_S16,
        rate: VIRTIO_SND_PCM_RATE_44100,
        padding: 0,
    },
    pcm_hdr: VirtioSndPcmHdr {
        code: VIRTIO_SND_R_PCM_PREPARE,
        stream_id: 0,
    },
    ctrl_resp: VirtioSndStatus { code: 0 },
    tx_xfer: [VirtioSndPcmXfer { stream_id: 0 }; TX_RING_SLOTS],
    tx_pcm: [[0i16; PCM_PERIOD_SAMPLES]; TX_RING_SLOTS],
    tx_resp: [VirtioSndPcmStatus {
        status: 0,
        latency_bytes: 0,
    }; TX_RING_SLOTS],
};

#[allow(dead_code)]
struct SndDriverState {
    base: usize,
    ready: bool,
    streaming: bool,
    ctrl_avail_idx: u16,
    ctrl_used_idx: u16,
    tx_avail_idx: u16,
    tx_used_idx: u16,
    tx_inflight: u8,
    tx_slot: usize,
    synth: IntegerMusicSynth,
    periods_sent: u64,
}

impl SndDriverState {
    const fn new() -> Self {
        Self {
            base: 0,
            ready: false,
            streaming: false,
            ctrl_avail_idx: 0,
            ctrl_used_idx: 0,
            tx_avail_idx: 0,
            tx_used_idx: 0,
            tx_inflight: 0,
            tx_slot: 0,
            synth: IntegerMusicSynth::new(),
            periods_sent: 0,
        }
    }
}

static SND_STATE: SpinLock<SndDriverState> = SpinLock::new(SndDriverState::new());

/// Probes VirtIO-MMIO for `virtio-sound-device` (`ID = 25`) and prepares Stream 0 (`44.1kHz Stereo S16_LE`)
/// WITHOUT starting playback yet (stays 100% silent until user presses Play!).
pub fn init() -> bool {
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    {
        let Some(base) = find_virtio_mmio_device(VIRTIO_DEV_SND) else {
            return false;
        };
        let ok = unsafe {
            let dma = core::ptr::addr_of_mut!(SND_DMA);
            init_modern_quad_queues(
                base,
                core::ptr::addr_of_mut!((*dma).ctrl_q),
                core::ptr::addr_of_mut!((*dma).event_q),
                core::ptr::addr_of_mut!((*dma).tx_q),
                core::ptr::addr_of_mut!((*dma).rx_q),
            )
        };
        if !ok {
            return false;
        }
        let mut st = SND_STATE.lock();
        st.base = base;
        st.ctrl_avail_idx = 0;
        st.ctrl_used_idx = 0;
        st.tx_avail_idx = 0;
        st.tx_used_idx = 0;
        st.tx_inflight = 0;

        let p_ok = unsafe { send_ctrl_set_params(&mut st) };
        let prep_ok = p_ok && unsafe { send_ctrl_pcm_cmd(&mut st, VIRTIO_SND_R_PCM_PREPARE) };
        st.ready = prep_ok;
        st.streaming = false;
        prep_ok
    }

    #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
    {
        false
    }
}

pub fn is_active() -> bool {
    SND_STATE.lock().ready
}

pub fn periods_sent() -> u64 {
    SND_STATE.lock().periods_sent
}

/// Stage-39: Resets the real ADPCM / Hi-Fi synth stream position when user switches tracks or scrubs seek bar!
pub fn reset_track_decoder(track_idx: u8, seek_ms: u32) {
    SND_STATE.lock().synth.reset_for_track(track_idx, seek_ms);
}

/// Stage-49: Resets & seeks the IMA-ADPCM audio decoder for the user's real NVID video soundtrack!
pub fn reset_video_audio_decoder(adpcm: &[u8], sample_rate_hz: u32, seek_ms: u32) {
    SND_STATE
        .lock()
        .synth
        .reset_for_external_adpcm(adpcm, sample_rate_hz, seek_ms);
}

/// Stage-49: Non-blocking 4-period VirtIO-Sound pump for real `NVID v1` user video soundtrack!
pub fn pump_video_adpcm_if_ready(adpcm: &[u8], sample_rate_hz: u32, playing: bool) -> bool {
    if !playing || adpcm.is_empty() {
        stop_playback();
        return false;
    }

    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    {
        let mut st = SND_STATE.lock();
        if !st.ready {
            return false;
        }
        unsafe {
            if !st.streaming {
                if !send_ctrl_pcm_cmd(&mut st, VIRTIO_SND_R_PCM_START) {
                    return false;
                }
                st.streaming = true;
            }
            let dma = core::ptr::addr_of_mut!(SND_DMA);
            memory_barrier();
            let dev_used = read_volatile(core::ptr::addr_of!((*dma).tx_q.used.idx));
            while st.tx_used_idx != dev_used {
                st.tx_used_idx = st.tx_used_idx.wrapping_add(1);
                st.tx_inflight = st.tx_inflight.saturating_sub(1);
            }
            let mut pushed = false;
            while usize::from(st.tx_inflight) < TX_RING_SLOTS {
                let slot = st.tx_slot % TX_RING_SLOTS;
                st.tx_slot = (slot + 1) % TX_RING_SLOTS;
                let pcm_buf = &mut (*dma).tx_pcm[slot];
                st.synth
                    .fill_pcm_stereo_from_external_adpcm(adpcm, sample_rate_hz, true, pcm_buf);

                let d0 = slot * 3;
                let d1 = d0 + 1;
                let d2 = d0 + 2;

                write_volatile(
                    core::ptr::addr_of_mut!((*dma).tx_xfer[slot]),
                    VirtioSndPcmXfer { stream_id: 0 },
                );
                write_volatile(
                    core::ptr::addr_of_mut!((*dma).tx_resp[slot]),
                    VirtioSndPcmStatus {
                        status: 0,
                        latency_bytes: 0,
                    },
                );

                (*dma).tx_q.desc[d0].addr = core::ptr::addr_of!((*dma).tx_xfer[slot]) as u64;
                (*dma).tx_q.desc[d0].len = core::mem::size_of::<VirtioSndPcmXfer>() as u32;
                (*dma).tx_q.desc[d0].flags = DESC_F_NEXT;
                (*dma).tx_q.desc[d0].next = d1 as u16;

                (*dma).tx_q.desc[d1].addr = core::ptr::addr_of!((*dma).tx_pcm[slot]) as u64;
                (*dma).tx_q.desc[d1].len = PCM_PERIOD_BYTES as u32;
                (*dma).tx_q.desc[d1].flags = DESC_F_NEXT;
                (*dma).tx_q.desc[d1].next = d2 as u16;

                (*dma).tx_q.desc[d2].addr = core::ptr::addr_of!((*dma).tx_resp[slot]) as u64;
                (*dma).tx_q.desc[d2].len = core::mem::size_of::<VirtioSndPcmStatus>() as u32;
                (*dma).tx_q.desc[d2].flags = DESC_F_WRITE;
                (*dma).tx_q.desc[d2].next = 0;

                let ring_slot = (st.tx_avail_idx as usize) % QUEUE_SIZE;
                write_volatile(
                    core::ptr::addr_of_mut!((*dma).tx_q.avail.ring[ring_slot]),
                    d0 as u16,
                );
                st.tx_avail_idx = st.tx_avail_idx.wrapping_add(1);
                st.tx_inflight = st.tx_inflight.saturating_add(1);
                st.periods_sent = st.periods_sent.saturating_add(1);
                pushed = true;
            }
            if pushed {
                memory_barrier();
                write_volatile(core::ptr::addr_of_mut!((*dma).tx_q.avail.idx), st.tx_avail_idx);
                memory_barrier();
                mmio_write32(st.base, REG_QUEUE_NOTIFY, 2);
            }
            true
        }
    }

    #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
    {
        let _ = (adpcm, sample_rate_hz);
        false
    }
}

/// Stage-39: Immediately stops & releases DirectSound host playback on Pause (ZERO looping buzz!)
/// and cleanly re-prepares Stream 0 so the next Play starts crisp and instant!
pub fn stop_playback() {
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    {
        let mut st = SND_STATE.lock();
        if !st.ready || !st.streaming {
            return;
        }
        unsafe {
            let _ = send_ctrl_pcm_cmd(&mut st, VIRTIO_SND_R_PCM_STOP);
            let _ = send_ctrl_pcm_cmd(&mut st, VIRTIO_SND_R_PCM_RELEASE);
            // Re-collect any TX buffers QEMU flushed back on STOP/RELEASE
            let dma = core::ptr::addr_of_mut!(SND_DMA);
            memory_barrier();
            st.tx_used_idx = read_volatile(core::ptr::addr_of!((*dma).tx_q.used.idx));
            st.tx_inflight = 0;
            for slot in 0..TX_RING_SLOTS {
                for s in (*dma).tx_pcm[slot].iter_mut() {
                    *s = 0;
                }
            }
            // Re-prepare Stream 0 cleanly so next Play is instantaneous!
            let _ = send_ctrl_set_params(&mut st);
            let _ = send_ctrl_pcm_cmd(&mut st, VIRTIO_SND_R_PCM_PREPARE);
        }
        st.streaming = false;
    }
}

/// Non-blocking 4-period PCM pump:
/// - Automatically starts Stream 0 when `playing == true` and stops/flushes to instant silence when `playing == false`!
/// - Fills ALL free DMA slots (up to `185 ms` cushion) so FHD UI rendering NEVER stutters audio!
/// - Returns real-time 5-band PCM spectrum (`Some([u8; 5])`) computed directly from the live music!
pub fn pump_pcm_if_ready(track_idx: u8, track: &MusicTrack, playing: bool) -> Option<[u8; 5]> {
    if !playing {
        stop_playback();
        return None;
    }

    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    {
        let mut st = SND_STATE.lock();
        if !st.ready {
            return None;
        }
        unsafe {
            if !st.streaming {
                if !send_ctrl_pcm_cmd(&mut st, VIRTIO_SND_R_PCM_START) {
                    return None;
                }
                st.streaming = true;
            }
            let dma = core::ptr::addr_of_mut!(SND_DMA);
            memory_barrier();
            let dev_used = read_volatile(core::ptr::addr_of!((*dma).tx_q.used.idx));
            while st.tx_used_idx != dev_used {
                st.tx_used_idx = st.tx_used_idx.wrapping_add(1);
                st.tx_inflight = st.tx_inflight.saturating_sub(1);
            }
            let mut pushed = false;
            while usize::from(st.tx_inflight) < TX_RING_SLOTS {
                let slot = st.tx_slot % TX_RING_SLOTS;
                st.tx_slot = (slot + 1) % TX_RING_SLOTS;
                let pcm_buf = &mut (*dma).tx_pcm[slot];
                st.synth.fill_pcm_stereo_for_track(track_idx, track, true, pcm_buf);

                let d0 = slot * 3;
                let d1 = d0 + 1;
                let d2 = d0 + 2;

                write_volatile(
                    core::ptr::addr_of_mut!((*dma).tx_xfer[slot]),
                    VirtioSndPcmXfer { stream_id: 0 },
                );
                write_volatile(
                    core::ptr::addr_of_mut!((*dma).tx_resp[slot]),
                    VirtioSndPcmStatus {
                        status: 0,
                        latency_bytes: 0,
                    },
                );

                (*dma).tx_q.desc[d0].addr = core::ptr::addr_of!((*dma).tx_xfer[slot]) as u64;
                (*dma).tx_q.desc[d0].len = core::mem::size_of::<VirtioSndPcmXfer>() as u32;
                (*dma).tx_q.desc[d0].flags = DESC_F_NEXT;
                (*dma).tx_q.desc[d0].next = d1 as u16;

                (*dma).tx_q.desc[d1].addr = core::ptr::addr_of!((*dma).tx_pcm[slot]) as u64;
                (*dma).tx_q.desc[d1].len = PCM_PERIOD_BYTES as u32;
                (*dma).tx_q.desc[d1].flags = DESC_F_NEXT;
                (*dma).tx_q.desc[d1].next = d2 as u16;

                (*dma).tx_q.desc[d2].addr = core::ptr::addr_of!((*dma).tx_resp[slot]) as u64;
                (*dma).tx_q.desc[d2].len = core::mem::size_of::<VirtioSndPcmStatus>() as u32;
                (*dma).tx_q.desc[d2].flags = DESC_F_WRITE;
                (*dma).tx_q.desc[d2].next = 0;

                let ring_slot = (st.tx_avail_idx as usize) % QUEUE_SIZE;
                write_volatile(
                    core::ptr::addr_of_mut!((*dma).tx_q.avail.ring[ring_slot]),
                    d0 as u16,
                );
                st.tx_avail_idx = st.tx_avail_idx.wrapping_add(1);
                st.tx_inflight = st.tx_inflight.saturating_add(1);
                st.periods_sent = st.periods_sent.saturating_add(1);
                pushed = true;
            }
            if pushed {
                memory_barrier();
                write_volatile(core::ptr::addr_of_mut!((*dma).tx_q.avail.idx), st.tx_avail_idx);
                memory_barrier();
                mmio_write32(st.base, REG_QUEUE_NOTIFY, 2); // Single batched notify for Queue 2 = txq!
            }
            Some(st.synth.live_spectrum())
        }
    }

    #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
    {
        let _ = (track_idx, track);
        None
    }
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
unsafe fn send_ctrl_req(st: &mut SndDriverState, req_addr: u64, req_len: u32) -> bool {
    let dma = core::ptr::addr_of_mut!(SND_DMA);
    write_volatile(
        core::ptr::addr_of_mut!((*dma).ctrl_resp),
        VirtioSndStatus { code: 0 },
    );

    (*dma).ctrl_q.desc[0].addr = req_addr;
    (*dma).ctrl_q.desc[0].len = req_len;
    (*dma).ctrl_q.desc[0].flags = DESC_F_NEXT;
    (*dma).ctrl_q.desc[0].next = 1;

    (*dma).ctrl_q.desc[1].addr = core::ptr::addr_of!((*dma).ctrl_resp) as u64;
    (*dma).ctrl_q.desc[1].len = core::mem::size_of::<VirtioSndStatus>() as u32;
    (*dma).ctrl_q.desc[1].flags = DESC_F_WRITE;
    (*dma).ctrl_q.desc[1].next = 0;

    let expected_used = st.ctrl_used_idx.wrapping_add(1);
    let slot = (st.ctrl_avail_idx as usize) % QUEUE_SIZE;
    write_volatile(core::ptr::addr_of_mut!((*dma).ctrl_q.avail.ring[slot]), 0);
    st.ctrl_avail_idx = st.ctrl_avail_idx.wrapping_add(1);
    memory_barrier();
    write_volatile(core::ptr::addr_of_mut!((*dma).ctrl_q.avail.idx), st.ctrl_avail_idx);
    memory_barrier();
    mmio_write32(st.base, REG_QUEUE_NOTIFY, 0); // Queue 0 = controlq

    let t0 = crate::arch::timer::read_hardware_counter();
    loop {
        memory_barrier();
        let used = read_volatile(core::ptr::addr_of!((*dma).ctrl_q.used.idx));
        if used == expected_used {
            st.ctrl_used_idx = used;
            let status = read_volatile(core::ptr::addr_of!((*dma).ctrl_resp.code));
            return status == VIRTIO_SND_S_OK;
        }
        if crate::arch::timer::hardware_uptime_ms(t0) >= 350 {
            return false;
        }
        core::hint::spin_loop();
    }
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
unsafe fn send_ctrl_set_params(st: &mut SndDriverState) -> bool {
    let dma = core::ptr::addr_of_mut!(SND_DMA);
    send_ctrl_req(
        st,
        core::ptr::addr_of!((*dma).set_params) as u64,
        core::mem::size_of::<VirtioSndPcmSetParams>() as u32,
    )
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
unsafe fn send_ctrl_pcm_cmd(st: &mut SndDriverState, cmd: u32) -> bool {
    let dma = core::ptr::addr_of_mut!(SND_DMA);
    write_volatile(
        core::ptr::addr_of_mut!((*dma).pcm_hdr),
        VirtioSndPcmHdr {
            code: cmd,
            stream_id: 0,
        },
    );
    send_ctrl_req(
        st,
        core::ptr::addr_of!((*dma).pcm_hdr) as u64,
        core::mem::size_of::<VirtioSndPcmHdr>() as u32,
    )
}
