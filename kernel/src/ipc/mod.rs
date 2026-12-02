//! Stage-3 bounded, security-aware kernel IPC (Inter-Process Communication) ring channel
//! & Stage-57 Zero-Copy Shared Memory IPC (`shm`).

pub mod binder;
pub mod clipboard;
pub mod shm;

use crate::pkg::PackageId;
use crate::security::policy::{ProcessId, ThreatClass};

/*
 Kernel IPC (Inter-Process Communication) & alert hotline: the second AI Security Guard halts
 and purges a sketchy cracked app, the kernel blasts a `PurgeCompleted` message down this pipe
 straight to the UI so the user knows their photos survived and the malware got vaporized!

 NOTE: Fixed-capacity synchronous ring buffer (`IpcChannel<CAPACITY>`, max 64B app payload) —
       zero heap allocation, whisper-light RAM footprint.
 FUTURE FIX: Wire async scheduler wakeup (blocking recv) + zero-copy shared-memory rings for
             heavy firehoses (audio/camera/UI compositor).
                "Kernel-to-UI snitch line — LETSGOOO!"
                                                    - 20/11/2026: RozukenZ
 */

/// Fixed maximum inline byte payload for general application IPC messages.
pub const MAX_IPC_PAYLOAD_LEN: usize = 64;

/// Structured messages transported across NitrogenOS kernel IPC channels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpcMessage {
    /// Emitted when AI Security Guard detects suspicious or critical behavior.
    SecurityAlert {
        pid: ProcessId,
        classification: ThreatClass,
        risk_score: u16,
    },
    /// Emitted after Force Purge erases a malicious package and restores CoW snapshots.
    PurgeCompleted {
        pid: ProcessId,
        package_id: Option<PackageId>,
        classification: ThreatClass,
        restored_files: usize,
    },
    /// Lightweight inter-app message payload.
    AppData {
        sender: ProcessId,
        tag: u16,
        len: usize,
        payload: [u8; MAX_IPC_PAYLOAD_LEN],
    },
}

impl IpcMessage {
    /// Helper constructing an [`IpcMessage::AppData`] message from a byte slice.
    pub fn app_data(sender: ProcessId, tag: u16, bytes: &[u8]) -> Result<Self, IpcError> {
        if bytes.len() > MAX_IPC_PAYLOAD_LEN {
            return Err(IpcError::PayloadTooLarge);
        }
        let mut payload = [0u8; MAX_IPC_PAYLOAD_LEN];
        payload[..bytes.len()].copy_from_slice(bytes);
        Ok(Self::AppData {
            sender,
            tag,
            len: bytes.len(),
            payload,
        })
    }
}

/// Errors returned by [`IpcChannel`] operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpcError {
    ChannelFull,
    PayloadTooLarge,
    SenderHaltedBySecurity(ProcessId),
}

/// Fixed-capacity FIFO IPC ring channel enforcing AI Security Guard sender verification.
pub struct IpcChannel<const CAPACITY: usize> {
    buffer: [Option<IpcMessage>; CAPACITY],
    head: usize,
    tail: usize,
    len: usize,
}

impl<const CAPACITY: usize> IpcChannel<CAPACITY> {
    pub const fn new() -> Self {
        Self {
            buffer: [None; CAPACITY],
            head: 0,
            tail: 0,
            len: 0,
        }
    }

    /// Sends a kernel-originated system event (such as `PurgeCompleted` or `SecurityAlert`).
    pub fn send_kernel_event(&mut self, msg: IpcMessage) -> Result<(), IpcError> {
        self.push_raw(msg)
    }

    /// Sends a message on behalf of a user task after checking that the sender is NOT halted.
    pub fn send_from_task<F>(
        &mut self,
        sender: ProcessId,
        msg: IpcMessage,
        is_task_halted: F,
    ) -> Result<(), IpcError>
    where
        F: Fn(ProcessId) -> bool,
    {
        /*
         UNCHECKED IPC ANTI-PATTERN (KEPT FOR EDUCATIONAL ROASTING):
         // self.push_raw(msg)
         //
         // WHY SKIPPING THE HALT CHECK IS A FREE EXPLOIT:
         // A halted trojan/ransomware might still have a lingering thread/IPC handle trying to
         // puppet another service into downloading stage-2 payloads. Checking `is_task_halted(sender)`
         // slams the phone down on zombie malware!
         */
        if is_task_halted(sender) {
            return Err(IpcError::SenderHaltedBySecurity(sender));
        }
        self.push_raw(msg)
    }

    /// Pops the oldest pending message in FIFO order.
    pub fn recv(&mut self) -> Option<IpcMessage> {
        if self.len == 0 {
            return None;
        }
        let msg = self.buffer[self.head].take();
        self.head = (self.head + 1) % CAPACITY;
        self.len -= 1;
        msg
    }

    pub const fn pending_count(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn push_raw(&mut self, msg: IpcMessage) -> Result<(), IpcError> {
        if self.len >= CAPACITY {
            return Err(IpcError::ChannelFull);
        }
        self.buffer[self.tail] = Some(msg);
        self.tail = (self.tail + 1) % CAPACITY;
        self.len += 1;
        Ok(())
    }
}
