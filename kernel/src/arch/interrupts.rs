//! Architecture-independent interrupt and CPU exception trap abstraction.
//!
//! Stage-2 IDT (`x86_64`) and EL1 Exception Vector Table (`aarch64`) stubs route
//! hardware traps into [`handle_exception`] for unified diagnostics and security hooks.

use crate::kprintln;

/// Normalized exception/interrupt category across x86_64 and AArch64.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ExceptionKind {
    TimerTick = 0,
    SyscallTrap = 1,
    PageFault = 2,
    InvalidOpcode = 3,
    GeneralProtection = 4,
    SecurityViolationTrap = 5,
    Unknown = 255,
}

/// Architecture-neutral snapshot of a hardware trap event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrapFrameSummary {
    pub kind: ExceptionKind,
    pub instruction_pointer: u64,
    pub fault_address: u64,
    pub error_code: u64,
}

/// Unified early trap handler invoked by architecture exception stubs.
pub fn handle_exception(frame: &TrapFrameSummary) {
    match frame.kind {
        ExceptionKind::TimerTick | ExceptionKind::SyscallTrap => {
            // Fast-path interrupts will dispatch directly to `sched` and `syscall`
            // once preemptive timer IRQs and EL0/ring-3 transitions are enabled.
        }
        ExceptionKind::SecurityViolationTrap => {
            kprintln!(
                "[trap][security] hardware security violation at ip={:#x} addr={:#x}",
                frame.instruction_pointer,
                frame.fault_address
            );
        }
        _ => {
            kprintln!(
                "[trap] {:?} ip={:#x} fault_addr={:#x} err={:#x}",
                frame.kind,
                frame.instruction_pointer,
                frame.fault_address,
                frame.error_code
            );
        }
    }
}
