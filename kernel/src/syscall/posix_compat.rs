//! Stage-86 (Fase C.1): **POSIX / Linux ARM64 (`aarch64`) ABI Syscall Translation Layer**!
//!
//! Enables standard Linux ARM64 / `musl` / Rust `std` binaries & ported open-source libraries
//! (`SQLite`, `FFmpeg`, `Godot`, `Servo`, `Bevy`) to invoke familiar POSIX/Linux syscall numbers
//! (`openat`, `read`, `write`, `mmap`, `futex`, `clock_gettime`, `getrandom`, `socket`, `exit_group`)
//! while transparently routing EVERY call through **NitrogenOS `N7Syscall` + AI Security Guard v2 LSM**!

use crate::security::guard_v2::{LsmVerdict, GLOBAL_GUARD_V2};
use crate::security::policy::{BinaryOrigin, ProcessId};
use n7_abi::N7Syscall;

// Standard Linux AArch64 Syscall Numbers (asm-generic/unistd.h)
pub const LINUX_SYS_OPENAT: u64 = 56;
pub const LINUX_SYS_CLOSE: u64 = 57;
pub const LINUX_SYS_READ: u64 = 63;
pub const LINUX_SYS_WRITE: u64 = 64;
pub const LINUX_SYS_EXIT: u64 = 93;
pub const LINUX_SYS_EXIT_GROUP: u64 = 94;
pub const LINUX_SYS_FUTEX: u64 = 98;
pub const LINUX_SYS_NANOSLEEP: u64 = 101;
pub const LINUX_SYS_CLOCK_GETTIME: u64 = 113;
pub const LINUX_SYS_SCHED_YIELD: u64 = 124;
pub const LINUX_SYS_GETPID: u64 = 172;
pub const LINUX_SYS_SOCKET: u64 = 198;
pub const LINUX_SYS_BRK: u64 = 214;
pub const LINUX_SYS_MUNMAP: u64 = 215;
pub const LINUX_SYS_MMAP: u64 = 222;
pub const LINUX_SYS_GETRANDOM: u64 = 278;

pub const PROT_WRITE: u64 = 0x2;
pub const PROT_EXEC: u64 = 0x4;

pub const FUTEX_WAIT_OP: u64 = 0;
pub const FUTEX_WAKE_OP: u64 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PosixCompatRoute {
    MappedToN7(N7Syscall),
    DirectResult(i64),
    BlockedBySecurityGuard(&'static str),
    UnsupportedSyscall(u64),
}

/// Translates a Linux AArch64 (`x8`) syscall into its native NitrogenOS `N7Syscall` equivalent,
/// strictly enforcing **AI Security Guard v2 LSM W^X** on `mmap(PROT_WRITE | PROT_EXEC)`!
pub fn translate_linux_aarch64_syscall(
    pid: ProcessId,
    origin: BinaryOrigin,
    linux_nr: u64,
    arg0: u64,
    arg1: u64,
    arg2: u64,
) -> PosixCompatRoute {
    let _ = arg0;
    match linux_nr {
        LINUX_SYS_OPENAT => PosixCompatRoute::MappedToN7(N7Syscall::FsOpen),
        LINUX_SYS_CLOSE => PosixCompatRoute::MappedToN7(N7Syscall::FsClose),
        LINUX_SYS_READ => PosixCompatRoute::MappedToN7(N7Syscall::FsRead),
        LINUX_SYS_WRITE => PosixCompatRoute::MappedToN7(N7Syscall::FsWrite),
        LINUX_SYS_EXIT | LINUX_SYS_EXIT_GROUP => PosixCompatRoute::MappedToN7(N7Syscall::AppExit),
        LINUX_SYS_FUTEX => {
            let op = arg1 & 0x7F;
            if op == FUTEX_WAKE_OP {
                PosixCompatRoute::MappedToN7(N7Syscall::FutexWake)
            } else {
                PosixCompatRoute::MappedToN7(N7Syscall::FutexWait)
            }
        }
        LINUX_SYS_NANOSLEEP => PosixCompatRoute::MappedToN7(N7Syscall::SleepMs),
        LINUX_SYS_CLOCK_GETTIME => PosixCompatRoute::MappedToN7(N7Syscall::RtcGetUnixUtc),
        LINUX_SYS_SCHED_YIELD => PosixCompatRoute::MappedToN7(N7Syscall::ProcessYield),
        LINUX_SYS_GETPID => PosixCompatRoute::DirectResult(i64::from(pid.0)),
        LINUX_SYS_SOCKET => PosixCompatRoute::MappedToN7(N7Syscall::NetSocketOpen),
        LINUX_SYS_BRK => PosixCompatRoute::MappedToN7(N7Syscall::MemMap),
        LINUX_SYS_MUNMAP => PosixCompatRoute::MappedToN7(N7Syscall::MemUnmap),
        LINUX_SYS_MMAP => {
            // Mandatory W^X Security Gate: Block Linux `mmap(PROT_WRITE | PROT_EXEC)` shellcode!
            let writable = (arg2 & PROT_WRITE) != 0;
            let executable = (arg2 & PROT_EXEC) != 0;
            let now_ms = crate::arch::timer::read_hardware_counter() / 62_500;
            if let LsmVerdict::HaltAndPurge { reason, .. } =
                GLOBAL_GUARD_V2
                    .lock()
                    .lsm_hook_mmap_wx(pid, origin, writable, executable, now_ms)
            {
                return PosixCompatRoute::BlockedBySecurityGuard(reason);
            }
            PosixCompatRoute::MappedToN7(N7Syscall::MemMap)
        }
        LINUX_SYS_GETRANDOM => PosixCompatRoute::MappedToN7(N7Syscall::CryptoRandom),
        other => PosixCompatRoute::UnsupportedSyscall(other),
    }
}
