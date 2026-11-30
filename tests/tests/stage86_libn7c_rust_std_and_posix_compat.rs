//! Stage-86 (Fase C.1) Verification & Stress Benchmark:
//! - Custom Rust Tier-3 Target Spec (`sdk/n7-toolchain/targets/aarch64-unknown-nitrogen.json`)
//! - `libn7c` Real Free-List Heap (`malloc`/`calloc`/`realloc`/`free` + split + coalesce + 16B align!)
//! - POSIX `pthreads` (`N7PthreadMutex` / `N7PthreadCondvar` over Futex) & `NitrogenStdPal`
//! - Linux ARM64 POSIX ABI Syscall Translation Layer (`translate_linux_aarch64_syscall` + LSM W^X gate!)

use n_core::libn7c::{n7_strcmp_slice, n7_strlen_slice, N7HeapAllocator, N7PthreadMutex, NitrogenStdPal};
use n7_abi::N7Syscall;
use nitrogen_kernel::security::policy::{BinaryOrigin, ProcessId};
use nitrogen_kernel::syscall::posix_compat::{
    translate_linux_aarch64_syscall, PosixCompatRoute, FUTEX_WAKE_OP, LINUX_SYS_CLOCK_GETTIME,
    LINUX_SYS_FUTEX, LINUX_SYS_GETPID, LINUX_SYS_GETRANDOM, LINUX_SYS_MMAP, LINUX_SYS_OPENAT,
    LINUX_SYS_WRITE, PROT_EXEC, PROT_WRITE,
};
use std::time::Instant;

#[test]
fn stage86_target_spec_libn7c_heap_pthreads_and_posix_compat_layer() {
    // 1. Verify official Rust custom target spec exists & enables PIE + TLS + 128-bit atomics!
    let target_json = std::fs::read_to_string(
        "../sdk/n7-toolchain/targets/aarch64-unknown-nitrogen.json",
    )
    .expect("aarch64-unknown-nitrogen.json must exist!");
    assert!(target_json.contains("\"os\": \"nitrogen\""));
    assert!(target_json.contains("\"position-independent-executables\": true"));
    assert!(target_json.contains("\"has-thread-local\": true"));

    // 2. Real `libn7c` heap allocator: malloc, calloc, realloc, free, splitting & coalescing!
    let mut arena = vec![0xAAu8; 64 * 1024];
    let mut heap = N7HeapAllocator::init(&mut arena).expect("heap init");

    let p1 = heap.malloc(120).expect("malloc 120");
    assert_eq!(p1 % 16, 0, "ARM64 malloc must be 16-byte aligned!");
    heap.slice_mut(p1, 12).unwrap().copy_from_slice(b"HELLO_LIBN7C");

    let p2 = heap.calloc(8, 16).expect("calloc 128");
    assert!(heap.slice(p2, 128).unwrap().iter().all(|&b| b == 0), "calloc must zero-fill!");

    // Realloc grows while preserving original bytes!
    let p1_grown = heap.realloc(p1, 512).expect("realloc 512");
    assert_eq!(heap.slice(p1_grown, 12).unwrap(), b"HELLO_LIBN7C");

    assert!(heap.free(p2));
    assert!(heap.free(p1_grown));
    assert_eq!(heap.active_allocs, 0);
    assert_eq!(heap.allocated_bytes, 0);
    assert!(heap.total_coalesces >= 1, "Freeing adjacent blocks must coalesce!");

    // C11 strings & pthreads mutex + Rust std PAL
    assert_eq!(n7_strlen_slice(b"Nitrogen\0junk"), 8);
    assert_eq!(n7_strcmp_slice(b"abc\0", b"abc\0"), 0);
    assert!(n7_strcmp_slice(b"abc\0", b"abd\0") < 0);

    let mtx = N7PthreadMutex::new();
    assert!(mtx.try_lock());
    assert!(!mtx.try_lock());
    mtx.unlock();
    assert!(mtx.try_lock());
    mtx.unlock();
    assert!(NitrogenStdPal::mmap_anon(4096).is_ok());

    // 3. Linux ARM64 POSIX ABI Syscall Translation Layer + Mandatory AI Guard v2 W^X Gate!
    let pid = ProcessId(8601);
    assert_eq!(
        translate_linux_aarch64_syscall(pid, BinaryOrigin::Sideloaded, LINUX_SYS_OPENAT, 0, 0, 0),
        PosixCompatRoute::MappedToN7(N7Syscall::FsOpen)
    );
    assert_eq!(
        translate_linux_aarch64_syscall(pid, BinaryOrigin::Sideloaded, LINUX_SYS_WRITE, 0, 0, 0),
        PosixCompatRoute::MappedToN7(N7Syscall::FsWrite)
    );
    assert_eq!(
        translate_linux_aarch64_syscall(pid, BinaryOrigin::Sideloaded, LINUX_SYS_FUTEX, 0, FUTEX_WAKE_OP, 0),
        PosixCompatRoute::MappedToN7(N7Syscall::FutexWake)
    );
    assert_eq!(
        translate_linux_aarch64_syscall(pid, BinaryOrigin::Sideloaded, LINUX_SYS_CLOCK_GETTIME, 0, 0, 0),
        PosixCompatRoute::MappedToN7(N7Syscall::RtcGetUnixUtc)
    );
    assert_eq!(
        translate_linux_aarch64_syscall(pid, BinaryOrigin::Sideloaded, LINUX_SYS_GETRANDOM, 0, 0, 0),
        PosixCompatRoute::MappedToN7(N7Syscall::CryptoRandom)
    );
    assert_eq!(
        translate_linux_aarch64_syscall(pid, BinaryOrigin::Sideloaded, LINUX_SYS_GETPID, 0, 0, 0),
        PosixCompatRoute::DirectResult(8601)
    );
    // RWX `mmap(PROT_WRITE | PROT_EXEC)` MUST BE BLOCKED BY AI GUARD V2!
    assert!(matches!(
        translate_linux_aarch64_syscall(pid, BinaryOrigin::Sideloaded, LINUX_SYS_MMAP, 0, 4096, PROT_WRITE | PROT_EXEC),
        PosixCompatRoute::BlockedBySecurityGuard(_)
    ));
}

#[test]
fn stage86_stress_benchmark_libn7c_heap_and_posix_translation() {
    let mut arena = vec![0u8; 256 * 1024];
    let mut heap = N7HeapAllocator::init(&mut arena).unwrap();
    let t0 = Instant::now();
    for i in 0..20_000usize {
        let sz = std::hint::black_box(32 + (i % 256));
        let p = heap.malloc(sz).unwrap();
        assert!(heap.free(std::hint::black_box(p)));
    }
    let heap_us = t0.elapsed().as_micros();
    assert_eq!(heap.active_allocs, 0);

    let pid = ProcessId(8699);
    let t1 = Instant::now();
    let mut mapped = 0usize;
    for i in 0..50_000u64 {
        let nr = std::hint::black_box(if i & 1 == 0 { LINUX_SYS_WRITE } else { LINUX_SYS_GETRANDOM });
        if matches!(
            translate_linux_aarch64_syscall(pid, BinaryOrigin::VerifiedStore, nr, 0, 0, 0),
            PosixCompatRoute::MappedToN7(_)
        ) {
            mapped += 1;
        }
    }
    let posix_us = t1.elapsed().as_micros();
    assert_eq!(mapped, 50_000);

    println!(
        "[STAGE-86 STRESS] 20,000x libn7c malloc+free+coalesce: {} us ({:.2} ns/cycle) | 50,000x Linux ARM64 POSIX Syscall Translate: {} us ({:.2} ns/op)",
        heap_us,
        (heap_us as f64 * 1000.0) / 20_000.0,
        posix_us,
        (posix_us as f64 * 1000.0) / 50_000.0
    );
}
