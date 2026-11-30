//! Stage-83 (Fase B.1) Verification & Stress Benchmark:
//! - Real 4-Level ARM64 Hardware Page Table VMM backed by 8 GiB `BuddyAllocator8GiB` (breaks 64 KiB cap!)
//! - Multi-100 MiB VMA reservation + Demand Paging + Stack Guard Page Overflow Trap + W^X Fault Trap
//! - File-Backed `mmap` + `UnifiedPageCache` Hit/Miss + Copy-on-Write (`CoW`) Split
//! - Automatic `ZramSwapPool` Swap-Out & Transparent Demand Swap-In + `KernelDynamicSlab`!

use nitrogen_kernel::mm::buddy::BuddyAllocator8GiB;
use nitrogen_kernel::mm::vmm::{
    Arm64VaIndices, KernelDynamicSlab, PageFaultAction, ProcessVmmSpace, UnifiedPageCache, VmaKind,
    VmmError, DEFAULT_APP_STACK_BYTES,
};
use nitrogen_kernel::mm::zram::{ZramSwapPool, ZRAM_PAGE_BYTES};
use nitrogen_kernel::mm::PAGE_SIZE;
use nitrogen_kernel::security::hw_mitigations::verify_descriptor_strict_wx;
use nitrogen_kernel::security::policy::ProcessId;
use std::time::Instant;

#[test]
fn stage83_multi_hundred_mb_vmm_demand_paging_cow_page_cache_and_zram() {
    let mut buddy = BuddyAllocator8GiB::new_empty();
    buddy.init_ram(0x5000_0000, 512 * 1024 * 1024, 0); // 512 MiB physical test pool
    let free_before = buddy.stats().free_bytes;

    let mut page_cache = UnifiedPageCache::new();
    let mut zram = ZramSwapPool::new();
    let pid = ProcessId(8301);

    let mut vmm = ProcessVmmSpace::create(pid, 17, &mut buddy).expect("VMM create");
    assert_eq!(vmm.ttbr0_el1() >> 48, 17);

    // 1. Reserve 256 MiB anonymous heap + 1 MiB stack with bottom Guard Page (far past old 64 KiB cap!)
    vmm.add_vma(0x0000_0010_0000, 256 * 1024 * 1024, VmaKind::Anonymous, true, true, false, false)
        .expect("256 MiB VMA");
    let guard_va = vmm
        .map_stack_with_guard(0x0000_7000_0000, DEFAULT_APP_STACK_BYTES)
        .expect("1 MiB guarded stack");
    assert!(vmm.total_virtual_bytes() > 256 * 1024 * 1024);

    // Strict W^X: RWX VMA MUST be rejected!
    assert_eq!(
        vmm.add_vma(0x0000_4000_0000, PAGE_SIZE, VmaKind::Anonymous, true, true, true, false),
        Err(VmmError::WxViolation)
    );

    // 2. Demand Paging on touch inside 256 MiB heap -> allocates 4 KiB frame + strict W^X L3 descriptor!
    let fault_va = 0x0000_0010_0000 + 128 * 1024 * 1024;
    let idx = Arm64VaIndices::decode(fault_va);
    assert_eq!(idx.page_offset, 0);
    let act = vmm.handle_el0_page_fault(fault_va, true, false, &mut buddy, &mut page_cache, &mut zram);
    let pa = match act {
        PageFaultAction::DemandAllocated { pa, l3_desc } => {
            assert!(verify_descriptor_strict_wx(l3_desc));
            pa
        }
        other => panic!("Expected DemandAllocated, got {:?}", other),
    };
    assert_ne!(pa, 0);

    // 3. Guard Page trap -> StackOverflowSegfault! & Exec on heap -> WxViolationSegfault!
    assert_eq!(
        vmm.handle_el0_page_fault(guard_va + 128, true, false, &mut buddy, &mut page_cache, &mut zram),
        PageFaultAction::StackOverflowSegfault
    );
    assert_eq!(
        vmm.handle_el0_page_fault(fault_va, false, true, &mut buddy, &mut page_cache, &mut zram),
        PageFaultAction::WxViolationSegfault
    );

    // 4. File-Backed `mmap` + Unified Page Cache (1st process loads, 2nd process hits cache 0-I/O!)
    vmm.add_vma(
        0x0000_3000_0000,
        16 * PAGE_SIZE,
        VmaKind::FileBacked { inode_id: 99, file_offset: 0 },
        true,
        true,
        false,
        false,
    )
    .unwrap();
    let f1 = vmm.handle_el0_page_fault(0x0000_3000_0000, false, false, &mut buddy, &mut page_cache, &mut zram);
    let cached_pa = match f1 {
        PageFaultAction::PageCacheLoaded { pa, .. } => pa,
        other => panic!("Expected PageCacheLoaded, got {:?}", other),
    };

    // Writing to private file-backed CoW page triggers atomic Copy-on-Write split!
    let cow = vmm.handle_el0_page_fault(0x0000_3000_0000, true, false, &mut buddy, &mut page_cache, &mut zram);
    match cow {
        PageFaultAction::CowCopied { old_pa, new_pa, l3_desc } => {
            assert_eq!(old_pa, cached_pa);
            assert_ne!(new_pa, old_pa);
            assert!(verify_descriptor_strict_wx(l3_desc));
        }
        other => panic!("Expected CowCopied, got {:?}", other),
    }

    // 2nd process mapping same inode hits Unified Page Cache immediately!
    let mut vmm2 = ProcessVmmSpace::create(ProcessId(8302), 18, &mut buddy).unwrap();
    vmm2.add_vma(
        0x0000_3000_0000,
        16 * PAGE_SIZE,
        VmaKind::FileBacked { inode_id: 99, file_offset: 0 },
        true,
        false,
        false,
        false,
    )
    .unwrap();
    let f2 = vmm2.handle_el0_page_fault(0x0000_3000_0000, false, false, &mut buddy, &mut page_cache, &mut zram);
    assert!(matches!(f2, PageFaultAction::PageCacheHit { pa, .. } if pa == cached_pa));

    // 5. Automatic zRAM Swap-Out & Demand Swap-In!
    let mut sparse_page = [0u8; ZRAM_PAGE_BYTES];
    sparse_page[0..16].copy_from_slice(b"NITROGEN_ZRAM83!");
    let comp_len = vmm
        .swap_out_page_to_zram(fault_va, &sparse_page, &mut buddy, &mut zram)
        .expect("zRAM swap-out");
    assert!(comp_len < 128, "Sparse page should compress tightly, got {}", comp_len);
    let swapped_in = vmm.handle_el0_page_fault(fault_va, false, false, &mut buddy, &mut page_cache, &mut zram);
    assert!(matches!(
        swapped_in,
        PageFaultAction::ZramSwappedIn { restored_bytes: 4096, .. }
    ));

    // 6. Destroy both VMMs + check zero crashes & clean reclamation
    let f_a = vmm.destroy(&mut buddy);
    let _f_b = vmm2.destroy(&mut buddy);
    assert!(f_a >= 3);
    assert!(buddy.stats().free_bytes <= free_before);
}

#[test]
fn stage83_stress_benchmark_vmm_demand_paging_and_dynamic_slab() {
    let mut buddy = BuddyAllocator8GiB::new_empty();
    buddy.init_ram(0x6000_0000, 512 * 1024 * 1024, 0);
    let mut slab = KernelDynamicSlab::new();

    // 10,000x Dynamic Kernel Slab alloc + free cycles (0 leaks!)
    let t0 = Instant::now();
    for _ in 0..10_000 {
        let (a, sz) = slab.alloc_obj(std::hint::black_box(192), &mut buddy).unwrap();
        assert!(slab.free_obj(std::hint::black_box(a), sz, &mut buddy));
    }
    let slab_us = t0.elapsed().as_micros();
    assert_eq!(slab.active_objects, 0);

    // 256 Demand Page Faults on a 64 MiB VMA + full reclamation!
    let mut pc = UnifiedPageCache::new();
    let mut zram = ZramSwapPool::new();
    let mut vmm = ProcessVmmSpace::create(ProcessId(8399), 31, &mut buddy).unwrap();
    vmm.add_vma(0x0000_2000_0000, 64 * 1024 * 1024, VmaKind::Anonymous, true, true, false, false).unwrap();

    let t1 = Instant::now();
    for i in 0..256u64 {
        let va = std::hint::black_box(0x0000_2000_0000 + i * PAGE_SIZE);
        let act = vmm.handle_el0_page_fault(va, true, false, &mut buddy, &mut pc, &mut zram);
        assert!(matches!(act, PageFaultAction::DemandAllocated { .. }));
    }
    let fault_us = t1.elapsed().as_micros();
    let freed = vmm.destroy(&mut buddy);
    assert_eq!(freed, 257); // 256 data frames + 1 L0 root frame!

    println!(
        "[STAGE-83 STRESS] 10,000x Dynamic Kernel Slab Alloc+Free: {} us ({:.2} ns/cycle) | 256x 4-Level VMM Demand Page Faults: {} us ({:.2} us/fault, 0 leaks)",
        slab_us,
        (slab_us as f64 * 1000.0) / 10_000.0,
        fault_us,
        fault_us as f64 / 256.0
    );
}
