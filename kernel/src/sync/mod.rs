//! Bare-metal synchronization primitives for `nitrogen-kernel`.

pub mod futex;

use core::cell::UnsafeCell;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, Ordering};

/// Minimal test-and-set spinlock built strictly on `core::sync::atomic`.
///
/// Suitable for early-boot kernel structures before full preemptive scheduling
/// and interrupt-masked lock guards are enabled.
pub struct SpinLock<T> {
    locked: AtomicBool,
    data: UnsafeCell<T>,
}

// SAFETY: `SpinLock<T>` provides mutual exclusion via an atomic lock flag,
// ensuring only one execution context can access `T` at a time.
unsafe impl<T: Send> Sync for SpinLock<T> {}
unsafe impl<T: Send> Send for SpinLock<T> {}

/// RAII guard that releases the [`SpinLock`] when dropped.
pub struct SpinLockGuard<'a, T> {
    lock: &'a SpinLock<T>,
}

impl<T> SpinLock<T> {
    /// Creates an unlocked [`SpinLock`] wrapping `value`.
    pub const fn new(value: T) -> Self {
        Self {
            locked: AtomicBool::new(false),
            data: UnsafeCell::new(value),
        }
    }

    /// Acquires the lock, spinning with an architecture-appropriate pause hint
    /// until ownership is granted.
    pub fn lock(&self) -> SpinLockGuard<'_, T> {
        while self
            .locked
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            while self.locked.load(Ordering::Relaxed) {
                core::hint::spin_loop();
            }
        }
        SpinLockGuard { lock: self }
    }

    /// Attempts to acquire the lock without blocking.
    pub fn try_lock(&self) -> Option<SpinLockGuard<'_, T>> {
        if self
            .locked
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            Some(SpinLockGuard { lock: self })
        } else {
            None
        }
    }
}

impl<T> Deref for SpinLockGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        // SAFETY: The guard holds exclusive ownership of the spinlock.
        unsafe { &*self.lock.data.get() }
    }
}

impl<T> DerefMut for SpinLockGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        // SAFETY: The guard holds exclusive mutable ownership of the spinlock.
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<T> Drop for SpinLockGuard<'_, T> {
    fn drop(&mut self) {
        self.lock.locked.store(false, Ordering::Release);
    }
}

/*
 Stage-22: Deadlock-Safe `IrqSpinLock<T>`!
 Why is a plain `SpinLock` a ticking time bomb the second drivers enable Hardware IRQs (like
 PL011 UART SPI #33 & GICv2 Timer PPI #30)?
 If EL1 code grabs a `SpinLock`, gets interrupted mid-critical-section, and the IRQ handler tries
 to lock the EXACT same `SpinLock` -> **PERMANENT SINGLE-CORE SELF-DEADLOCK** (spin forever, heat
 death of the universe)!
 `IrqSpinLock` saves `DAIF`, masks local IRQs BEFORE locking, and only unmasks when the guard
 drops AFTER releasing the lock!

 NOTE: Mandatory for every structure shared between IRQ handlers & EL1 threads.
 FUTURE FIX: Add ticket-lock fairness once 4-core ARM64 SMP (PSCI `CPU_ON`) wakes up.
                "No IRQ self-deadlocks in this house!"
                                                    - 21/11/2026: RozukenZ
 */

/// Interrupt-safe spinlock that masks local CPU IRQs while held to prevent IRQ self-deadlock.
pub struct IrqSpinLock<T> {
    locked: AtomicBool,
    data: UnsafeCell<T>,
}

// SAFETY: Provides mutual exclusion across both threads and local IRQ handlers.
unsafe impl<T: Send> Sync for IrqSpinLock<T> {}
unsafe impl<T: Send> Send for IrqSpinLock<T> {}

/// RAII guard for [`IrqSpinLock`] that releases the lock and restores prior IRQ mask state.
pub struct IrqSpinLockGuard<'a, T> {
    lock: &'a IrqSpinLock<T>,
    saved_irq_flags: u64,
}

impl<T> IrqSpinLock<T> {
    pub const fn new(value: T) -> Self {
        Self {
            locked: AtomicBool::new(false),
            data: UnsafeCell::new(value),
        }
    }

    /// Saves & masks local IRQs before spinning to acquire exclusive ownership of `T`.
    pub fn lock(&self) -> IrqSpinLockGuard<'_, T> {
        let saved_irq_flags = crate::arch::save_and_disable_irq();
        while self
            .locked
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            while self.locked.load(Ordering::Relaxed) {
                core::hint::spin_loop();
            }
        }
        IrqSpinLockGuard {
            lock: self,
            saved_irq_flags,
        }
    }

    /// Attempts to acquire the IRQ-safe lock without spinning.
    pub fn try_lock(&self) -> Option<IrqSpinLockGuard<'_, T>> {
        let saved_irq_flags = crate::arch::save_and_disable_irq();
        if self
            .locked
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            Some(IrqSpinLockGuard {
                lock: self,
                saved_irq_flags,
            })
        } else {
            crate::arch::restore_irq(saved_irq_flags);
            None
        }
    }
}

impl<T> Deref for IrqSpinLockGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        // SAFETY: Exclusive access guaranteed while the IRQ-masked guard is alive.
        unsafe { &*self.lock.data.get() }
    }
}

impl<T> DerefMut for IrqSpinLockGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        // SAFETY: Exclusive mutable access guaranteed while the IRQ-masked guard is alive.
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<T> Drop for IrqSpinLockGuard<'_, T> {
    fn drop(&mut self) {
        // Release the atomic flag BEFORE unmasking local IRQs!
        self.lock.locked.store(false, Ordering::Release);
        crate::arch::restore_irq(self.saved_irq_flags);
    }
}

/// Stage-82 (Phase A.3 — Closes SMP Starvation & ISR Deadlock S14!):
/// **FIFO Fair Ticket-Based IRQ-Save SpinLock (`FairIrqSpinLock<T>`)** for 8-Core RK3588S SMP!
/// Guarantees strict FIFO acquisition order across all 8 cores (zero core starvation!) AND saves/masks
/// local CPU IRQs (`DAIF.I`) for the duration of the critical section (zero ISR self-deadlock!).
pub struct FairIrqSpinLock<T> {
    next_ticket: core::sync::atomic::AtomicU32,
    now_serving: core::sync::atomic::AtomicU32,
    data: UnsafeCell<T>,
}

unsafe impl<T: Send> Sync for FairIrqSpinLock<T> {}
unsafe impl<T: Send> Send for FairIrqSpinLock<T> {}

pub struct FairIrqSpinLockGuard<'a, T> {
    lock: &'a FairIrqSpinLock<T>,
    saved_irq_flags: u64,
}

impl<T> FairIrqSpinLock<T> {
    pub const fn new(value: T) -> Self {
        Self {
            next_ticket: core::sync::atomic::AtomicU32::new(0),
            now_serving: core::sync::atomic::AtomicU32::new(0),
            data: UnsafeCell::new(value),
        }
    }

    pub fn lock(&self) -> FairIrqSpinLockGuard<'_, T> {
        let saved_irq_flags = crate::arch::save_and_disable_irq();
        let my_ticket = self.next_ticket.fetch_add(1, Ordering::Relaxed);
        while self.now_serving.load(Ordering::Acquire) != my_ticket {
            core::hint::spin_loop();
        }
        FairIrqSpinLockGuard {
            lock: self,
            saved_irq_flags,
        }
    }

    pub fn try_lock(&self) -> Option<FairIrqSpinLockGuard<'_, T>> {
        let saved_irq_flags = crate::arch::save_and_disable_irq();
        let cur = self.now_serving.load(Ordering::Acquire);
        if self
            .next_ticket
            .compare_exchange(cur, cur.wrapping_add(1), Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            Some(FairIrqSpinLockGuard {
                lock: self,
                saved_irq_flags,
            })
        } else {
            crate::arch::restore_irq(saved_irq_flags);
            None
        }
    }
}

impl<T> Deref for FairIrqSpinLockGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &Self::Target {
        unsafe { &*self.lock.data.get() }
    }
}

impl<T> DerefMut for FairIrqSpinLockGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<T> Drop for FairIrqSpinLockGuard<'_, T> {
    fn drop(&mut self) {
        self.lock.now_serving.fetch_add(1, Ordering::Release);
        crate::arch::restore_irq(self.saved_irq_flags);
    }
}
