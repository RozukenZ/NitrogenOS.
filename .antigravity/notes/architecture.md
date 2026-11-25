# NitrogenOS — System & Flagship Glass UI Architecture

> **Vision:** iOS-grade visual elegance, battery efficiency, and tactile fluid motion paired with Android-grade ecosystem freedom, protected transparently underneath by an active `#![no_std]` kernel AI Security Guard.

## 1. Layered Architecture Overview

```mermaid
flowchart TD
    HW["ARM64 Quad-Core SMP (PSCI CPU_ON) + GICv2 + VirtIO (Touch / Blk / Net) + ramfb"]
    HW --> Kernel["Core Microkernel (MMU L1/L2 + Per-PID ASID + Preemptive EL0 + IrqSpinLock + WFI/WFE)"]
    Kernel --> Guard["Silent Background AI Security Guard & Network/DNS Firewall (Zero UI Log Clutter)"]
    Kernel --> Storage["NitrogenFS v2 (Multi-Block 128-bit AEAD + WAL Journal + Salted PIN Vault)"]
    Kernel --> Motion["UI Motion & Physics Engine (ui/motion.rs: Fixed-Point Spring1D + Gesture Tracking)"]
    Motion --> Glass["Glass Surface & Modern Typography Renderer (framebuffer.rs + font_modern.rs)"]
    Glass --> Comp["Tear-Free Double-Buffered Compositor (ramfb.rs: 900 KiB BACK_BUFFER -> PORTRAIT_FB)"]
```

## 2. Visual Separation Principle (Zero System Logs in UI)
- **User-Facing Surfaces (Power Up, Lock Screen, Passcode, Home Screen, Control Center):** 100% clean, human-centric iOS-style Glass UI. Zero raw kernel telemetry, zero debug counters, zero internal security strings (`SLEEP POWER POLICY`, `EL1 SALTED PIN VAULT`, `AI GUARD ON - 512M OK`, etc.).
- **Silent Ambient Protection Indicators:** Active AI Security Guard status is communicated exclusively via a subtle emerald privacy indicator dot inside the Dynamic Island (matching iOS privacy dots).
- **Developer Diagnostics:** Full hardware/kernel/SMP/network telemetry remains cleanly accessible via `NitrogenSH` serial console (`sysinfo`, `smp`, `net`, `guard`, `ui-stats`) and the dedicated `About` view.

## 3. Core Graphics & UI Modules (`kernel/src/`)
| Module | File | Responsibility |
| :--- | :--- | :--- |
| **Motion & Spring Physics** | `kernel/src/ui/motion.rs` | Fixed-point damped harmonic `Spring1D`, `BootPhase` (`PowerUp` -> `LockScreen` -> `HomeScreen`), drag tracking, press-scale, and wrong-PIN shake physics. |
| **Modern Typography & SDF Clock** | `kernel/src/drivers/font_modern.rs` | Pure-integer geometric SDF anti-aliased Display Clock (`0..9`, `:`) + proportional mixed-case sans-serif UI text (`A-Z`, `a-z`, `0-9`, punctuation). |
| **Glass Compositing Primitives** | `kernel/src/drivers/framebuffer.rs` | Separable integer backdrop blur (`blur_rect_in_place`), `draw_glass_panel`, `draw_glass_circle`, `draw_radial_glow`, & geometric `draw_nitrogen_boot_emblem`. |
| **Double-Buffered Scanout** | `kernel/src/drivers/ramfb.rs` | 360×640 `XRGB8888` off-screen `BACK_BUFFER` (900 KiB) -> atomic tear-free commit to `PORTRAIT_FB` + O(1) arrow cursor overlay. |
| **Custom PNG Asset Registry** | `kernel/src/ui/assets.rs`, `kernel/src/ui/assets_generated.rs`, `scripts/pack-assets.ps1` | Zero-heap `#![no_std]` loader for `BubbleGalaxy.png` (`180×320 RGB565` 2× bilinear), `NitrogenOS.png` (`96×96 BGRA`), `BatteryIcon`/`BatteryFillIcon` (4-tier color tinting), & 10 user PNG app icons (`48×48 BGRA`). |
| **iOS Glass Screens & Gestures** | `kernel/src/ui/mod.rs` | Exact 3-mockup Liquid Glass screens: HomeScreen (`ICON`, `CLOCK`, swipeable `ALL APPs here` + custom Groups, `QUICK APPs`), PreviewScreen (`NAME APP` + `APP RAM USAGE` + smooth sliding carousel + `RAMUSAGE/ALLRAM GB` + `Close All`), & LockScreen (`Monday`, 82px Clock, Date, `31 C`, `Notification` + `Clear All`). |
