# NitrogenOS — Kernel & UI Bootstrap Log

## Completed Kernel Milestones (Stages 0–27)
- **Stages 0–13:** Bare-metal ARM64 `"ARM\x64"` boot, Hardware MMU L1→L2, GICv2 100 Hz Timer, `ramfb` 360×640, `VirtIO-Input`, `VirtIO-Blk`, `NitrogenFS` v1 CoW, first-use permissions, Freeze-on-Switch + micro-quota BG.
- **Stages 14–21:** Flagship portrait launcher, software cursor, full-screen apps, iOS Recent Apps pre-freeze carousel, Lock Screen + salted PIN vault, Control Center, iOS Files hierarchy, 11-Worker Kernel Fabric, Notification Center & About Diagnostics.
- **Stages 22–27 (Opsi A Verified Live on QEMU ARM64):**
  - `IrqSpinLock` + UART0 RX IRQ #33 + ARM64 `WFI` zero-busy-wait (`8307` sleeps verified).
  - `NitrogenFS` v2 Multi-Block AEAD + WAL Journal + Per-PID `TTBR0_EL1`/ASID isolation.
  - Real Disk ELF64 Executor (`elf-exec`) + Preemptive GICv2 EL0 Context Switching (`demo-preempt`).
  - `VirtIO-Net` Hardware NIC + Ethernet/ARP/IPv4/UDP/DNS + AI Spyware Firewall (`arp-ping` live `2 ms` RTT).
  - ARM64 Quad-Core SMP via `PSCI CPU_ON` (`4/4 Cores Online`, `100,000` ARX iterations in `0 ms`, `WFE`/`SEV`).
  - Double-Buffered Tear-Free `ramfb` Compositor (`900 KiB BACK_BUFFER`).

## Current Milestone: Stage-28 & Stage-29 — Exact 3-Mockup Liquid Glass UI & 14 Real User Assets
- **User Assets Packed Live (`scripts/pack-assets.ps1`):** `BubbleGalaxy.png`, `NitrogenOS.png`, `BatteryIcon.png`, `BatteryFillIcon.png` (dynamic Blue/Green/Orange/Red fill), & 10 custom app icons (`Camera`, `Notes`, `Files`, `Setting`, `Call`, `Message`, `Photos`, `Music`, `Calendar`, `Clock`).
- **Exact 3 Mockup Screens Implemented:**
  - **HomeScreen:** Floating Glass `ICON` pill + Liquid Glass `CLOCK` widget + swipeable `ALL APPs here` (All Apps <-> customizable named Groups via `rename-group`) + `QUICK APPs` Glass Dock.
  - **PreviewScreen (`Switcher`):** `NAME APP` + `APP RAM USAGE` header, large preview card + peeking side cards with **live drag & damped horizontal spring slide (no teleport!)**, `RAMUSAGE/ALLRAM GB`, & `Close All` pill.
  - **LockScreen:** Top Glass status pill, `Monday` + Giant `82px` SDF Clock + `23 NOVEMBER 2026` + `31 C` + bottom `Notification` & `Clear All` Glass pill.
- **Audio Assets Pending VirtIO-Sound Driver:** `BootUpSounds.mp4`, `Keyboard1Sounds.mp4`, `Nitrogen_Zenith.mp3` detected in `assets/audio/`.

