# NitrogenOS — iOS Glass UI, Motion Physics & Asset Specification

## 1. Startup & Unlock Choreography (`Power Up -> Lockscreen -> Homescreen`)

| Stage | Duration / Trigger | Visual & Motion Choreography |
| :--- | :--- | :--- |
| **1. Power Up** | `0 ms -> 1400 ms` (auto at boot or `demo-boot-ui`) | Pure OLED black wakes with a soft radial sapphire-cyan ambient bloom (`0 -> 100%`). Geometric **NitrogenOS Glass Emblem** scales in via spring (`0.82 -> 1.00`) with a subtle diagonal specular sheen sweep. Zero console logs or text. Smoothly cross-dissolves upward into Lock Screen. |
| **2. Lock Screen** | After Power Up / `lock` / Dynamic Island tap | Rich luminous aurora mesh wallpaper eases in smoothly. Top status bar + Dynamic Island (subtle emerald privacy dot only). Clean minimalist Lock icon + `"Saturday, Nov 22"` + **54px Geometric SDF Anti-Aliased Clock (`12:06`)**. Bottom floating translucent Glass Quick-Action Circles (Flashlight & Camera) + subtle breathing `"Swipe up to unlock"` + translucent Home Indicator Pill. **Zero system logs.** |
| **3. Interactive Swipe-Up & Glass Passcode** | Drag upward from bottom (or tap/swipe) | While dragging, `lock_drag_y` follows the cursor live, lifting the clock smoothly while progressive backdrop blur fades in. Passing threshold snaps via spring into the **Glass Passcode Sheet**: blurred wallpaper backdrop, `"Enter Passcode"`, 4 crisp passcode rings, and 3×4 **Real Blurred Glass Circles** (`1..9`, `0`, `Clear`, `Delete`) with tactile **press-scale highlight**. Wrong PIN triggers a damped horizontal **spring shake** (`±14px -> 0px`) + subtle `"Try Again"`. |
| **4. Home Screen Unlock** | On valid 4-digit PIN | Lock Screen clears cleanly and Home Screen elements fly in with **staggered spring physics**: Glass Time/Date widget -> Row 1 icons -> Row 2 icons -> Floating **iOS Glass Dock** rising smoothly from bottom. Icons show tactile press compression on tap. **Zero system logs.** |

## 2. Spring Physics Parameters (`ui/motion.rs`, Fixed-Point `scale = 1000`)
- **Standard iOS Sheet / Unlock Spring:** `stiffness = 220`, `damping = 26` (crisp, responsive, subtle natural settle).
- **Power Up Emblem Bloom Spring:** `stiffness = 140`, `damping = 22` (calm, deliberate flagship wake).
- **Wrong-PIN Shake Spring:** `stiffness = 620`, `damping = 14`, initial impulse `vel = 9500` (authentic rapid damped horizontal iOS passcode shake!).
- **Tactile Press Scale:** `1000 -> 920` on `TouchDown`, spring back `920 -> 1000` on `TouchUp`.

## 3. Glass Surface Recipe (`framebuffer.rs`)
- **Wallpaper Canvas:** Deep midnight obsidian base (`rgb(7, 10, 20)`) + 3 soft quadratic radial aurora glow orbs (Electric Sapphire, Cyan-Teal, Twilight Violet-Rose) for rich glass refraction.
- **Glass Panel (`draw_glass_panel`):**
  1. Soft ambient drop shadow (`y + 5`, dark translucent).
  2. Separable pure-integer backdrop blur (`2 passes`, 5-tap kernel) sampled from `BACK_BUFFER`.
  3. Frosted milky-cool tint (`rgb(228, 240, 255)`, `alpha = 26..36`).
  4. 1px perimeter glass rim (`rgba(255,255,255, 0.16)`) + crisp top inner specular highlight (`rgba(255,255,255, 0.34)`).

## 4. Asset Request List (For User Creation — Procedural Fallbacks Active Today)
| # | Filename | Size / Aspect | Format | Visual Style & Usage |
| :--- | :--- | :--- | :--- | :--- |
| 1 | `assets/wallpapers/nitrogen_aurora_glass.png` | `1080×2400` (9:20) or `360×640` (9:16) | PNG (24-bit RGB) | Rich abstract dark-luminous liquid glass waves (deep navy, electric cyan, violet, subtle warm magenta highlights) — specifically high-contrast soft gradients so frosted Glass Dock & Passcode blur look breathtaking. |
| 2 | `assets/boot/nitrogen_emblem.png` | `256×256` (1:1) | PNG (RGBA transparent) | Minimalist translucent glass/metallic **NitrogenOS** emblem (clean N / molecular prism mark, centered with generous padding, pure white/cyan luminous edges) for the Power Up boot animation. |
| 3 | `assets/icons/app_*.png` (8 icons) | `128×128` each (1:1, rounded squircle safe zone) | PNG (RGBA transparent) | Clean iOS-style custom app icons for `camera`, `notes`, `files`, `shield`, `guard`, `vault`, `tasks`, `settings` with cohesive glossy glass lighting & modern minimal glyphs. |
| 4 | `assets/audio/ui_chimes.wav` *(Optional, future Audio stage)* | 48 kHz mono, `< 300ms` each | WAV PCM16 | Subtle power-up bloom chime, soft lock click, keypad tap tick, and gentle unlock shimmer (for when VirtIO-Sound is added later). |

## 5. Build-Time Asset Packing Pipeline (`assets/manifest.toml` + `scripts/pack-assets.ps1`)
- Seluruh 14 aset asli buatan user sudah terkemas aktif via `.\scripts\pack-assets.ps1`:
  - `BubbleGalaxy.png` → `180×320 RGB565` (115 KiB, 2× bilinear upscale)
  - `NitrogenOS.png` → `96×96 BGRA8888` (36 KiB)
  - `BatteryIcon.png` & `BatteryFillIcon.png` → `28×24 AlphaMask` (672 B, **dynamic color**: `100-80%` Blue, `79-40%` Green, `39-20%` Orange, `19-0%` Red!)
  - 10 Ikon Aplikasi (`Camera`, `Notes`, `Files`, `Setting`, `Call`, `Message`, `Photos`, `Music`, `Calendar`, `Clock`) → `48×48 BGRA8888`.
- **Stage-29 Exact 3-Screen Layout:**
  1. **HomeScreen (Gambar 1):** Top Liquid Glass `ICON` pill (bell, time, signal, Wi-Fi, color-coded battery) -> Upper Liquid Glass `CLOCK` widget -> Lower swipeable `ALL APPs here` card (`All Apps` 4×2 grid <-> customizable `Groups` 2×2 via horizontal spring slide & `rename-group`) -> Bottom `QUICK APPs` Glass Dock (`Call`, `Message`, `Camera`, `Files`).
  2. **PreviewScreen (Gambar 2):** Top `NAME APP` (left) + `APP RAM USAGE` (right) -> Large center pre-freeze preview card + left/right peeking neighbor cards with **live horizontal drag & damped spring glide (zero teleport!)** -> Centered `RAMUSAGE/ALLRAM GB` -> Bottom `Close All` Liquid Glass pill.
  3. **LockScreen (Gambar 3):** Top Glass status pill -> Centered `Monday` -> Giant `82px` SDF Clock -> `23 NOVEMBER 2026` -> `31 C` -> Bottom `Notification` (left) + `Clear All` Glass pill (right) + swipe-up to Frosted Glass Passcode.


