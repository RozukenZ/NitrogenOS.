/* N7 Kit Official ARM64 EL0 Linker Script (`n7-app-aarch64.ld`)
 * Target: NitrogenOS `.app` Native ARM64 ELF64 Bundles (Orange Pi 5 RK3588S / QEMU virt)
 * Enforces strict W^X page separation (4 KiB boundaries):
 *   - `.text`   : PF_R | PF_X (Executable Code ONLY, NEVER Writable!)
 *   - `.rodata` : PF_R        (Read-Only Constants)
 *   - `.data` / `.bss` : PF_R | PF_W (Writable Data ONLY, NEVER Executable!)
 */

ENTRY(_n7_start)

PHDRS
{
    text   PT_LOAD FLAGS(5); /* PF_R | PF_X */
    rodata PT_LOAD FLAGS(4); /* PF_R        */
    data   PT_LOAD FLAGS(6); /* PF_R | PF_W */
}

SECTIONS
{
    . = 0x00400000;

    .text : ALIGN(0x1000) {
        KEEP(*(.text._n7_start))
        *(.text .text.*)
    } :text

    . = ALIGN(0x1000);
    .rodata : ALIGN(0x1000) {
        *(.rodata .rodata.*)
    } :rodata

    . = ALIGN(0x1000);
    .data : ALIGN(0x1000) {
        *(.data .data.*)
    } :data

    .bss (NOLOAD) : ALIGN(16) {
        __n7_bss_start = .;
        *(.bss .bss.*)
        *(COMMON)
        __n7_bss_end = .;
    } :data

    /DISCARD/ : {
        *(.comment)
        *(.eh_frame*)
        *(.note*)
    }
}
