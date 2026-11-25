/* NitrogenOS Stage-0 Linker Script (aarch64-unknown-none)
 *
 * Places the early-boot kernel image at 0x4008_0000 (QEMU virt / ARM64 boot convention).
 * Will transition to TTBR1_EL1 higher-half mapping once Stage-1 MMU setup is active.
 */

ENTRY(_start)

SECTIONS
{
    . = 0x40080000;
    __kernel_start = .;

    .text ALIGN(4K) : {
        KEEP(*(.text.boot))
        *(.text .text.*)
    }

    .rodata ALIGN(4K) : {
        *(.rodata .rodata.*)
    }

    .data ALIGN(4K) : {
        *(.data .data.*)
    }

    .bss ALIGN(4K) : {
        __bss_start = .;
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(8);
        __bss_end = .;
        . = ALIGN(16);
        __stack_bottom = .;
        . += 256K;
        __stack_top = .;
    }

    . = ALIGN(4K);
    __kernel_end = .;

    /DISCARD/ : {
        *(.eh_frame*)
        *(.comment)
        *(.note*)
    }
}
