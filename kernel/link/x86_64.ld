/* NitrogenOS Stage-0 Linker Script (x86_64-unknown-none)
 *
 * Places the early-boot kernel image at 1 MiB (0x0010_0000) physical/identity-mapped.
 * Will transition to higher-half virtual addressing once 4-level paging is enabled.
 */

ENTRY(_start)

SECTIONS
{
    . = 0x00100000;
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
