/*
 * AegisOS x86_64 kernel link script (stage 2 of the two-stage boot).
 *
 * Higher-half kernel (ADR-0002): the kernel is LINKED at the high virtual
 * base 0xFFFFFFFF80000000 but LOADED at physical 2 MiB (`AT(0x200000)`;
 * objcopy -O binary places sections by their LMA, so the flat blob still
 * starts at PA 2 MiB, exactly where the boot stub embeds it). The stub
 * maps this window with two 2 MiB huge pages (PML4[511] → PDPT[510] →
 * PD[0] and PD[1], PA 2..6 MiB) before entering the kernel at the high entry address.
 *
 * `aegis_entry_64` stays pinned to the very start of .text so the entry
 * address is deterministic (0xFFFFFFFF80000000); boot.sh reads the real
 * value from the ELF header and passes it to the stub in two 32-bit
 * halves (the i386 stub cannot hold a 64-bit absolute).
 */
OUTPUT_FORMAT(elf64-x86-64)
ENTRY(aegis_entry_64)

KERNEL_BASE = 0xFFFFFFFF80000000;
KERNEL_PHYS_BASE = 0x200000;

SECTIONS
{
    . = KERNEL_BASE;

    /* F15 (ADR-0006): every section page-aligned with exported
     * boundaries — mm::init rebuilds the image as 4 KiB PTEs:
     * .text RX, .rodata RO+NX, .data/.bss RW+NX, inter-section gaps
     * and the boot-stack guard page absent. */
    .text : AT(KERNEL_PHYS_BASE) ALIGN(4096)
    {
        __text_start = .;
        KEEP(*(.text.entry))
        *(.text .text.*)
        . = ALIGN(4096);
        __text_end = .;
    }

    .rodata : ALIGN(4096)
    {
        __rodata_start = .;
        *(.rodata .rodata.*)
        *(.srodata .srodata.*)
        . = ALIGN(4096);
        __rodata_end = .;
    }

    .data : ALIGN(4096)
    {
        __data_start = .;
        *(.data .data.*)
        *(.got .got.*) /* orphaned by nothing: writable, belongs here */
        . = ALIGN(4096);
        __data_end = .;
    }

    .bss : ALIGN(4096)
    {
        __bss_start = .;
        _bss_start = .;
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(4096);
        /* F15: one absent guard page below the boot stack — an
         * overflow writes it and faults instead of corrupting
         * whatever sits below. */
        __stack_guard = .;
        . += 4096;
        stack_bottom = .;
        /* Round J: 256K -> 512K (the measured driver-stack call chain
         * bottoms out barely 1.6 KiB above stack_bottom at 256K — a
         * 4 KiB kmain local overflowed into the guard page, which
         * caught it, as designed).
         * K20 (P0-1): 512K -> 768K. The production-limits round grows
         * the `Kernel<4096>` state (a kmain stack local) from a
         * measured 216 KiB to ~460 KiB (64 domains x 3.4 KiB + 128
         * inodes + 32 endpoints — docs/capacity.md). The chain margin
         * keeps the Round-J discipline: deepest measured chain ~40 KiB,
         * >= 250 KiB of slack. Image + bss + stack still fit the two
         * 2 MiB leaves (PA 2..6 MiB); the ASSERT below fails the link loudly if not. */
        /* R11 (ADR-0070): 1024K -> 2048K. The live-found proof: the
         * storm's dispatch nesting (8209 preempt switches, each cycle
         * returning through the kernel stack) plus the driver-stack
         * chain — measured across five R10 boots — bottoms out INSIDE
         * the guard page (err=2 = a write to the absent page; cr2 at
         * guard+0x58/+0x1058 = the prologue's own pushes). The image
         * + bss + 2 MiB stack still fit the two 2 MiB leaves
         * (PA 2..6 MiB); the ASSERT below fails the link loudly if
         * that ever stops being true. */
        . += 2048K;
        stack_top = .;
        . = ALIGN(4096);
        __bss_end = .;
        _bss_end = .;
    }

    _kernel_end = .;
    _kernel_phys_end = _kernel_end - KERNEL_BASE + KERNEL_PHYS_BASE;

    /DISCARD/ :
    {
        *(.eh_frame*)
        *(.note*)
        *(.comment*)
    }
}

/* The whole kernel (image + bss + boot stack) must fit inside the two
 * 2 MiB huge pages the stub maps at PA 2..6 MiB (K22: /bin/pkg's image
 * rides in .rodata and outgrew the single leaf) — which also keeps it
 * far below the frame pool at 16 MiB. */
ASSERT(_kernel_phys_end <= 0x600000, "kernel image exceeds the two 2 MiB higher-half huge pages (PA 2..6 MiB)")