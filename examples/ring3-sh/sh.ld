/* aegis-sh's link layout — R11 (ADR-0067/0071): the full command
 * set outgrew the one-page cage the M3 shell fit. The image rides
 * the SERVICE contract's cage ([0x400000, 0x480000) — 128 pages,
 * the contract /bin/sh resolves to through the exec registry): text
 * RX at 0x400000 (rodata folded in, read-only), data RW at 0x407000
 * — ONE GUARD PAGE above the text's page range (0x406000), the gap
 * the lib's AddressSpace guard-gap policy DEMANDS between two
 * regions of one image (found live, R11: the exec arm's segment
 * map_region refused with MemError::GuardGap when data sat at
 * 0x406000 touching the text's last page — the ten-check policy
 * applies to the EXEC'd image's own segments too, not just between
 * domains). bss tails at 0x407800; everything stays far inside
 * [0x400000, 0x480000) and below the SERVICE stack at 0x600000.
 * The stack and trampoline stay kernel-provisioned and untouched.
 * The bss budget is half a page: the line buffer, the dirent and
 * copy chunks, the history ring, and a few words of state — the
 * shell's whole world.
 */
ENTRY(_start)

PHDRS {
    text PT_LOAD FLAGS(5);  /* R + X */
    data PT_LOAD FLAGS(6);  /* R + W */
}

SECTIONS {
    . = 0x400000;
    .text : {
        *(.text*)
        *(.rodata*)
    } :text

    . = 0x407000;
    .data : {
        *(.data*)
        *(.got*)
        *(.data.rel.ro*)
    } :data

    . = 0x407800;
    .bss : {
        *(.bss*)
        *(COMMON)
    } :data

    /DISCARD/ : {
        *(.comment)
        *(.note*)
        *(.eh_frame*)
    }
}
