/* aegis-sh's link layout — R10-B (ADR-0067): the full command set
 * outgrew the one-page cage the M3 shell fit. The cage widens to
 * the CANONICAL contract's whole cage extent: text RX at 0x400000
 * (rodata folded in, read-only) up to 0x406000 — five pages, room
 * for the 34-command body plus the help text; data RW at 0x406000
 * with the bss tail at 0x406800. Everything stays inside
 * [0x400000, 0x407000) — the guard page below the stack's 0x408000
 * and the kernel's cage_end check (CANONICAL's cage_end =
 * STACK_BASE - 4096 = 0x407000) keeps the image inside the cage the
 * exec arm enforces. The stack (0x408000) and trampoline (0x40C000)
 * are kernel-provisioned and untouched. The bss budget is half a
 * page: the line buffer, the dirent and copy chunks, the history
 * ring, and a few words of state — the shell's whole world.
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

    . = 0x406000;
    .data : {
        *(.data*)
        *(.got*)
        *(.data.rel.ro*)
    } :data

    . = 0x406800;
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
