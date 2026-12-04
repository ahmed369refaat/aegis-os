/* The keepalive service's link layout — the canonical exec cage,
 * the exec-target recipe verbatim: two PT_LOADs, rodata folded into
 * text, bss tail inside the data page's memsz. */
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

    /* The loader's congruence gate (src/elf.rs): every LOAD's
     * vaddr%4096 must equal its file offset%4096. Padded (non-nmagic)
     * linking does this BY CONSTRUCTION — text lands at file offset
     * 0x1000, data at 0x2000, both congruent with their vaddrs. The
     * `ld -n` shortcut broke exactly this gate (found live on the
     * first product boot: the third service's execve refused, the
     * child faulted on its own gone data page). */
    . = 0x403000;
    .data : {
        *(.data*)
    } :data

    . = 0x403800;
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
