/* boot.ld — the AArch64 second boot's link (P1-4).
 *
 * The virt board's kernel base (QEMU's -kernel loader honors the
 * ELF's own addresses; 0x40080000 is clear of the boot rom area).
 * Standard layout — no nmagic packing here: this image is not a
 * package payload, so size buys nothing and the default offsets
 * keep the file boring. .text (with .rodata) R+X in one PT_LOAD;
 * .data + the NOLOAD .bss tail (the tables, the probe) in the second
 * (RW); the stack grows down from __stack_top, 32 KiB above the bss.
 */
OUTPUT_FORMAT(elf64-littleaarch64)
ENTRY(_start)
SECTIONS
{
  . = 0x40080000;
  .text : {
    KEEP(*(.text.boot))
    *(.text .text.*)
    . = ALIGN(8);
    *(.rodata .rodata.*)
  } :text
  . = ALIGN(4096);
  .data : {
    *(.data .data.*)
  } :data
  .bss (NOLOAD) : {
    __bss_start = .;
    *(.bss .bss.*)
    *(COMMON)
    . = ALIGN(16);
    __bss_end = .;
  } :data
  /* The stack symbol: the KERNEL's region (the bss + 32 KiB). The
   * alias sections above move the location counter far away — the
   * first cut computed __stack_top AFTER them and sp landed INSIDE
   * the user alias block (0xC000A000): every kernel stack write an
   * abort, walking down the alias. Defined here, the stack stays
   * where the kernel's own AP=00 block covers it.
   */
  . = ALIGN(16);
  __stack_top = . + 0x8000;
  /* P2-3: the EL0 alias sections, LAST (explicit VMAs — the counter
   * jump happens after the stack symbol, and nothing follows to
   * inherit the LMA delta; the first cut placed them FIRST and lld
   * propagated the alias's negative LMA delta into the kernel's
   * segment: p_paddr 0xffffffffc0080000, QEMU loaded nothing, the
   * boot died in the boot ROM's udf). The input names have no dot
   * after .text — the `*(.text .text.*)` glob cannot swallow them
   * (the second live finding: el0_code at 0x40080088, the user's own
   * first read a level-1 permission fault). VMA in the user alias
   * block (L1[3]: [0xC0000000, 0x100000000) -> PA 0x40000000), LMA
   * at the SAME offset within the kernel's RAM block — the offset
   * match is what makes the 1-GiB alias map them exactly. */
  .text_el0 0xC0001000 : AT(0x40001000) {
    *(.text_el0)
  } :el0
  .el0data 0xC0002000 : AT(0x40002000) {
    *(.el0data .el0data.*)
  } :el0
  /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) }
}
PHDRS
{
  text PT_LOAD FLAGS(5);
  data PT_LOAD FLAGS(6);
  el0 PT_LOAD FLAGS(7);
}
