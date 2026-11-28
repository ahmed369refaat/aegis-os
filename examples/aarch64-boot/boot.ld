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
  . = ALIGN(16);
  . += 0x8000;
  __stack_top = .;
  /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) }
}
PHDRS
{
  text PT_LOAD FLAGS(5);
  data PT_LOAD FLAGS(6);
}
