/*
 * AegisOS x86_64 boot stub (stage 1 of the two-stage boot).
 *
 * WHY THIS EXISTS: QEMU's `-kernel` multiboot loader only accepts ELF32
 * images ("Cannot load x86-64 image, give a 32bit one"), while the kernel
 * proper is 64-bit Rust linked as ELF64. The stub is therefore a tiny
 * ELF32 multiboot-v1 image that:
 *
 *   1. gets loaded by QEMU (-kernel) or GRUB at 1 MiB, entered in 32-bit
 *      protected mode with EAX = 0x2BADB002, EBX = multiboot info address,
 *   2. stashes the multiboot registers and an early TSC stamp,
 *   3. loads its own GDT (the loader's is unspecified),
 *   4. builds the bring-up page tables (ADR-0002): the low identity
 *      window for the stub itself (first 1 GiB, torn down by the kernel
 *      right after entry), the higher-half kernel window
 *      (VA 0xFFFFFFFF80000000 → PA 2 MiB, two 2 MiB huge pages — PA 2..6 MiB), and the
 *      direct map (VA 0xFFFF888000000000 + PA, first 1 GiB),
 *   5. enables PAE -> EFER.LME -> CR0.PG and far-jumps into 64-bit code,
 *   6. jumps to the 64-bit kernel entry (a higher-half VA, staged on the
 *      stack as two 32-bit halves), passing:
 *        RDI = multiboot magic, RSI = info address, RDX = boot TSC.
 *
 * The 64-bit kernel blob is embedded by `.incbin` at its 2 MiB link base
 * (see stub.ld), so no copying is needed. The kernel's entry address is
 * injected at stub link time: `ld --defsym=kernel_entry=<addr>` (boot.sh
 * reads it from the kernel ELF header).
 *
 * TRUST BASE: this file is pure assembly with no logic and no data
 * interpretation; it is the machine-state setup the Rust kernel cannot
 * perform for itself. Keep it minimal and commented.
 */

.set MB_MAGIC,      0x1BADB002
.set MB_FLAGS,      0x3             /* page-align modules | want memory info. The R1 draft set 0x7
                                     * (want cmdline) — but the carrier was found DEAD (the comment
                                     * below: QEMU never writes the -append string into guest RAM)
                                     * AND bit 2 in the ORIGINAL multiboot-1 spec is 'want video
                                     * mode info', which makes GRUB attempt a graphical VGA mode
                                     * at load: under -display none it dies with 'unsupported
                                     * graphical mode type' BEFORE the kernel ever loads — the
                                     * --verify-iso lane's red since R1, found live by R6-D's
                                     * ISO pass. The boot mode travels the defsym constant
                                     * (product_mode) — bit 2 stays CLEAR. */
.set MB_CHECKSUM,   -(MB_MAGIC + MB_FLAGS)

.section .mbheader, "a"
.align 4
mb_header:
    .long   MB_MAGIC
    .long   MB_FLAGS
    .long   MB_CHECKSUM

.section .text
.code32
.globl _start
_start:
    cli
    /* Stash the multiboot registers into our own bss before anything
     * can clobber them. */
    movl    %eax, (mb_magic_saved)
    movl    %ebx, (mb_info_saved)
    /* Early TSC stamp: the first instruction we control. */
    rdtsc
    movl    %eax, (stub_tsc_lo)
    movl    %edx, (stub_tsc_hi)
    /* Stack in our own bss. */
    movl    $stub_stack_top, %esp
    /* Our own GDT: the loader's descriptor tables are unspecified. */
    lgdt    gdt_descriptor
    ljmp    $0x08, $1f
1:
    movw    $0x10, %ax
    movw    %ax, %ds
    movw    %ax, %es
    movw    %ax, %ss
    movw    %ax, %fs
    movw    %ax, %gs

    /* ── identity page tables (in .bss, zeroed by the loader) ── */
    /* PML4[0] = PDPT | PRESENT|WRITE */
    movl    $boot_pml4, %eax
    movl    $boot_pdpt, %ecx
    orl     $3, %ecx
    movl    %ecx, (%eax)
    /* PDPT[0] = PD | PRESENT|WRITE */
    movl    $boot_pdpt, %eax
    movl    $boot_pd, %ecx
    orl     $3, %ecx
    movl    %ecx, (%eax)
    /* PD[i] = (i << 21) | PRESENT|WRITE|HUGE(0x83), 512 entries = 1 GiB. */
    movl    $boot_pd, %edi
    movl    $0x83, %eax              /* entry value for i = 0 */
    xorl    %ecx, %ecx
2:
    movl    %eax, (%edi)
    addl    $8, %edi
    addl    $0x200000, %eax          /* next 2 MiB block */
    incl    %ecx
    cmpl    $512, %ecx
    jb      2b

    /* ── higher-half kernel window (ADR-0002) ──
     * PML4[511] → PDPT_hh; PDPT_hh[510] → PD_hh; PD_hh[0] and PD_hh[1]
     * = 2 MiB huge pages @ PA 2 and 4 MiB. This makes VA
     * 0xFFFFFFFF80000000 (the kernel link base) the kernel image. The
     * kernel later adds PDPT_hh[509] itself for the guarded-stack
     * region. K22 grew the image past one leaf (/bin/pkg's 119 KiB
     * rides in .rodata): mm::init's F15 rebuild splits BOTH leaves
     * into 4 KiB PTEs, so the leaves being huge here is only the
     * bring-up state. */
    movl    $boot_pml4, %eax
    movl    $boot_pdpt_hh, %ecx
    orl     $3, %ecx
    movl    %ecx, 4088(%eax)         /* 511 * 8 */
    movl    $boot_pdpt_hh, %eax
    movl    $boot_pd_hh, %ecx
    orl     $3, %ecx
    movl    %ecx, 4080(%eax)         /* 510 * 8 */
    movl    $boot_pd_hh, %eax
    movl    $(0x200000 | 0x83), %ecx /* PA 2 MiB | PRESENT|WRITE|HUGE */
    movl    %ecx, (%eax)
    movl    $(0x400000 | 0x83), %ecx /* PA 4 MiB | PRESENT|WRITE|HUGE */
    movl    %ecx, 8(%eax)            /* PD_hh[1] — the K22 leaf */

    /* ── direct map (ADR-0002) ──
     * PML4[273] → PDPT_dm; PDPT_dm[0] = 1 GiB huge page @ PA 0. Every
     * physical address below 1 GiB is reachable at VA 0xFFFF888000000000
     * + PA; the kernel accesses the frame pool, the multiboot info, and
     * these very tables through it. */
    movl    $boot_pml4, %eax
    movl    $boot_pdpt_dm, %ecx
    orl     $3, %ecx
    movl    %ecx, 2184(%eax)         /* 273 * 8 */
    movl    $boot_pdpt_dm, %eax
    movl    $0x83, %ecx
    movl    %ecx, (%eax)

    /* ── long mode ── */
    /* CR4.PAE */
    movl    %cr4, %eax
    orl     $0x20, %eax
    movl    %eax, %cr4
    /* CR3 = PML4 (identity: link address == physical address). */
    movl    $boot_pml4, %eax
    movl    %eax, %cr3
    /* EFER.LME (MSR 0xC0000080, bit 8). */
    movl    $0xC0000080, %ecx
    rdmsr
    orl     $0x100, %eax
    wrmsr
    /* CR0.PG — we are now in compatibility mode. */
    movl    %cr0, %eax
    orl     $0x80000000, %eax
    movl    %eax, %cr0

    /* ── stage the 64-bit handoff ──
     * The i386 assembler cannot emit x86-64 relocations, so the 64-bit
     * section below must be relocation-free: everything it needs is
     * staged here, on the stack (esp is already the stub stack). The
     * kernel entry is a full 64-bit address now (higher-half kernel,
     * ADR-0002), so it is staged as two 32-bit halves provided by
     * boot.sh (--defsym=kernel_entry_lo/hi — the i386 stub cannot hold
     * the 64-bit absolute itself). After the pushes the stack is:
     *   [rsp]     kernel entry low 32
     *   [rsp+4]   kernel entry high 32
     *   [rsp+8]   tsc_hi
     *   [rsp+12]  tsc_lo
     *   [rsp+16]  multiboot info address
     *   [rsp+20]  multiboot magic
     */
    pushl   (mb_magic_saved)
    pushl   (mb_info_saved)
    pushl   (stub_tsc_lo)
    pushl   (stub_tsc_hi)
    pushl   $kernel_entry_hi
    pushl   $kernel_entry_lo
    /* Far jump into the 64-bit code segment (selector 0x18). */
    ljmp    $0x18, $3f
3:
.code64
    movw    $0x10, %ax
    movw    %ax, %ds
    movw    %ax, %es
    movw    %ax, %ss
    movw    %ax, %fs
    movw    %ax, %gs
    /* rsp is unchanged by the far jump: still the stub stack, with the
     * staged handoff words on top. */

    /* ── hand off to the 64-bit kernel ── */
    movl    20(%rsp), %edi        /* RDI = multiboot magic  */
    movl    16(%rsp), %esi        /* RSI = info address     */
    movl    8(%rsp), %edx         /* RDX = TSC high half    */
    shlq    $32, %rdx
    orl     12(%rsp), %edx        /* RDX = full boot TSC    */
    movl    (%rsp), %ecx          /* RCX = kernel entry lo  */
    movl    4(%rsp), %eax
    shlq    $32, %rax
    orq     %rax, %rcx            /* RCX = full entry       */
    addq    $24, %rsp             /* drop the staged words  */
    /* R1 (the product-runtime round): the boot-mode word. QEMU 10's
     * multiboot loader NEVER writes the -append string into guest
     * RAM (verified live: flags bit 2 set, the pa field points at
     * the end of the loaded image, the bytes there are zeros — and
     * a full low-RAM scan for the token found nothing; the string
     * exists only inside QEMU's own fw_cfg state). The cmdline
     * carrier is therefore DEAD on this lane, and the boot mode
     * travels the SAME channel the entry address already travels:
     * a boot.sh --defsym constant baked into the stub. product_mode
     * defaults to 0 (every existing lane builds the same proof
     * image, byte-for-byte semantics); the product lane links it
     * to 1. R8 is free at the handoff (the SysV red zone is not
     * ours; the kernel's first instruction owns every caller-save).
     */
    movl    $product_mode, %r8d     /* R8 = 1 in the product image, 0 otherwise */
    /* Jump to the kernel entry (higher-half VA; mapped above). */
    jmp     *%rcx
    /* Never reached. */
4:
    cli
    hlt
    jmp     4b

/* ── data ── */
.p2align 4
/* null | 32-bit code (0x08) | data (0x10) | 64-bit code (0x18) */
gdt:
    .quad   0
    .quad   0x00CF9A000000FFFF
    .quad   0x00CF92000000FFFF
    .quad   0x00AF9A000000FFFF
gdt_descriptor:
    .word   31                      /* 4 entries * 8 - 1 */
    .long   gdt

/* The 64-bit kernel blob, embedded at its 2 MiB link base (stub.ld).
 * The path is relative to the repository root; boot.sh runs from there. */
.section .kernelbin, "a"
.p2align 12
kernel_blob_start:
    .incbin "target/kernel.bin"
kernel_blob_end:

/* ── bss (zeroed by the multiboot loader) ── */
.section .bss
.p2align 4
mb_magic_saved:  .long 0
mb_info_saved:   .long 0
    /* R1: the boot-mode default — 0 (proof boot). boot.sh's
     * --defsym=product_mode=1 OVERRIDES this weak definition. */
.weak product_mode
product_mode:    .long 0
stub_tsc_lo:     .long 0
stub_tsc_hi:     .long 0
