//! Ring-3 NVMe DRIVER DOMAIN (P2-2 / ADR-0035): the controller reset,
//! the domain's OWN admin queue pair, CreateIoCq/CreateIoSq, and one
//! LBA-0 read — all at CPL=3, every register access a `SYS_DEVREG`
//! message to the ring-0 device core. The driver code cannot even NAME
//! a register outside its registered BAR0 window; the ONE
//! out-of-window probe (region 1, never registered) must come back
//! refused and counted.
//!
//! Invariants (the flat-blob contract): position-dependent code at the
//! layout's code base, one data page at 0x403000 — its PAGE-ALIGNED
//! START doubles as the I/O submission queue, and +0x400 the 512-byte
//! read buffer (the same page the kernel broker-maps into the device's
//! IOMMU domain; a confused deputy can only corrupt its own queues).
//! Every QUEUE base must be page-aligned — found live, twice: QEMU
//! 10.0's nvme_start_ctrl rejects an admin queue at a page+offset
//! address (`pci_nvme_err_startfail_asq_misaligned`), and CreateIoCq
//! rejects an I/O queue at a page+offset address (SC 0x13,
//! NVME_INVALID_PRP_OFFSET). So the ASQ/ACQ/IOCQ live on three
//! dedicated page-aligned frames the kernel maps into the domain's
//! cage at 0x404000/0x405000/0x406000:
//!
//! ```text
//! boot info + reports (in the data page):
//! 0x403800  u64 page_pa        (kernel-patched: the data page — the IOSQ's base)
//! 0x403808  u64 asq_pa         (kernel-patched: the admin SQ frame, page-aligned)
//! 0x403810  u64 acq_pa         (kernel-patched: the admin CQ frame, page-aligned)
//! 0x403818  u64 iocq_pa        (kernel-patched: the I/O CQ frame, page-aligned)
//! 0x403820  u64 handshake      (report: 1 = CSTS.RDY on MY admin qpair)
//! 0x403828  u64 cqe_status     (report: the read CQE's status, 0 = OK)
//! 0x403830  u64 last_reg       (report: the last CQE DW3 / CSTS at a failure)
//! 0x403838  u64 data0          (report: the first 8 bytes read)
//! 0x403840  u64 progress       (report: the last completed step)
//! 0x403848  u64 refused_probe  (report: 1 = the out-of-window probe was refused)
//! queues:
//! 0x403000  I/O SQ   (4 × 64 B — the data page's page-aligned start)
//! 0x403400  data buffer (512 B, device-written — PRP offsets are legal for DATA)
//! 0x404000  admin SQ (4 × 64 B, the dedicated frame)
//! 0x405000  admin CQ (4 × 16 B, the dedicated frame)
//! 0x406000  I/O CQ   (4 × 16 B, the dedicated frame)
//! ```
//!
//! Exit codes: 0 = every check passed; 8 = the out-of-window probe was
//! SERVED (a kernel bug); 9 = the controller never DISABLED (the CC=0
//! reset); 13 = the controller never ENABLED (CC.EN set, RDY stuck 0);
//! 10 = a doorbell write refused; 11 = a completion never landed;
//! 12 = a CQE status was nonzero.
#![no_std]

use core::arch::global_asm;

global_asm!(
    r#"
    .section .text.ring3,"ax"
    .globl _ring3_start
_ring3_start:
    /* The SYS_DEVREG message shape: rdi=op (0 read, 1 write),
     * rsi=off, rdx=len, r10=val, r8=region; rax=33. The reply: the value
     * in rax (DATA — all-ones is a genuine read again), the STATUS
     * in r10 (0 served, 1 refused — ADR-0076). The
     * macros clobber rax/rcx/r11 + the argument registers only; rbx,
     * r9, r12..r15 survive every call. */
.macro devreg_read off, len, region
    xor edi, edi
    mov rsi, \off
    mov edx, \len
    mov r8d, \region
    mov eax, 33
    syscall
.endm
.macro devreg_write off, len, region, val
    mov edi, 1
    mov rsi, \off
    mov edx, \len
    mov r10, \val
    mov r8d, \region
    mov eax, 33
    syscall
.endm
.macro devreg_write_r offreg, len, region, val
    mov edi, 1
    mov rsi, \offreg
    mov edx, \len
    mov r10, \val
    mov r8d, \region
    mov eax, 33
    syscall
.endm

    /* step 1: the boot info (at the data page's +0x800 — the page
     * start is the IOSQ) — the data page's pa (rbx, the IOSQ base),
     * the admin SQ frame (r9), the admin CQ frame (r14) */
    mov rbx, [0x403800]
    mov r9, [0x403808]
    mov r14, [0x403810]
    mov qword ptr [0x403840], 1

    /* step 2: the containment probe — region 1 is NOT registered for
     * this domain: the core must refuse (-1) and COUNT it. A serve
     * here is a kernel bug (exit 8). */
    devreg_read 0, 4, 1
    test r10, 1          /* P1-4: STATUS rides r10; rax is DATA */
    je fail_probe
    mov qword ptr [0x403848], 1
    mov qword ptr [0x403840], 2

    /* step 3: CAP (8 bytes) — the doorbell stride, DSTRD at 35:32 */
    devreg_read 0x00, 8, 0
    shr rax, 32
    and eax, 0xF
    mov r12, 4
    mov ecx, eax
    shl r12, cl                 /* r12 = 4 << DSTRD */

    /* step 4: the reset cycle. The ring-0 proof (and SeaBIOS before
     * it) left the controller ENABLED with THEIR admin queues; the
     * queue registers are writable only while CC.EN=0/CSTS.RDY=0
     * (NVMe 1.4 §3.1.5). Disable first, reprogram, then enable. Each
     * poll records the last CSTS read so a failure reports WHICH leg
     * stuck and on what value. */
    devreg_write 0x14, 4, 0, 0          /* CC = 0 */
    mov r13, 0x100000
1:  devreg_read 0x1C, 4, 0              /* CSTS */
    mov qword ptr [0x403830], rax
    test eax, 1
    jz 2f
    dec r13
    jnz 1b
    jmp fail_disable
2:  mov qword ptr [0x403840], 4

    /* step 5: the domain's OWN admin qpair (4 entries) on the two
     * dedicated page-aligned frames — r9 (ASQ) and r14 (ACQ), both
     * consumed here; CC = 0x00460001, this QEMU's IOSQES=6/IOCQES=4
     * layout, the value the ring-0 path measured. */
    devreg_write 0x28, 8, 0, r9         /* ASQ (page-aligned) */
    devreg_write 0x30, 8, 0, r14        /* ACQ (page-aligned) */
    devreg_write 0x24, 4, 0, 0x00030003 /* AQA: ASQS=3, ACQS=3 */
    devreg_write 0x14, 4, 0, 0x00460001 /* CC: EN | IOSQES=6 | IOCQES=4 */
    mov r13, 0x100000
3:  devreg_read 0x1C, 4, 0
    mov qword ptr [0x403830], rax
    test eax, 1
    jnz 4f
    dec r13
    jnz 3b
    jmp fail_enable
4:  mov qword ptr [0x403820], 1         /* report: RDY on MY qpair */
    mov qword ptr [0x403840], 5

    /* step 5b: zero the queue areas — a nonzero CQE word could
     * false-match the phase; the proof does not lean on the pool's
     * zeroing. No syscalls inside: rdi is free.
     *   0x403000..0x403100  the IOSQ's first two entries
     *   0x404000..0x404100  the admin SQ's first two entries
     *   0x405000..0x405040  the admin CQ's first two entries
     *   0x406000..0x406040  the I/O CQ's first two entries */
    lea rdi, [0x403000]
    mov r13, 32
5:  mov qword ptr [rdi], 0
    add rdi, 8
    dec r13
    jnz 5b
    lea rdi, [0x404000]
    mov r13, 32
6:  mov qword ptr [rdi], 0
    add rdi, 8
    dec r13
    jnz 6b
    lea rdi, [0x405000]
    mov r13, 8
7:  mov qword ptr [rdi], 0
    add rdi, 8
    dec r13
    jnz 7b
    lea rdi, [0x406000]
    mov r13, 8
8:  mov qword ptr [rdi], 0
    add rdi, 8
    dec r13
    jnz 8b

    /* step 6: Create I/O CQ (opcode 0x05, QID 1, 4 entries) — admin
     * SQE slot 0 (VA 0x404000). prp1 = the I/O CQ frame's pa (the
     * boot info's +0x18) at BOTH +16 and +24 (F11: this QEMU reads
     * the pointer at +24); cdw10 = 3<<16|1 (QSIZE-1, QID), cdw11 = 1
     * (PC, IV=0). */
    lea rdi, [0x404000]
    mov dword ptr [rdi], 0x00010005
    mov dword ptr [rdi+4], 0
    mov rax, [0x403818]
    mov qword ptr [rdi+16], rax
    mov qword ptr [rdi+24], rax
    mov dword ptr [rdi+40], 0x00030001
    mov dword ptr [rdi+44], 1
    mov dword ptr [rdi+48], 0
    devreg_write 0x1000, 4, 0, 1        /* admin SQ doorbell: tail 1 */
    test r10, 1          /* P1-4: STATUS rides r10; rax is DATA */
    jne fail_refused
    mov qword ptr [0x403840], 6
    /* poll MY admin CQ slot 0 (VA 0x405000) for phase 1 — the domain
     * reads its own page: no syscall. DW3 at +12: phase at bit 16
     * (F11: NOT bit 0), status above it. */
    mov r13, 0x1400000
9:  mov eax, [0x40500C]
    shr eax, 16
    test eax, 1
    jnz 10f
    dec r13
    jnz 9b
    jmp fail_timeout
10: mov eax, [0x40500C]
    mov qword ptr [0x403830], rax       /* record the full DW3 (phase+status) */
    shr eax, 17
    and eax, 0xFF                 /* the CQE status */
    test eax, eax
    jnz fail_status
    lea r14, [r12 + 0x1000]       /* the admin CQ doorbell offset */
    devreg_write_r r14, 4, 0, 1   /* head 1 */
    test r10, 1          /* P1-4: STATUS rides r10; rax is DATA */
    jne fail_refused
    mov qword ptr [0x403840], 7

    /* step 7: Create I/O SQ (opcode 0x01, QID 1 -> CQ 1) — admin SQE
     * slot 1 (VA 0x404040); prp1 = the data page's pa (rbx — the
     * IOSQ's page-aligned base); cdw11 = 1 | 1<<16 (PC | CQID 1). */
    lea rdi, [0x404040]
    mov dword ptr [rdi], 0x00020001
    mov dword ptr [rdi+4], 0
    mov qword ptr [rdi+16], rbx
    mov qword ptr [rdi+24], rbx
    mov dword ptr [rdi+40], 0x00030001
    mov dword ptr [rdi+44], 0x00010001
    mov dword ptr [rdi+48], 0
    devreg_write 0x1000, 4, 0, 2   /* admin SQ tail 2 */
    test r10, 1          /* P1-4: STATUS rides r10; rax is DATA */
    jne fail_refused
    mov qword ptr [0x403840], 8
    /* poll admin CQ slot 1 (VA 0x405010, DW3 at 0x40501C) */
    mov r13, 0x1400000
11: mov eax, [0x40501C]
    shr eax, 16
    test eax, 1
    jnz 12f
    dec r13
    jnz 11b
    jmp fail_timeout
12: mov eax, [0x40501C]
    mov qword ptr [0x403830], rax       /* record the full DW3 (phase+status) */
    shr eax, 17
    and eax, 0xFF
    test eax, eax
    jnz fail_status
    devreg_write_r r14, 4, 0, 2    /* admin CQ head 2 */
    test r10, 1          /* P1-4: STATUS rides r10; rax is DATA */
    jne fail_refused
    mov qword ptr [0x403840], 9

    /* step 8: READ LBA 0 of namespace 1 (opcode 0x02, 1 sector) — the
     * I/O SQE at slot 0 (VA 0x403000, the data page's start); prp1 =
     * the 512-byte buffer's pa (rbx+0x400 — data PRP offsets are
     * legal) at both slots; cdw10 = LBA 0. */
    lea rdi, [0x403000]
    mov dword ptr [rdi], 0x00010002
    mov dword ptr [rdi+4], 1                 /* nsid */
    lea rax, [rbx + 0x400]
    mov qword ptr [rdi+16], rax
    mov qword ptr [rdi+24], rax
    mov dword ptr [rdi+40], 0                /* cdw10: LBA 0 */
    mov dword ptr [rdi+44], 0
    mov dword ptr [rdi+48], 0
    lea r15, [r12 + r12]                     /* 2*stride */
    add r15, 0x1000                          /* the I/O SQ doorbell */
    devreg_write_r r15, 4, 0, 1              /* I/O SQ tail 1 */
    test r10, 1          /* P1-4: STATUS rides r10; rax is DATA */
    jne fail_refused
    mov qword ptr [0x403840], 10
    /* poll the I/O CQ slot 0 (VA 0x406000, DW3 at 0x40600C) */
    mov r13, 0x1400000
13: mov eax, [0x40600C]
    shr eax, 16
    test eax, 1
    jnz 14f
    dec r13
    jnz 13b
    jmp fail_timeout
14: mov eax, [0x40600C]
    mov qword ptr [0x403830], rax       /* record the full DW3 (phase+status) */
    shr eax, 17
    and eax, 0xFF
    test eax, eax
    jnz fail_status
    /* the I/O CQ doorbell: 0x1000 + 3*stride */
    lea r15, [r12 + r12]
    add r15, r12
    add r15, 0x1000
    devreg_write_r r15, 4, 0, 1
    test r10, 1          /* P1-4: STATUS rides r10; rax is DATA */
    jne fail_refused
    mov qword ptr [0x403840], 11

    /* step 9: the reports — data0, the read CQE's result dword, the
     * status (0, verified above), the probe (1). */
    mov rax, [0x403400]
    mov qword ptr [0x403838], rax
    mov eax, [0x406000]
    mov qword ptr [0x403830], rax
    mov qword ptr [0x403828], 0
    mov qword ptr [0x403840], 12

    /* step 10: clean exit — the kernel verifies data0 against the
     * ring-0 path's read of the same LBA */
    mov eax, 63                     /* SYS_EXIT */
    xor edi, edi
    syscall

fail_probe:
    mov qword ptr [0x403840], 90
    mov eax, 63
    mov edi, 8
    syscall
fail_disable:
    mov qword ptr [0x403840], 91
    mov eax, 63
    mov edi, 9
    syscall
fail_enable:
    mov qword ptr [0x403840], 95
    mov eax, 63
    mov edi, 13
    syscall
fail_refused:
    mov qword ptr [0x403840], 92
    mov eax, 63
    mov edi, 10
    syscall
fail_timeout:
    mov qword ptr [0x403840], 93
    mov eax, 63
    mov edi, 11
    syscall
fail_status:
    mov qword ptr [0x403840], 94
    mov eax, 63
    mov edi, 12
    syscall
"#,
);
