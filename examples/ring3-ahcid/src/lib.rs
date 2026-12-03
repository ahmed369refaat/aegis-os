//! Ring-3 AHCI DRIVER DOMAIN (P3-1): the port-0 stop/reprogram/start
//! cycle, IDENTIFY DEVICE, and a READ DMA EXT of sector 0 — all at
//! CPL=3, every register access a `SYS_DEVREG` message to the ring-0
//! device core. The driver code cannot even NAME a register outside its
//! registered ABAR window: the probe of an UNREGISTERED region and the
//! probe of the first offset PAST the window must both come back
//! refused — the window probe counted by the core.
//!
//! Invariants (the flat-blob contract): position-dependent code at the
//! layout's code base, one data page at 0x403000 — and the WHOLE port
//! lives in that one page (the only page this driver ever holds; the
//! kernel broker-maps it into the device's IOMMU domain — a confused
//! deputy can only corrupt its own command list):
//!
//! ```text
//! boot info + reports (in the data page):
//! 0x403800  u64 page_pa        (kernel-patched: the data page)
//! 0x403808  u64 ctba_pa        (kernel-patched: the command table = page_pa + 0x600)
//! 0x403810  u64 window_len     (kernel-patched: the registered ABAR window's length)
//! 0x403820  u64 handshake      (report: 1 = CMD.FRE|ST read back on MY CLB/FB)
//! 0x403828  u64 id_word0       (report: IDENTIFY word 0)
//! 0x403830  u64 id_serial      (report: IDENTIFY bytes 20..27)
//! 0x403838  u64 sec0_c0        (report: sector 0, u64 at +0x1C0)
//! 0x403840  u64 sec0_f8        (report: sector 0, u64 at +0x1F8)
//! 0x403848  u64 port_sig       (report: port 0's SIG before the reprogramming)
//! 0x403850  u64 progress       (report: the last completed step)
//! 0x403858  u64 refused_probe  (report: 2 = both containment probes refused)
//! 0x403860  u64 last_reg       (report: the last register read at a failure)
//! 0x403868  u64 port_stopped   (report: 1 = the port was stopped cleanly at the end)
//! the port's memory (every base on its spec'd alignment — all inside the one page):
//! 0x403000  command list  (32 × 32 B headers, 1-KiB aligned = the page-aligned start)
//! 0x403300  FIS receive   (256 B, 256-byte aligned)
//! 0x403400  data buffer   (512 B, device-written through the PRDT)
//! 0x403600  command table (128-byte aligned; 0x90 B with one PRDT entry)
//! ```
//!
//! Exit codes: 0 = every check passed; 8 = the unregistered-region
//! probe was SERVED (a kernel bug); 15 = the past-the-window probe was
//! SERVED (a kernel bug); 9 = GHC.AE clear or port 0 not implemented;
//! 10 = a register write refused; 11 = a poll never completed; 12 = the
//! port's TFD.ERR set after a command; 13 = the port never stopped
//! (CR/FR stuck); 14 = the port did not stay started.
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
     * r9, r12..r15 survive every call. Every access here is 4 bytes —
     * the width the ring-0 proof drove the port with. */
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
.macro chk_refused
    test r10, 1          /* P1-4: STATUS rides r10; rax is DATA */
    jne fail_refused
.endm

    /* step 1: the boot info — the data page's pa (rbx) and the command
     * table's pa (r14 = page + 0x600). */
    mov rbx, [0x403800]
    mov r14, [0x403808]
    mov qword ptr [0x403850], 1

    /* step 2: the containment probes. (a) region 1 is NOT registered
     * for this domain: the core must refuse (-1) — a domain cannot
     * name a grant it does not hold. (b) The first offset PAST the
     * registered ABAR window (region 0, off = the window's length from
     * the boot info): the core must refuse it AND count it — the
     * window check itself, one counted refusal under the ladder. A
     * serve on either is a kernel bug (exit 8 / 15). */
    devreg_read 0, 4, 1
    test r10, 1          /* P1-4: STATUS rides r10; rax is DATA */
    je fail_probe
    mov qword ptr [0x403858], 1
    mov rsi, [0x403810]
    xor edi, edi
    mov edx, 4
    mov r8d, 0
    mov eax, 33
    syscall
    test r10, 1          /* P1-4: STATUS rides r10; rax is DATA */
    je fail_probe_window
    mov qword ptr [0x403858], 2
    mov qword ptr [0x403850], 2

    /* step 3: GHC.AE (bit 31) must be set (the ring-0 proof left the
     * HBA enabled) and port 0 implemented (PI bit 0). */
    devreg_read 0x04, 4, 0
    mov qword ptr [0x403860], rax
    bt eax, 31
    jnc fail_ghc
    devreg_read 0x0C, 4, 0
    mov qword ptr [0x403860], rax
    test eax, 1
    jz fail_ghc

    /* step 4: the port's signature BEFORE anything moves (r15 —
     * reported; 0x101 = a SATA disk). */
    devreg_read 0x124, 4, 0
    mov r15, rax
    mov qword ptr [0x403848], r15
    mov qword ptr [0x403850], 3

    /* step 5: STOP the port on the ring-0 proof's command list (its
     * frames are gone — the session revoked them). The spec's order:
     * ST=0, wait CR=0; FRE=0, wait FR=0. r12 = the CMD shadow. */
    devreg_read 0x118, 4, 0
    mov r12, rax
    mov qword ptr [0x403860], rax
    and r12d, 0xFFFFFFFE          /* ST = 0 */
    devreg_write 0x118, 4, 0, r12
    chk_refused
    mov r13, 0x400000
1:  devreg_read 0x118, 4, 0
    mov qword ptr [0x403860], rax
    test eax, 0x8000              /* CR */
    jz 2f
    dec r13
    jnz 1b
    jmp fail_stop
2:  and r12d, 0xFFFFFFEF          /* FRE = 0 */
    devreg_write 0x118, 4, 0, r12
    chk_refused
    mov r13, 0x400000
3:  devreg_read 0x118, 4, 0
    mov qword ptr [0x403860], rax
    test eax, 0x4000              /* FR */
    jz 4f
    dec r13
    jnz 3b
    jmp fail_stop
4:  /* the engine must report idle before a command may be issued */
    mov r13, 0x400000
5:  devreg_read 0x120, 4, 0
    mov qword ptr [0x403860], rax
    test eax, 0x88                /* TFD.BSY | TFD.DRQ */
    jz 6f
    dec r13
    jnz 5b
    jmp fail_tfd
6:  mov qword ptr [0x403850], 4

    /* step 6: the port on MY memory — CLB = the page's start, FB =
     * page + 0x300 (both upper dwords 0: the page lives under 4 GiB). */
    devreg_write 0x100, 4, 0, rbx
    chk_refused
    devreg_write 0x104, 4, 0, 0
    chk_refused
    lea r12, [rbx + 0x300]
    devreg_write 0x108, 4, 0, r12
    chk_refused
    devreg_write 0x10C, 4, 0, 0
    chk_refused
    devreg_write 0x118, 4, 0, 0x11   /* FRE | ST */
    chk_refused
    devreg_read 0x118, 4, 0
    mov qword ptr [0x403860], rax
    and eax, 0x11
    cmp eax, 0x11
    jne fail_start
    mov qword ptr [0x403820], 1      /* report: the port runs on MY list */
    mov qword ptr [0x403850], 5

    /* step 7: zero the command list's first header and the command
     * table — the proof does not lean on the pool's zeroing. No
     * syscalls inside: rdi is free. */
    lea rdi, [0x403000]
    mov r13, 32
7:  mov qword ptr [rdi], 0
    add rdi, 8
    dec r13
    jnz 7b
    lea rdi, [0x403600]
    mov r13, 32
8:  mov qword ptr [rdi], 0
    add rdi, 8
    dec r13
    jnz 8b

    /* step 8: command header 0 (CFL=5, PRDTL=1, the table at r14) and
     * the IDENTIFY DEVICE table (0xEC, device 0xE0); the PRDT's data
     * buffer = page + 0x400, the byte count in the LAST dword. */
    mov dword ptr [0x403000], 0x00010005
    mov dword ptr [0x403008], r14d
    mov dword ptr [0x403600], 0xE0EC8027   /* type | C | 0xEC | feature 0xE0 */
    mov dword ptr [0x403604], 0
    lea rax, [rbx + 0x400]
    mov qword ptr [0x403680], rax
    mov dword ptr [0x403688], 0
    mov dword ptr [0x40368C], 511
    devreg_write 0x138, 4, 0, 1      /* CI bit 0: issue */
    chk_refused
    mov r13, 0x400000
9:  devreg_read 0x138, 4, 0
    test eax, 1
    jz 10f
    dec r13
    jnz 9b
    jmp fail_timeout
10: devreg_read 0x120, 4, 0
    mov qword ptr [0x403860], rax
    test eax, 0x88
    jnz fail_tfd
    test eax, 1                       /* TFD.ERR */
    jnz fail_err
    /* the IDENTIFY result, from MY page (no syscall): word 0 and the
     * serial's first 8 bytes (bytes 20..27) */
    movzx eax, word ptr [0x403400]
    mov qword ptr [0x403828], rax
    mov rax, [0x403414]
    mov qword ptr [0x403830], rax
    mov qword ptr [0x403850], 6

    /* step 9: READ DMA EXT (0x25) of sector 0 — the engine reports
     * BSY/DRQ for a moment after a PIO command and QEMU's handle_cmd
     * silently SKIPS a command issued then (the ring-0 path's own
     * finding), so wait TFD clean first. */
    mov r13, 0x400000
11: devreg_read 0x120, 4, 0
    mov qword ptr [0x403860], rax
    test eax, 0x88
    jz 12f
    dec r13
    jnz 11b
    jmp fail_tfd
12: mov dword ptr [0x403600], 0x00258027   /* H2D | C | 0x25 | feature 0 */
    mov dword ptr [0x403604], 0x40000000   /* LBA 0 low 24 bits, device 0x40 */
    mov dword ptr [0x403608], 0            /* LBA 24..47 = 0, feature 15:8 = 0 */
    mov dword ptr [0x40360C], 1            /* the sector count at byte 12 */
    lea rax, [rbx + 0x400]
    mov qword ptr [0x403680], rax
    mov dword ptr [0x403688], 0
    mov dword ptr [0x40368C], 511
    devreg_write 0x138, 4, 0, 1
    chk_refused
    mov r13, 0x400000
13: devreg_read 0x138, 4, 0
    test eax, 1
    jz 14f
    dec r13
    jnz 13b
    jmp fail_timeout
14: devreg_read 0x120, 4, 0
    mov qword ptr [0x403860], rax
    test eax, 0x88
    jnz fail_tfd
    test eax, 1
    jnz fail_err
    /* the sector-0 witnesses: the protective MBR's partition entry
     * (+0x1C0) and its signature (+0x1F8) */
    mov rax, [0x4035C0]
    mov qword ptr [0x403838], rax
    mov rax, [0x4035F8]
    mov qword ptr [0x403840], rax
    mov qword ptr [0x403850], 7

    /* step 10: STOP the port on the way out — the driver leaves no
     * running engine behind (its page is about to be revoked). */
    devreg_read 0x118, 4, 0
    mov r12, rax
    and r12d, 0xFFFFFFFE
    devreg_write 0x118, 4, 0, r12
    chk_refused
    mov r13, 0x400000
15: devreg_read 0x118, 4, 0
    test eax, 0x8000
    jz 16f
    dec r13
    jnz 15b
    jmp fail_stop
16: and r12d, 0xFFFFFFEF
    devreg_write 0x118, 4, 0, r12
    chk_refused
    mov r13, 0x400000
17: devreg_read 0x118, 4, 0
    test eax, 0x4000
    jz 18f
    dec r13
    jnz 17b
    jmp fail_stop
18: mov qword ptr [0x403868], 1      /* report: the port stopped cleanly */
    mov qword ptr [0x403850], 8

    /* step 11: clean exit — the kernel verifies the witnesses against
     * the ring-0 path's reads of the same disk */
    mov eax, 63                       /* SYS_EXIT */
    xor edi, edi
    syscall

fail_probe:
    mov qword ptr [0x403850], 90
    mov eax, 63
    mov edi, 8
    syscall
fail_probe_window:
    mov qword ptr [0x403850], 98
    mov eax, 63
    mov edi, 15
    syscall
fail_ghc:
    mov qword ptr [0x403850], 91
    mov eax, 63
    mov edi, 9
    syscall
fail_refused:
    mov qword ptr [0x403850], 92
    mov eax, 63
    mov edi, 10
    syscall
fail_timeout:
    mov qword ptr [0x403850], 93
    mov eax, 63
    mov edi, 11
    syscall
fail_err:
    mov qword ptr [0x403850], 94
    mov eax, 63
    mov edi, 12
    syscall
fail_stop:
    mov qword ptr [0x403850], 95
    mov eax, 63
    mov edi, 13
    syscall
fail_tfd:
    mov qword ptr [0x403850], 96
    mov eax, 63
    mov edi, 11
    syscall
fail_start:
    mov qword ptr [0x403850], 97
    mov eax, 63
    mov edi, 14
    syscall
"#,
);
