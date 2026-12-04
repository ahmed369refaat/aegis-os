//! The netd keepalive service (G2/B4, the audit round): the third
//! long-lived service under PID 1 — the net-facing one.
//!
//! A REAL ELF64 image linked for the canonical exec cage (the
//! ring3-exec-target recipe, Linux nrs): every CYCLE_MS it writes a
//! one-line heartbeat to the console and bumps a bss beat counter,
//! FOREVER — a product service runs until the machine stops, and
//! this one never exits on its own. The mode-4 supervisor forks and
//! execve's it from the product table like /bin/pkg and /bin/sh;
//! if it ever DOES exit (a crash), the supervisor's restart policy
//! replaces it and the beat counter resets — the lane's marker gate
//! (the [KA] heartbeat lines must keep arriving across the log
//! window) tells them apart from a dead loop.
//!
//! NET-facing, honestly: the netd profile's own surface (the
//! brokered socket family) is what the service runs UNDER — the
//! spawn declares the domain's identity; the heartbeat itself needs
//! no frames (a keepalive's traffic is the ABSENCE of traffic — the
//! lane's honest scope; the data path itself is proven by the
//! netd/vnetd/tcpipd lanes).
//!
//! F1 (the follow-up round): the line is STAMPED — the beat counter
//! and the monotonic ms ride every heartbeat, so ONE log line tells
//! the operator the service is one live process whose counter
//! advances (not a respawn churn with a fixed "beat=1"). The stamp
//! path uses clock_gettime nr 228 (263 is the stat family; the
//! first attempt called 263, the kernel's nr translation refused
//! it honestly as unmapped, and the service died on the bad call —
//! the refusal was the kernel being right).
//!
//! Invariants: only its own cage pages (text RX 0x400000, data RW
//! 0x403000); the stack is the kernel's fresh one (used after the
//! S3 argc/argv check only); ends NEVER (no exit on the success
//! path); no panics, no unwinding — a naked asm loop.
#![no_std]

use core::arch::global_asm;

// The data page's initialized bytes (GAS lays .ascii with no padding,
// the exec-target family's discipline). Layout pinned by the asm
// above: msg at 0x403000, the nanosleep pair at 0x403100/0x403140,
// the refusal at 0x403200, the beat counter bss at 0x403800.
global_asm!(
    r#"
    .section .data
ka_msg:  .ascii "[KA] b=XX ms=YYYYYYYY\n"      /* 22 bytes: XX=beat hex, YYYYYYYY=ms hex */
    .org 0x100
ka_req:  .quad 0
         .quad 300000000                        /* 300 ms */
    .org 0x140
ka_rem:  .quad 0
         .quad 0
    .org 0x200
ka_no:   .ascii "[KA] no argv\n"                 /* 13 bytes */
    .org 0x300
ka_ts:   .quad 0                                  /* clock_gettime ts.tv_sec  */
         .quad 0                                  /* ts.tv_nsec              */
    .org 0x310
ka_stamp:.quad 0                                  /* 8 hex digit buffer      */
    .org 0x320
HEXDIG:  .ascii "0123456789abcdef"
    .org 0x7f8
ka_beat: .quad 0                                    /* the beat counter (data-zero; the bss-tail form is not needed — the loader zero-fills nothing here, the FIRST beat writes 1) */
"#,
);

global_asm!(
    r#"
    .section .text
    .globl _start
_start:
    /* The S3 contract: [rsp]=argc, argv[0] at [rsp+8]. We do not use
     * them, but a MISSING marshal (a regressed exec) lands on the
     * garbage stack — write the honest refusal and die loud (exit 21)
     * instead of running on a lie. */
    mov rax, [rsp]
    cmp rax, 1
    jl .no_argv

    /* r12: the beat counter — starts at 1, bumps every beat, shown
     * as its low 8 bits in hex (the log line's own arithmetic). */
    mov r12d, 1
.heartbeat:
    mov dword ptr [0x00403800], r12d    /* publish the beat */

    /* ── the stamp path (F1) ───────────────────────────────────
     * clock_gettime(CLOCK_MONOTONIC=1, ts@0x403300) — Linux x86-64
     * nr 228. tv_nsec (ts+8) → ms = nsec/1e6, 8 hex digits into
     * 0x403310. Then the beat's two hex nibbles. Both patched into
     * the fixed line before the write. */
    mov eax, 228
    mov edi, 1
    mov rsi, 0x00403300
    syscall
    /* ms = sec*1000 + nsec/1e6 — the FULL monotonic ms since boot
     * (32 bits: wraps at 49.7 days; a lane window is 45 s). The
     * nsec-only form wrapped every second and made the sequence
     * unreadable — same fix, one multiply wider. */
    mov eax, dword ptr [0x00403300]     /* tv_sec low 32 (ts+0: the u64 low half; +4 was the high half) */
    mov ecx, 1000
    mul ecx                              /* rdx:rax = sec*1000 */
    mov r8d, edx
    mov r9d, eax
    mov eax, dword ptr [0x00403308]      /* tv_nsec low 32 */
    mov ecx, 1000000
    xor edx, edx
    div ecx                              /* eax = nsec/1e6 */
    add eax, r9d
    adc edx, r8d                         /* edx carry — folded, 32-bit total */
    mov rbx, 0x00403310
    mov ecx, 8
1:  rol eax, 4
    mov edx, eax
    and edx, 0x0f
    movzx edx, byte ptr [rdx + 0x00403320]   /* HEXDIG */
    mov [rbx], dl
    inc rbx
    loop 1b
    /* copy the 8 stamp digits into the line (offset 0x0D..0x14) */
    mov rsi, 0x00403310
    mov rdi, 0x0040300d
    mov ecx, 8
    rep movsb
    /* the beat's two hex nibbles into the line (offset 0x05..0x06) */
    mov eax, r12d
    mov edx, eax
    shr edx, 4
    and edx, 0x0f
    movzx edx, byte ptr [rdx + 0x00403320]
    mov byte ptr [0x00403007], dl
    and eax, 0x0f
    movzx eax, byte ptr [rax + 0x00403320]
    mov byte ptr [0x00403008], al

    /* write(1, msg@0x403000, 22): the stamped [KA] line */
    mov eax, 1
    mov edi, 1
    mov esi, 0x00403000
    mov edx, 22
    syscall

    /* nanosleep(&req@0x403100, &rem@0x403140): 300 ms between beats
     * (the product log stays readable; five beats inside the lane's
     * grep window at 45 s QEMU timeout is 100+ lines of margin). */
    mov eax, 35
    mov rdi, 0x00403100
    mov rsi, 0x00403140
    syscall

    inc r12d
    jmp .heartbeat

.no_argv:
    mov eax, 1
    mov edi, 1
    mov esi, 0x00403200     /* the refusal marker (14 B) */
    mov edx, 13
    syscall
    mov eax, 231
    mov edi, 21
    syscall
"#,
);
