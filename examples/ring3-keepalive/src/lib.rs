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
ka_msg:  .ascii "[KA] heartbeat beat=1\n"      /* 22 bytes */
    .org 0x100
ka_req:  .quad 0
         .quad 300000000                        /* 300 ms */
    .org 0x140
ka_rem:  .quad 0
         .quad 0
    .org 0x200
ka_no:   .ascii "[KA] no argv\n"                 /* 13 bytes */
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

    /* bss beat counter at 0x403800 (the loader's zero-fill makes it
     * 0 on a correct image — the first beat writes 1). */
    mov r12d, 1
.heartbeat:
    mov dword ptr [0x00403800], r12d    /* publish the beat */

    /* write(1, msg@0x403000, 20): the [KA] heartbeat line */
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
