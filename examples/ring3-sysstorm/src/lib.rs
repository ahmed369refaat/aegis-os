//! P2-1 / ADR-0034: the syscall-storm domain — a ring-3 blob that
//! makes N `SCHED_YIELD` syscalls under a live, fast timer, then
//! verifies its OWN state before exiting: the callee-saved canaries
//! (RBX/RBP/R12 — the registers a syscall is NOT allowed to touch),
//! 32 stack sentinels below its own RSP, and RSP itself. Exit code 0
//! ONLY when every check passed; each failed check sets a bit
//! (1 = canaries, 8 = sentinels, 16 = rsp).
//!
//! Register discipline (ADR-0012): a syscall clobbers exactly RAX,
//! RCX and R11 — so the loop state lives in R13 and the flags
//! accumulator in R15, both preserved across every yield.
//!
//! E0-1 (the RCX/R11 handover witness, closing ADR-0034 §8): between
//! the storm's syscalls the domain now spins a LONG inter-syscall
//! stretch with live canary values in RCX/R11 — exactly the window a
//! preempt tick lands in, producing a frame-parked image whose
//! RCX/R11 slots hold the USER's own values. The dispatcher-resumed
//! entry (SYSRET before the fix) would destroy the pair (RCX ← RIP,
//! R11 ← RFLAGS); the armed iretq branch restores them like every
//! other GPR. The post-storm verify checks the pair (bit 32) after a
//! FINAL no-syscall spin, so only a handover that truly preserved
//! them can exit 0.
//!
//! Data page (0x403000, patched by the step's spawn): [0x000] holds N
//! as a little-endian u64; [0x010] is the initial-RSP slot the domain
//! records itself at entry and re-checks at the end.
#![no_std]

use core::arch::global_asm;

global_asm!(
    r#"
.section .text.ring3,"ax"
.code64
_start:
    # canaries first — RBX/RBP/R12 must survive every yield syscall
    movabsq $0xB0B0C0DE00001111, %rbx
    movabsq $0xF00DF00D00002222, %rbp
    movabsq $0x1212121200003333, %r12
    # the flags accumulator starts clean — the E0-1 pair witness ORs
    # its bit-32 findings into it DURING the storm (per iteration)
    xorq    %r15, %r15
    # record the initial RSP: SYSRET must restore it exactly (Round J)
    movq    %rsp, 0x403010
    # 32 sentinels on our own stack (push imm32 sign-extends to the
    # same qword the verify loop compares against)
    movq    $32, %rcx
1:  pushq   $0x5A5A5A5A
    decq    %rcx
    jnz     1b
    # the storm: N yield excursions (SYS_SCHED_YIELD = 22), R13 counts.
    # E0-1's witness lives INSIDE the loop (the catching placement —
    # the writer is alive here, so the preemptor actually switches):
    #   syscall → load the canaries ONCE → spin on R14 WITHOUT touching
    #   RCX/R11 → CHECK the pair with RAX only → next syscall.
    # A tick landing mid-spin parks an image whose RCX/R11 slots hold
    # the canaries; the dispatcher resume must restore them (the armed
    # iretq branch does; a SYSRET handover leaves RCX=resume-RIP and
    # R11=RFLAGS, and the check sets the bit-32 failure).
    movq    0x403000, %r13
    testq   %r13, %r13
    je      2f
3:  movq    $22, %rax
    syscall
    # load the pair for THIS iteration's window (after the syscall —
    # the syscall itself clobbers them legally via the SYSRET ABI)
    movabsq $0xCAFEF00D00000055, %rcx
    movabsq $0xBEEFCAFE000000AA, %r11
    movq    $3000, %r14
4:  decq    %r14
    jnz     4b
    # the pair check — RAX ONLY, before anything else reuses RCX
    movabsq $0xCAFEF00D00000055, %rax
    cmpq    %rax, %rcx
    je      15f
    orq     $32, %r15
15: movabsq $0xBEEFCAFE000000AA, %rax
    cmpq    %rax, %r11
    je      16f
    orq     $32, %r15
16: decq    %r13
    jne     3b
2:  # ── the FINAL no-syscall spin: reload the canaries and churn ──
    # This is the proving ground: a tick here parks the pair, and the
    # dispatcher handover must bring them back. No syscall follows, so
    # nothing may clobber them "legally" before the verify.
    movq    $40000, %r14
5:  movabsq $0xCAFEF00D00000055, %rcx
    movabsq $0xBEEFCAFE000000AA, %r11
    decq    %r14
    jnz     5b
    # E0-1: check the PAIR first — before any code (the sentinel loop
    # below) reuses RCX as a counter. The flags accumulator starts
    # clean; the pair bits are 32.
    xorq    %r15, %r15
    movabsq $0xCAFEF00D00000055, %rax
    cmpq    %rax, %rcx
    je      20f
    orq     $32, %r15
20: movabsq $0xBEEFCAFE000000AA, %rax
    cmpq    %rax, %r11
    je      21f
    orq     $32, %r15
21: # (fall through to the callee-saved and sentinel checks)
    movabsq $0xB0B0C0DE00001111, %rax
    cmpq    %rax, %rbx
    je      6f
    orq     $1, %r15
6:  movabsq $0xF00DF00D00002222, %rax
    cmpq    %rax, %rbp
    je      7f
    orq     $1, %r15
7:  movabsq $0x1212121200003333, %rax
    cmpq    %rax, %r12
    je      8f
    orq     $1, %r15
8:  # verify: the 32 sentinels at [rsp, rsp+256)
    xorq    %rcx, %rcx
9:  cmpq    $32, %rcx
    jge     10f
    movq    (%rsp,%rcx,8), %rax
    cmpq    $0x5A5A5A5A, %rax
    je      11f
    orq     $8, %r15
11: incq    %rcx
    jmp     9b
10: # verify: RSP is exactly initial-256 (the 32 pushes) — SYSRET
    # restored the user stack pointer through the whole storm
    movq    0x403010, %rax
    subq    $256, %rax
    cmpq    %rax, %rsp
    je      12f
    orq     $16, %r15
12: # exit(flags) — 0 only when the domain's whole state survived
    # (the RCX/R11 pair was checked FIRST, before the sentinel loop
    # reused RCX — the E0-1 witness bit is 32)
    movq    $63, %rax
    movq    %r15, %rdi
    syscall
    # SYS_EXIT never returns; if it ever did, stop honestly
    hlt
    jmp     12b
"#,
    options(att_syntax),
);
