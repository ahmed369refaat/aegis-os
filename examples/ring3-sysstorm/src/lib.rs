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
    # record the initial RSP: SYSRET must restore it exactly (Round J)
    movq    %rsp, 0x403010
    # 32 sentinels on our own stack (push imm32 sign-extends to the
    # same qword the verify loop compares against)
    movq    $32, %rcx
1:  pushq   $0x5A5A5A5A
    decq    %rcx
    jnz     1b
    # the storm: N yield excursions (SYS_SCHED_YIELD = 22), R13 counts
    movq    0x403000, %r13
    testq   %r13, %r13
    je      2f
3:  movq    $22, %rax
    syscall
    decq    %r13
    jne     3b
2:  # verify — the flags accumulator starts clean
    xorq    %r15, %r15
    movabsq $0xB0B0C0DE00001111, %rax
    cmpq    %rax, %rbx
    je      4f
    orq     $1, %r15
4:  movabsq $0xF00DF00D00002222, %rax
    cmpq    %rax, %rbp
    je      5f
    orq     $1, %r15
5:  movabsq $0x1212121200003333, %rax
    cmpq    %rax, %r12
    je      6f
    orq     $1, %r15
6:  # verify: the 32 sentinels at [rsp, rsp+256)
    xorq    %rcx, %rcx
7:  cmpq    $32, %rcx
    jge     8f
    movq    (%rsp,%rcx,8), %rax
    cmpq    $0x5A5A5A5A, %rax
    je      9f
    orq     $8, %r15
9:  incq    %rcx
    jmp     7b
8:  # verify: RSP is exactly initial-256 (the 32 pushes) — SYSRET
    # restored the user stack pointer through the whole storm
    movq    0x403010, %rax
    subq    $256, %rax
    cmpq    %rax, %rsp
    je      10f
    orq     $16, %r15
10: # exit(flags) — 0 only when the domain's whole state survived
    movq    $63, %rax
    movq    %r15, %rdi
    syscall
    # SYS_EXIT never returns; if it ever did, stop honestly
    hlt
    jmp     10b
"#,
    options(att_syntax),
);
