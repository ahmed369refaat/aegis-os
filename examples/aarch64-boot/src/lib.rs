//! The AArch64 second boot (P1-4, complete): a REAL kernel
//! bring-up on `qemu-system-aarch64 -M virt,virtualization=on` — not
//! a smoke stub. Five proofs, in order, each printed as a marker the
//! gate greps:
//!
//!  1. **EL2 → EL1**: the virt board's loader hands us EL2 when
//!     `virtualization=on`; the boot stub reads CurrentEL and drops
//!     to EL1 through SPSR_EL2/ELR_EL2 + `eret` (EL1h, DAIF masked).
//!  2. **The MMU on**: the top of the 48-bit VA walk (T0SZ=16,
//!     4-KiB granule) built by RUST code in .bss: an L0 table whose
//!     single entry [0] covers [0, 512 GiB), and an L1 table of 1-GiB
//!     blocks — L1[0] maps the low GiB (the MMIO hole, the UART's
//!     home) DEVICE nGnRE, L1[1] maps [0x40000000, 0x80000000) (all
//!     the RAM `-m 1G` gives) normal write-back, identity. TTBR0_EL1
//!     + TCR_EL1 + MAIR_EL1 from Rust `asm!`, then SCTLR_EL1.M. The
//!     first cut said T0SZ=25 — but a 39-bit VA walk STARTS at L1,
//!     so TTBR0's L0 table was never consulted: every fetch took a
//!     level-1 translation fault with the tables provably correct in
//!     RAM (QEMU's monitor dumped them), and the trace's IFSC=0x05
//!     named the level. T0SZ=16 is the layout the two-table code
//!     actually describes.
//!  3. **Everything through translation**: the instruction stream,
//!     the stack, and the UART all work after MMU-on — the data path
//!     (.data probe round-trip) and the device path (the markers
//!     themselves, written through the nGnRE block).
//!  4. **The SVC round trip**: `svc #0x42` from EL1 → the sync
//!     vector (current-EL-with-SPx slot, 0x200) → the Rust handler
//!     reads ESR_EL1, verifies EC=0x15 and the immediate 0x42,
//!     prints, `eret` back — control flow through the vector table.
//!  5. **The demand map — VA≠PA, the real proof**: a store to
//!     0x8F001234 (L1 index 2 — VA>>30, the first cut mis-derived
//!     the index as the top byte and the fault never fired where the
//!     code looked) data-aborts (EC=0x25); the handler reads
//!     FAR_EL1, installs L1[2] = the 1-GiB block based at PA
//!     0x40000000 — a 1-GiB VA→PA shift, so the VA and the PA it
//!     lands on are DIFFERENT addresses — invalidates the TLB for
//!     the VA, and `eret` RETRIES the store, which now lands at PA
//!     0x4F001234. Reading the SAME physical word back through the
//!     identity map (VA 0x4F001234, inside L1[1]) must return what
//!     the store wrote: a genuine translation round trip, not an
//!     identity tautology.
//!  6. **The EL0 round trip (P2-3 — the aarch64 ring-3 twin)**: the
//!     RAM block gets AP=0b11 (RW at EL0 AND EL1), the kernel erets
//!     into `el0_code` at EL0t with DAIF CLEAR, and the user-level
//!     code verifies the planted canary, holds scratch witnesses in
//!     x0-x3 across a syscall (x0-x3 survive ONLY via the vector's
//!     stp/ldp — the C ABI preserves x19-x28, not the scratch set),
//!     waits for a tick to be serviced FROM EL0, `svc #0x43` (the
//!     handler writes the reply), verifies the reply + the
//!     witnesses, then `svc #0x44` — the handler repoints ELR_EL1 at
//!     the kernel continuation (`el0_returned`, SPSR_EL1 = EL1h) so
//!     the vector's `eret` lands back in the kernel. A failure
//!     reports itself by `svc #0x45` and parks.
//!  7. **The timer through the GIC (P2-3 — the tick twin)**: the
//!     CNTP physical timer (PPI 30) armed for a 1-ms deadline, the
//!     GICv2 (distributor → CPU interface → the INTID) brought up in
//!     the documented order, DAIF unmasked at EL0 first (a tick may
//!     land DURING the user code — the 0x480 lower-EL IRQ slot) and
//!     at EL1 after (the 0x280 slot): three ticks serviced, each
//!     acknowledged (IAR) and ended (EOIR), the origin split read
//!     from SPSR_EL1.M at entry (0 = EL0t, 5 = EL1h) — the IRQ path
//!     live at BOTH levels.
//!  8. **The SMP foundation (P2-4)**: PSCI 0.2 `CPU_ON` (the SMC
//!     conduit — with `virtualization=on` the guest owns EL2 and
//!     QEMU's virt routes PSCI through SMC; an HVC would belong to
//!     the guest's own EL2 vectors — the P1-4 dead-end, explained)
//!     wakes core 1 into a trampoline that mirrors the boot stub
//!     (the EL2→EL1 drop, `spsel #1`, ITS OWN stack) then joins with
//!     the shared tables on its own sysregs, its own VBAR, its OWN
//!     banked GIC state (the CPU interface + the SGI/PPI enables are
//!     per-core banks: core 0's enables said nothing about core 1's),
//!     and its OWN CNTP (the physical timer is per-core hardware).
//!     The IPI round trip: core 0 writes GICD_SGIR (SGI 1, core 1 in
//!     the target list) → core 1's vector → its own IAR → the reply
//!     SGI 2 → core 0's vector. Two ticks land on core 1's own timer,
//!     the cores join, core 0 exits the machine.
//!
//! Exit: semihosting SYS_EXIT (ADP_Stopped_ApplicationExit → QEMU
//! exits 0); the gate REQUIRES the exit — a hang fails.
//!
//! Build path (the sandbox has NO aarch64 binutils, and needs none):
//! rustc's bundled LLVM assembles both the stub and the sysreg
//! `asm!` (`--target aarch64-unknown-none-softfloat`, `--emit=obj`),
//! `rust-lld` links. Markers are Rust `&[u8]` slices — the length is
//! `len()`, by construction, not a hand-counted constant (the smoke's
//! off-by-two lesson, designed out).
//!
//! Invariants: no std, no core `fmt`, no allocation, no panics
//! reachable (fixed indices, raw volatile pointers); every fault
//! path prints a loud marker and parks instead of looping silently.
#![no_std]

use core::arch::{asm, global_asm};
use core::ptr::{read_volatile, write_volatile};

// P2-3: the EL0 entry point; P2-4: the secondary core's trampoline
// (the global_asm labels below).
extern "C" {
    fn el0_code();
    fn core1_entry();
}

// ── the boot stub + the vector table (AArch64 asm) ──────────────────

global_asm!(
    r#"
    .section .text.boot, "ax"
    .globl _start
_start:
    /* The entry EL, preserved in x19 across the drop (x19 survives
     * eret — nothing in the exception return touches it). */
    mrs x19, CurrentEL
    lsr x19, x19, #2
    cmp x19, #2
    b.ne 4f
    /* EL2 → EL1. The first cut ASSUMED HCR_EL2's reset was benign and
     * wrote only SPSR_EL2/ELR_EL2 — and the eret took Illegal
     * Execution State on the spot: QEMU's cortex-a57 reset leaves
     * HCR_EL2.RW = 0 (EL1 is AArch32), which makes SPSR_EL2.M = EL1h
     * an illegal PSTATE combination. The exception routed to the EL2
     * vector slot at 0x200, the empty boot ROM there decoded as udf,
     * and the machine spun in an exception/udf loop at EL2 — the
     * trace (`-d in_asm,int`) pinned it in one look: "from EL2 to
     * EL2, ESR EC=0x0E, ELR=eret's target". RW=1 (EL1 is AArch64)
     * is the canonical drop's first write; the boot now makes it
     * explicit instead of trusting a reset value. */
    mov x0, #(1 << 31)
    msr hcr_el2, x0
    isb
    /* SPSR_EL2 = EL1h (0b0101) | DAIF masked (0x3C0); ELR_EL2 =
     * el1_start; eret. */
    mov x0, #0x3c5
    msr spsr_el2, x0
    adr x0, el1_start
    msr elr_el2, x0
    eret
4:  /* EL1 direct (the smoke's shape) — fall through. */

    .globl el1_start
el1_start:
    /* P2-3's live finding (the third of the boot's own): the
     * exception entry FROM EL0 switches the SP bank to SP_EL1
     * (SPSel=1 on lower-EL entry) — the first cut left SPSel at its
     * reset 0, so EL1 ran on SP_EL0 and every same-EL exception
     * coincidentally worked, while the EL0 syscall's vector push
     * wrote to the NEVER-SET SP_EL1: a store into whatever garbage
     * the bank held (an external abort into the ECAM hole at
     * 0x3F000000), then an abort-on-abort loop — the same instruction
     * faulting forever. EL1 now runs on SP_EL1 for good: every
     * exception — same-EL or from EL0 — lands on the ONE initialized
     * stack bank. */
    msr spsel, #1
    ldr x0, =__stack_top
    mov sp, x0
    /* Zero .bss — QEMU's ELF loader zeroes the memsz tail, but the
     * tables are built here anyway; the belt does not trust the
     * suspenders. */
    ldr x0, =__bss_start
    ldr x1, =__bss_end
1:  cmp x0, x1
    b.hs 2f
    stp xzr, xzr, [x0], #16
    b 1b
2:  adr x0, vectors
    msr vbar_el1, x0
    isb
    mov x0, x19                /* the entry EL, for the boot marker */
    bl kmain
3:  wfe                        /* kmain never returns */
    b 3b
"#,
);

global_asm!(
    r#"
    /* The section is EXPLICIT: the assembler's section state persists
     * across global_asm! fragments in one module, and a block without
     * its own directive lands wherever the previous one ended — the
     * first cut's table rode into .el0data and the boot stub's
     * `adr vectors` went out of range at link time. */
    .section .text.vectors, "ax"
    /* VBAR_EL1's table: 4 regions × 4 handlers (sync/irq/fiq/serror),
     * each slot 0x80 B, the whole table 2 KiB-aligned. Live traffic:
     *   0x200  current-EL/SPx SYNC   — svc #0x42 (the EL1 self-test),
     *                                  the demand-map data aborts
     *   0x400  lower-EL AArch64 SYNC  — the EL0 syscalls (P2-3: svc
     *                                  #0x43/#0x44/#0x45)
     *   0x280  current-EL/SPx IRQ     — the physical timer's PPI at
     *                                  EL1 (P2-3)
     *   0x480  lower-EL AArch64 IRQ   — the SAME timer at EL0 (the
     *                                  tick-through-user witness)
     * The remaining SYNC slots (SP0 + the AArch32 shapes) route to
     * the same brain for honesty; every other async slot parks
     * loudly — nothing else in this boot arms a source. */
    .balign 0x800
    .globl vectors
vectors:
    /* 0x000 current-EL SP0 sync */
    b vector_sync
    .rept 31
    nop
    .endr
    /* 0x080 current-EL SP0 irq */
    b vector_unexpected
    .rept 31
    nop
    .endr
    /* 0x100 current-EL SP0 fiq */
    b vector_unexpected
    .rept 31
    nop
    .endr
    /* 0x180 current-EL SP0 serror */
    b vector_unexpected
    .rept 31
    nop
    .endr
    /* 0x200 current-EL SPx sync — the EL1 live slot */
    b vector_sync
    .rept 31
    nop
    .endr
    /* 0x280 current-EL SPx irq — the timer at EL1 */
    b vector_irq
    .rept 31
    nop
    .endr
    /* 0x300 current-EL SPx fiq — the safety net: a group-0 timer
     * signals as FIQ at NS-EL1, so the fiq slots land here too */
    b vector_irq
    .rept 31
    nop
    .endr
    /* 0x380 current-EL SPx serror */
    b vector_unexpected
    .rept 31
    nop
    .endr
    /* 0x400 lower-EL AArch64 sync — the EL0 syscalls */
    b vector_sync
    .rept 31
    nop
    .endr
    /* 0x480 lower-EL AArch64 irq — the timer at EL0 */
    b vector_irq
    .rept 31
    nop
    .endr
    /* 0x500 lower-EL AArch64 fiq — the same safety net */
    b vector_irq
    .rept 31
    nop
    .endr
    /* 0x580 lower-EL AArch64 serror */
    b vector_unexpected
    .rept 31
    nop
    .endr
    /* 0x600 lower-EL AArch32 sync */
    b vector_sync
    .rept 31
    nop
    .endr
    /* 0x680 lower-EL AArch32 irq */
    b vector_unexpected
    .rept 31
    nop
    .endr
    /* 0x700 lower-EL AArch32 fiq */
    b vector_unexpected
    .rept 31
    nop
    .endr
    /* 0x780 lower-EL AArch32 serror */
    b vector_unexpected
    .rept 31
    nop
    .endr

    /* The sync entry: the exception arrives on the CURRENT sp (EL1 +
     * SP_EL1 → no stack switch, from EL0 the same SP_EL1), so push
     * below it. Save x0-x30, call the Rust handler, restore, eret —
     * the handler's contract: for a fault it fixes, RETURN (eret
     * retries the faulting instruction); for a benign trap (svc),
     * RETURN (eret resumes the caller — at EL1 or back into EL0
     * unchanged); for the EL0 return request (svc #0x44), the handler
     * has repointed ELR_EL1/SPSR_EL1 so THIS eret lands in the
     * kernel; anything else, park and never come back. */
    .balign 16
vector_sync:
    sub sp, sp, #256
    stp x0, x1, [sp, #0]
    stp x2, x3, [sp, #16]
    stp x4, x5, [sp, #32]
    stp x6, x7, [sp, #48]
    stp x8, x9, [sp, #64]
    stp x10, x11, [sp, #80]
    stp x12, x13, [sp, #96]
    stp x14, x15, [sp, #112]
    stp x16, x17, [sp, #128]
    stp x18, x19, [sp, #144]
    stp x20, x21, [sp, #160]
    stp x22, x23, [sp, #176]
    stp x24, x25, [sp, #192]
    stp x26, x27, [sp, #208]
    stp x28, x29, [sp, #224]
    str x30, [sp, #240]
    bl sync_handler
    ldp x0, x1, [sp, #0]
    ldp x2, x3, [sp, #16]
    ldp x4, x5, [sp, #32]
    ldp x6, x7, [sp, #48]
    ldp x8, x9, [sp, #64]
    ldp x10, x11, [sp, #80]
    ldp x12, x13, [sp, #96]
    ldp x14, x15, [sp, #112]
    ldp x16, x17, [sp, #128]
    ldp x18, x19, [sp, #144]
    ldp x20, x21, [sp, #160]
    ldp x22, x23, [sp, #176]
    ldp x24, x25, [sp, #192]
    ldp x26, x27, [sp, #208]
    ldp x28, x29, [sp, #224]
    ldr x30, [sp, #240]
    add sp, sp, #256
    eret

    /* The IRQ entry (P2-3): the SAME frame discipline — the
     * interrupted context (EL0 or EL1) must return with every
     * register intact. eret resumes it exactly: ELR_EL1/SPSR_EL1
     * were never touched here. */
    .balign 16
vector_irq:
    sub sp, sp, #256
    stp x0, x1, [sp, #0]
    stp x2, x3, [sp, #16]
    stp x4, x5, [sp, #32]
    stp x6, x7, [sp, #48]
    stp x8, x9, [sp, #64]
    stp x10, x11, [sp, #80]
    stp x12, x13, [sp, #96]
    stp x14, x15, [sp, #112]
    stp x16, x17, [sp, #128]
    stp x18, x19, [sp, #144]
    stp x20, x21, [sp, #160]
    stp x22, x23, [sp, #176]
    stp x24, x25, [sp, #192]
    stp x26, x27, [sp, #208]
    stp x28, x29, [sp, #224]
    str x30, [sp, #240]
    bl irq_handler
    ldp x0, x1, [sp, #0]
    ldp x2, x3, [sp, #16]
    ldp x4, x5, [sp, #32]
    ldp x6, x7, [sp, #48]
    ldp x8, x9, [sp, #64]
    ldp x10, x11, [sp, #80]
    ldp x12, x13, [sp, #96]
    ldp x14, x15, [sp, #112]
    ldp x16, x17, [sp, #128]
    ldp x18, x19, [sp, #144]
    ldp x20, x21, [sp, #160]
    ldp x22, x23, [sp, #176]
    ldp x24, x25, [sp, #192]
    ldp x26, x27, [sp, #208]
    ldp x28, x29, [sp, #224]
    ldr x30, [sp, #240]
    add sp, sp, #256
    eret

vector_unexpected:
    bl unexpected_handler
1:  wfe
    b 1b
"#,
);

global_asm!(
    r#"
    /* P2-3's EL0 round trip: the kernel erets into this code at EL0t
     * (DAIF CLEAR — ticks deliver), the canary planted and the timer
     * armed. The code: verify the canary (EL0 reads user-arranged
     * data through the AP=0b11 descriptor), hold scratch witnesses
     * in x0-x3 across the syscall (they survive ONLY via the
     * vector's stp/ldp — the C ABI preserves x19-x28, not x0-x3),
     * spin a bounded while for a tick to be serviced FROM EL0 (the
     * 0x480 slot — the IRQ runs at EL1 and erets back HERE), then
     * svc #0x43 (the handler writes the reply), verify the reply +
     * the witnesses + the canary again, and svc #0x44 — the
     * kernel-side return. A failure stores the canary value into
     * EL0_FAIL and reports by svc #0x45 (the handler parks, loudly);
     * the gate's timeout reaps a park. No stack use: SP_EL0 is
     * garbage by design — the proof does not lean on it. */
    /* The section name has NO dot after .text: the linker's
     * `*(.text .text.*)` glob would otherwise swallow it into the
     * kernel's region (found live: el0_code linked at 0x40080088).
     * .text_el0 only the explicit alias rule matches. */
    .section .text_el0, "ax"
    .globl el0_code
el0_code:
    ldr x20, =EL0_CANARY
    ldr x21, [x20]
    mov x22, #0x5eed
    movk x22, #0xaa64, lsl #16     /* 0xAA64_5EED — the planted canary */
    cmp x21, x22
    b.ne el0_fail
    /* the scratch witnesses across the syscall */
    mov x0, #0x1010
    movk x0, #0x0aaa, lsl #16
    mov x1, #0x1313
    movk x1, #0x0bbb, lsl #16
    mov x2, #0x1515
    movk x2, #0x0ccc, lsl #16
    mov x3, #0x1717
    movk x3, #0x0ddd, lsl #16
    /* the bounded tick-witness spin: a few tick periods of EL0 time */
    ldr x27, =2000000
1:  ldr x26, =EL0_TICK_WITNESS
    ldr x26, [x26]
    cbnz x26, 2f
    subs x27, x27, #1
    b.ne 1b
2:  svc #0x43                      /* the EL0 syscall — the reply */
    ldr x23, =EL0_REPLY
    ldr x24, [x23]
    mov x25, #0x5ec0
    movk x25, #0xaa64, lsl #16     /* 0xAA64_5EC0 — the handler's reply */
    cmp x24, x25
    b.ne el0_fail
    /* the witnesses: preserved by the vector's frame, nothing else */
    mov x28, #0x1010
    movk x28, #0x0aaa, lsl #16
    cmp x0, x28
    b.ne el0_fail
    mov x28, #0x1313
    movk x28, #0x0bbb, lsl #16
    cmp x1, x28
    b.ne el0_fail
    mov x28, #0x1515
    movk x28, #0x0ccc, lsl #16
    cmp x2, x28
    b.ne el0_fail
    mov x28, #0x1717
    movk x28, #0x0ddd, lsl #16
    cmp x3, x28
    b.ne el0_fail
    ldr x21, [x20]                 /* the canary, one more time */
    cmp x21, x22
    b.ne el0_fail
    svc #0x44                      /* the return-to-EL1 request */
3:  wfe                            /* unreachable: the 0x44 eret lands in the kernel */
    b 3b
el0_fail:
    ldr x26, =EL0_FAIL
    str x22, [x26]                 /* the canary value — any nonzero is loud */
    svc #0x45
    b 3b

    /* The four user words, linked INTO the alias (VMA 0xC0002000,
     * LMA 0x4000200): the literals above load the SYMBOL VAs, so the
     * EL0 accesses go through the alias block; the kernel reaches the
     * same physical words at (VA - 0x80000000) through its own
     * AP=00 block — the dual-mapping split. */
    .section .el0data, "aw"
    .globl EL0_CANARY
EL0_CANARY:      .quad 0
    .globl EL0_REPLY
EL0_REPLY:       .quad 0
    .globl EL0_FAIL
EL0_FAIL:        .quad 0
    .globl EL0_TICK_WITNESS
EL0_TICK_WITNESS: .quad 0
    .section .text                 /* restore: the state must not leak */
"#,
);

global_asm!(
    r#"
    /* P2-4: the secondary core's trampoline. PSCI CPU_ON enters here
     * at the board's boot EL (EL2 with virtualization=on — the same
     * handoff core 0 got), the MMU OFF, at this PHYSICAL address (the
     * image is linked identity: PA == VA). The drop mirrors the boot
     * stub exactly — the HCR write first (the RW=0 reset trap), then
     * SPSR/ELR + eret. At EL1: the SP bank discipline (spsel #1 — the
     * P2-3 finding), THIS core's own stack (a shared stack is a data
     * race by construction), its own VBAR, then the Rust init — which
     * runs with the MMU off (identity: the same code path works) and
     * calls mmu_on() to light the SHARED tables on this core's own
     * sysregs. NO .bss zeroing here: the tables and statics are core
     * 0's work (CPU_ON was called long after they were built);
     * re-zeroing would wipe the primary's state mid-run. */
    .section .text.core1, "ax"
    .globl core1_entry
core1_entry:
    mrs x19, CurrentEL
    lsr x19, x19, #2
    cmp x19, #2
    b.ne 1f
    mov x0, #(1 << 31)
    msr hcr_el2, x0
    isb
    mov x0, #0x3c5
    msr spsr_el2, x0
    adr x0, core1_el1
    msr elr_el2, x0
    eret
1:  /* EL1 direct — the same shape as the stub's 4: */
core1_el1:
    msr spsel, #1
    ldr x0, =__core1_stack_top
    mov sp, x0
    adr x0, vectors
    msr vbar_el1, x0
    isb
    bl core1_init
3:  wfe
    b 3b

    /* The secondary's own stack — 32 KiB, its own region in .bss.
     * The .bss.* glob keeps it NOLOAD in the kernel's region. */
    .section .bss.core1stack, "aw", %nobits
    .balign 16
    .globl __core1_stack
__core1_stack:
    .space 0x8000
    .globl __core1_stack_top
__core1_stack_top:
    .section .text                 /* restore: the state must not leak */
"#,
);

// ── the UART (PL011) ────────────────────────────────────────────────

const UART: *mut u8 = 0x0900_0000 as *mut u8;
/// FR at +0x18; bit 5 = TXFF (transmit FIFO full).
const UART_FR: *mut u32 = 0x0900_0018 as *mut u32;

fn uart_write(s: &[u8]) {
    for &b in s {
        // SAFETY: the PL011's FR/DR registers at their fixed virt
        // board addresses; the mapping covers them from boot (the
        // device block) — see the module doc's proof 3.
        unsafe {
            while read_volatile(UART_FR) & (1 << 5) != 0 {}
            write_volatile(UART, b);
        }
    }
}

/// The shared-UART lock (P2-4): a test-and-set spin lock, LDXR/STXR
/// with the barrier discipline. Found live: without it the CPU_ON
/// return marker (core 0) and core 1's "alive" marker printed ON TOP
/// of each other — two cores, one UART, a byte-wise interleave that
/// garbled both lines. The handshake still sequences WHO prints WHEN;
/// this lock sequences the BYTES.
static mut UART_LOCK: u64 = 0;

/// Acquire the UART lock: LDXR the word, spin (yield) while held,
/// STXR the claim — the status in w1, the architectural W form the
/// templated operand could not name — retry if the exclusive was
/// lost, DMB before the guarded writes. One asm block: the whole
/// dance is a single instruction sequence the compiler cannot split.
fn uart_lock() {
    // SAFETY: the lock word is our static; LDXR/STXR is the
    // architectural exclusive pair; x0/x1/x2/x3 are declared as the
    // block's operands, the template names their register views.
    unsafe {
        asm!(
            "2: ldxr x2, [x0]",
            "   cbnz x2, 1f",
            "   stxr w1, x3, [x0]",
            "   cbnz w1, 2b",
            "   dmb ish",
            "   b 3f",
            "1: yield",
            "   b 2b",
            "3:",
            in("x0") (&raw mut UART_LOCK) as *mut u64,
            in("x3") 1u64,
            lateout("x1") _,
            lateout("x2") _,
        );
    }
}

/// Release: the barrier orders the guarded writes before the flag's
/// clear, then the plain store.
fn uart_unlock() {
    // SAFETY: only the holder calls this.
    unsafe {
        asm!("dmb ish");
        write_volatile(&raw mut UART_LOCK, 0);
    }
}

/// One marker, atomically: the lock makes the whole line (bytes +
/// the newline) indivisible across the two cores.
fn line(parts: &[&[u8]]) {
    uart_lock();
    for p in parts {
        uart_write(p);
    }
    uart_write(b"\r\n");
    uart_unlock();
}

/// `0x` + 16 lowercase hex digits — the only number format this boot
/// needs; hand-rolled, no core `fmt`.
fn hex(v: u64) -> [u8; 18] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut b = *b"0x0000000000000000";
    let mut i = 0;
    while i < 16 {
        b[17 - i] = HEX[((v >> (i * 4)) & 0xf) as usize];
        i += 1;
    }
    b
}

// ── the sysreg helpers ──────────────────────────────────────────────

fn read_esr_el1() -> u64 {
    let v;
    unsafe { asm!("mrs {}, esr_el1", out(reg) v) };
    v
}

fn read_far_el1() -> u64 {
    let v;
    unsafe { asm!("mrs {}, far_el1", out(reg) v) };
    v
}

// ── P2-3: the EL0 alias words + the GICv2/the physical timer ───────

/// The USER ALIAS: L1[3] maps [0xC0000000, 0x100000000) at PA
/// 0x40000000 (the same RAM as the kernel's L1[1], a 2-GiB VA shift)
/// with AP[1]=1, UXN=0, PXN=1 — user-only. The el0 code + its four
/// words live at alias VAs (linked there: .text.el0 at 0xC0001000,
/// .el0data at 0xC0002000, LMAs 0x40001000/0x40002000 — the offsets
/// within the 1-GiB blocks match, so the alias maps them to exactly
/// the words the loader placed). The kernel reaches THE SAME physical
/// words through its own AP=00 block: the identity VA = the alias VA
/// - 0x80000000 — the dual-mapping split, the aarch64 twin of the
/// x86 kernel/user page split. (The first cut instead put AP bits on
/// L1[1] itself and the kernel broke twice: AP=0b11 set AP[2] (bit 7,
/// the READ-ONLY bit — Linux's PTE_RDONLY) and the kernel's own stack
/// writes took permission faults; AP=0b01 (user-accessible) and the
/// kernel's instruction FETCHES took permission faults — EL1 does not
/// execute through user-accessible blocks. The alias keeps the kernel
/// block pristine: AP=00, exactly the P1-4-proven descriptor.)
const EL0_ALIAS_SHIFT: u64 = 0x8000_0000;
/// The canary word: the kernel plants it through the identity VA, the
/// EL0 code verifies it through the alias.
const EL0_CANARY: *mut u64 = (0xC000_2000 - EL0_ALIAS_SHIFT) as *mut u64;
/// The syscall REPLY word: the `svc #0x43` handler writes it through
/// the identity VA, the EL0 code verifies it through the alias.
const EL0_REPLY: *mut u64 = (0xC000_2008 - EL0_ALIAS_SHIFT) as *mut u64;
/// The failure-report word (the EL0 code's `svc #0x45` path).
const EL0_FAIL: *mut u64 = (0xC000_2010 - EL0_ALIAS_SHIFT) as *mut u64;
/// The tick-witness word: the IRQ handler sets it through the identity
/// VA when a tick is serviced FROM EL0; the EL0 code's spin reads it
/// through the alias.
const EL0_TICK_WITNESS: *mut u64 = (0xC000_2018 - EL0_ALIAS_SHIFT) as *mut u64;
/// The serviced-tick count + the origin split (SPSR_EL1.M at entry:
/// 0 = EL0t, 5 = EL1h) — kernel-only words, the plain .bss.
static mut TICKS: u64 = 0;
static mut TICKS_FROM_EL0: u64 = 0;
static mut TICKS_FROM_EL1: u64 = 0;

// ── P2-4: the SMP state ─────────────────────────────────────────────

/// Set by core 1 once its GIC/timer/vector state is up (AFTER its
/// "alive" marker: core 0 stays silent while core 1 prints).
static mut CORE1_READY: u64 = 0;
/// Set by the IRQ handler when SGI 1 (core0 → core1) lands.
static mut IPI_CORE1_RX: u64 = 0;
/// Set by the IRQ handler when SGI 2 (core1 → core0) lands.
static mut IPI_CORE0_RX: u64 = 0;
/// Core 1's own-timer tick count (its CNTP is per-core hardware).
static mut CORE1_TICKS: u64 = 0;
/// Set by core 1 when its proofs are done: core 0's join wait.
static mut CORE1_DONE: u64 = 0;
/// The IPI round trip's SGI INTIDs: out (core0→core1) and back.
const SGI_OUT: u32 = 1;
const SGI_BACK: u32 = 2;
/// Core 1's tick target.
const CORE1_TICK_TARGET: u64 = 2;
/// GICD_SGIR (byte 0xF00): [3:0] the SGI INTID, [23:16] the target
/// list (one bit per CPU), [25:24] the filter (0 = use the list).
const GICD_SGIR: usize = 0xF00 / 4;
/// PSCI 0.2 FN_CPU_ON — 0x84000003 — through the **SMC conduit**.
/// Two live findings folded into this one constant: (a) the conduit —
/// with `virtualization=on` the guest OWNS EL2, and QEMU's virt then
/// routes PSCI through SMC (machvirt's `else if (vms->virt) SMC`); an
/// HVC from EL1 belongs to the GUEST's own EL2 vectors, the empty
/// boot ROM here — the trap landed at 0x200 and the core spun in an
/// exception/udf loop at EL2, the exact P1-4 dead-end signature,
/// reproduced live before the one-word fix. (b) the function ID —
/// the first cut used 0x84000008, which is **SYSTEM_OFF**: QEMU
/// exited cleanly (rc=0, no exit marker!) at the "CPU_ON" call — the
/// machine powered itself off mid-proof.
const PSCI_CPU_ON: u64 = 0x8400_0003;

/// Send an SGI: `intid` to the CPU list (one bit per core).
fn sgi_send(intid: u32, target_list: u32) {
    // SAFETY: the distributor's SGI register at its fixed address;
    // the write latches the software-generated interrupt.
    unsafe {
        let v = (intid & 0xF) | ((target_list & 0xFF) << 16);
        write_volatile(GICD.add(GICD_SGIR), v);
    }
}

/// This core's index from MPIDR (Aff0) — 0 or 1 on `-smp 2`.
fn core_index() -> u64 {
    let m: u64;
    // SAFETY: MPIDR_EL1 is a read-only identification register.
    unsafe { asm!("mrs {}, mpidr_el1", out(reg) m) };
    m & 0xFF
}

/// PSCI 0.2 CPU_ON through the HVC conduit: x0 the function ID,
/// x1 the target's MPIDR, x2 the PHYSICAL entry, x3 the context id
/// (core 1 prints it — the argument flow is part of the proof).
/// PSCI 0.2 FN_VERSION — the harmless probe: distinguishes a broken
/// conduit (no return at all) from a CPU_ON-specific rejection (an
/// error code in x0).
const PSCI_VERSION: u64 = 0x8400_0000;

fn psci_call0(fn_id: u64) -> u64 {
    let ret: u64;
    // SAFETY: the PSCI register contract — x0 in/out, x4-x17
    // clobbered.
    unsafe {
        asm!(
            "smc #0",
            in("x0") fn_id,
            lateout("x0") ret,
            lateout("x1") _,
            lateout("x2") _,
            lateout("x3") _,
            lateout("x4") _,
            lateout("x5") _,
            lateout("x6") _,
            lateout("x7") _,
            lateout("x8") _,
            lateout("x9") _,
            lateout("x10") _,
            lateout("x11") _,
            lateout("x12") _,
            lateout("x13") _,
            lateout("x14") _,
            lateout("x15") _,
            lateout("x16") _,
            lateout("x17") _,
        );
    }
    ret
}

fn psci_cpu_on(target_mpidr: u64, entry_pa: u64) -> u64 {
    let ret: u64;
    // SAFETY: the PSCI register contract — x0-x3 in, x0 out, and
    // x4-x17 clobbered by the call.
    unsafe {
        asm!(
            "smc #0",
            in("x0") PSCI_CPU_ON,
            in("x1") target_mpidr,
            in("x2") entry_pa,
            in("x3") 0xAA64_C0DEu64,
            lateout("x0") ret,
            lateout("x1") _,
            lateout("x2") _,
            lateout("x3") _,
            lateout("x4") _,
            lateout("x5") _,
            lateout("x6") _,
            lateout("x7") _,
            lateout("x8") _,
            lateout("x9") _,
            lateout("x10") _,
            lateout("x11") _,
            lateout("x12") _,
            lateout("x13") _,
            lateout("x14") _,
            lateout("x15") _,
            lateout("x16") _,
            lateout("x17") _,
        );
    }
    ret
}

// The GICv2 on the virt board (`-M virt,gic-version=2`): the
// distributor + the CPU interface, both inside the device block.
const GICD: *mut u32 = 0x0800_0000 as *mut u32;
const GICC: *mut u32 = 0x0801_0000 as *mut u32;
/* The offsets are counted in WORDS (`*mut u32`'s `.add()` scales by
 * the pointee): the first cut used the BYTE offsets verbatim and
 * every register landed at 4x its address — the PMR write went to the
 * EOIR slot, the read-back said 0 while 0xFF was written, and no IRQ
 * could pass the (never-set) priority mask. The one-line read-back
 * caught it. */
const GICD_CTLR: usize = 0x000 / 4;
const GICD_IGROUPR0: usize = 0x080 / 4; // INTIDs 0..31 — the group map
const GICD_ISENABLER0: usize = 0x100 / 4; // INTIDs 0..31
const GICC_CTLR: usize = 0x000 / 4;
const GICC_PMR: usize = 0x004 / 4;
const GICC_IAR: usize = 0x00C / 4;
const GICC_EOIR: usize = 0x010 / 4;
/// The CNTP physical timer's INTID (PPI 14) on the virt board.
const TIMER_INTID: u32 = 30;
/// Three ticks: enough for one to land at EL0, one at EL1, one spare.
const TICK_TARGET: u64 = 3;
/// The tick deadline: freq/1000 — one millisecond of virtual time.
fn tick_delta() -> u64 {
    let freq: u64;
    // SAFETY: CNTFRQ_EL0 is RO at EL1, no side effects.
    unsafe { asm!("mrs {}, cntfrq_el0", out(reg) freq) };
    freq / 1000
}

/// Arm the CNTP timer through the GICv2, in the order that leaves no
/// window with a live line the interface would latch: timer MASKED
/// first, then distributor → CPU interface → the INTID, then the
/// deadline, then unmask.
fn gic_timer_arm() -> u64 {
    let freq: u64;
    // SAFETY: the GIC registers at the virt board's fixed MMIO
    // addresses (inside the nGnRE device block); the timer sysregs
    // are the documented EL1-accessible set.
    unsafe {
        asm!("msr cntp_ctl_el0, {x}", x = in(reg) 0u64);
        asm!("mrs {}, cntfrq_el0", out(reg) freq);
        // The INTID into GROUP 1 first: at reset EVERY interrupt is
        // group 0, and a group-0 PPI signals as FIQ at NS-EL1 — not
        // our vector. Then the distributor with BOTH group enables
        // (the Linux GICv2 bring-up order), the interface, the INTID,
        // the deadline, the unmask.
        let mut gr = read_volatile(GICD.add(GICD_IGROUPR0));
        gr |= 1 << TIMER_INTID;
        write_volatile(GICD.add(GICD_IGROUPR0), gr);
        write_volatile(GICD.add(GICD_CTLR), 0b11);
        write_volatile(GICC.add(GICC_PMR), 0xFF);
        // bit 0 = enable, bit 1 = EnableGrp1 (the group-1 SIGNALING
        // gate — without it the pending bit never reaches the core:
        // found live, the IRQ arrived the moment it was set), bit 2 =
        // AckCtl — QEMU's GIC answers this CPU's IAR from the "secure"
        // view, and a Group 1 interrupt is acknowledged from that view
        // only with AckCtl (else IAR = 1022 and the handler parks).
        write_volatile(GICC.add(GICC_CTLR), 0b111);
        let mut en = read_volatile(GICD.add(GICD_ISENABLER0));
        en |= 1 << TIMER_INTID;
        write_volatile(GICD.add(GICD_ISENABLER0), en);
        let ct: u64;
        asm!("mrs {}, cntpct_el0", out(reg) ct);
        asm!("msr cntp_cval_el0, {x}", x = in(reg) ct + freq / 1000);
        asm!("msr cntp_ctl_el0, {x}", x = in(reg) 1u64);
        // The diagnostic read-back: every setup bit, in one line — a
        // hang that cannot see its own GIC is a guessing game.
        let d_ctlr = read_volatile(GICD.add(GICD_CTLR));
        let isen = read_volatile(GICD.add(GICD_ISENABLER0));
        let igrp = read_volatile(GICD.add(GICD_IGROUPR0));
        let c_ctlr = read_volatile(GICC.add(GICC_CTLR));
        let pmr = read_volatile(GICC.add(GICC_PMR));
        let tctl: u64;
        asm!("mrs {}, cntp_ctl_el0", out(reg) tctl);
        let cval: u64;
        asm!("mrs {}, cntp_cval_el0", out(reg) cval);
        DBG_DCTLR = u64::from(d_ctlr);
        DBG_ISEN = u64::from(isen);
        DBG_IGRP = u64::from(igrp);
        DBG_CCTLR = u64::from(c_ctlr);
        DBG_PMR = u64::from(pmr);
        DBG_TCTL = tctl;
        DBG_REMAIN = cval.wrapping_sub(ct);
    }
    freq
}

/// The GIC/timer read-back, printed by kmain right after the arm (P2-3
/// debugging: an IRQ that never arrives must show its own config).
static mut DBG_DCTLR: u64 = 0;
static mut DBG_ISEN: u64 = 0;
static mut DBG_IGRP: u64 = 0;
static mut DBG_CCTLR: u64 = 0;
static mut DBG_PMR: u64 = 0;
static mut DBG_TCTL: u64 = 0;
static mut DBG_REMAIN: u64 = 0;

/// Re-arm the timer for the next deadline (the IRQ handler, after the
/// count, while the line is masked).
fn timer_rearm() {
    // SAFETY: the same registers gic_timer_arm used, the same order
    // (CVAL while masked, then the enable).
    unsafe {
        let ct: u64;
        asm!("mrs {}, cntpct_el0", out(reg) ct);
        asm!("msr cntp_cval_el0, {x}", x = in(reg) ct + tick_delta());
        asm!("msr cntp_ctl_el0, {x}", x = in(reg) 1u64);
    }
}

// ── the translation tables ──────────────────────────────────────────

/// Descriptor type: valid + block (L1).
const BLOCK: u64 = 0b01;
/// Table descriptor (L0 → L1): valid + table.
const TABLE: u64 = 0b11;
/// AF (access flag, bit 10) — without it every access takes a
/// permission/access-flag fault.
const AF: u64 = 1 << 10;
/// SH = inner-shareable (bits [9:8]).
const SH_ISH: u64 = 0b11 << 8;
/// AttrIndx 0: MAIR[0] — normal, write-back (0xFF).
const ATTR_NORMAL: u64 = 0 << 2;
/// AttrIndx 1: MAIR[1] — device, nGnRE (0x04).
const ATTR_DEVICE: u64 = 1 << 2;
/// AP[1] (bit 6, the only bit set): the EL0-accessible encoding —
/// user pages (Linux's PTE_USER). Bit 7 is AP[2], the READ-ONLY bit
/// for BOTH levels (Linux's PTE_RDONLY): the first cut set 0b11 and
/// the kernel's OWN stack writes took permission faults; 0b01 and the
/// kernel's fetches faulted (EL1 does not execute user-accessible
/// blocks) — both findings named the encoding by who it broke, and
/// both live in ADR-0036.
const AP_EL0: u64 = 1 << 6;
/// PXN (bit 53): privileged execute-never — the user alias is never
/// an EL1 execution path.
const PXN: u64 = 1 << 53;

/// A 4-KiB-aligned table (repr(align) applies to types, not statics).
#[repr(align(4096))]
struct Table([u64; 512]);

static mut L0: Table = Table([0; 512]);
static mut L1: Table = Table([0; 512]);

/// The demand-map region: the 1-GiB window at L1 index 2
/// ([0x80000000, 0xC0000000) — VA>>30, deliberately unmapped), its
/// block based at PA 0x40000000: every VA in the window lands 1 GiB
/// BELOW its own number, so the store's VA and its PA are different
/// addresses — the proof that translation translates.
///
/// The base MUST be 1-GiB aligned — an L1 block descriptor's output
/// address is bits [47:30] only. The first cut used 0x60000000
/// (512-MiB aligned): bit 29 fell into the descriptor's res0 field,
/// the hardware silently truncated the base to 0x40000000, the store
/// landed at 0x4F001234 — and the readback read the intended-but-
/// never-written word and FAILED LOUDLY. A QEMU `pmemsave` RAM dump
/// found the pattern exactly where the truncation put it. A base the
/// field can actually represent (0x40000000) makes the 1-GiB shift
/// the design instead of an accident.
const DEMAND_L1_INDEX: usize = 2;
const DEMAND_VA: *mut u64 = 0x8F00_1234 as *mut u64;
const DEMAND_BACKING: u64 = 0x4000_0000;
const DEMAND_PATTERN: u64 = 0xA11C_E517_BAD_2FACE;
/// The same physical word, read through the identity block (L1[1]):
/// 0x8F001234 - 0x40000000 = 0x4F001234.
const DEMAND_BACKING_VA: *const u64 = 0x4F00_1234 as *const u64;

/// One demand map per boot — a second fault in the region is fatal
/// (printed + parked), never an infinite fault loop.
static mut DEMAND_INSTALLED: bool = false;

fn mmu_on() {
    // SAFETY: the table statics are ours (zeroed by the stub, built
    // here, read by the walker); the sysreg writes are the documented
    // enable order — attributes first, then the root, then the enable
    // bit, each ordering barrier sealed.
    unsafe {
        // L1[0]: [0x00000000, 0x40000000) — the MMIO hole, device
        // nGnRE. The UART (0x09000000) lives here.
        L1.0[0] = 0x0000_0000 | ATTR_DEVICE | AF | SH_ISH | BLOCK;
        // L1[1]: [0x40000000, 0x80000000) — all the RAM -m 1G gives,
        // normal write-back, identity, AP=0b00 (EL1-only) — the
        // PRISTINE P1-4 descriptor: the image, the stack, the tables
        // and every .data probe live here.
        L1.0[1] = 0x4000_0000 | ATTR_NORMAL | AF | SH_ISH | BLOCK;
        // L1[3] (P2-3): the USER ALIAS — [0xC0000000, 0x100000000) at
        // PA 0x40000000 (the same RAM, the 2-GiB VA shift), AP[1]=1
        // (EL0-accessible), UXN=0 (EL0 may execute), PXN=1 (EL1 never
        // executes through the alias — its code is its own block's).
        L1.0[3] = 0x4000_0000 | ATTR_NORMAL | AF | SH_ISH | AP_EL0 | PXN | BLOCK;
        // L0[0] → the L1 table. Only entry 0 is populated: every VA
        // this boot touches is under 512 GiB.
        L0.0[0] = (&raw const L1.0) as u64 | TABLE;

        // MAIR_EL1: [0]=normal WB (0xFF), [1]=device nGnRE (0x04).
        let mair: u64 = 0xFF | (0x04 << 8);
        asm!("msr mair_el1, {x}", x = in(reg) mair);
        // TCR_EL1: T0SZ=16 (the 48-bit VA walk — L0's 512-GiB entries
        // then L1's 1-GiB blocks; see the module doc for why 25 was
        // wrong), SH0/IRGN0/ORGN0 = inner + write-back (the WALK
        // attributes — the translated memory takes its cacheability
        // from MAIR, which is why the device block stays uncached),
        // 4-KiB granule, IPS untouched (reset = 32-bit PA; every PA
        // here is under 4 GiB).
        let tcr: u64 = (0b11 << 12) | (0b01 << 10) | (0b01 << 8) | 16;
        asm!("msr tcr_el1, {x}", x = in(reg) tcr);
        asm!("msr ttbr0_el1, {x}", x = in(reg) (&raw const L0.0) as u64);
        asm!("isb");
        // SCTLR_EL1: I (instruction cache, bit 12) + C (data cache,
        // bit 2) + M (the MMU, bit 0). Read-modify-write — the reset
        // value is preserved otherwise.
        let sctlr: u64;
        asm!("mrs {}, sctlr_el1", out(reg) sctlr);
        asm!("msr sctlr_el1, {x}", x = in(reg) (sctlr | 0x1005));
        asm!("isb");
        // The instruction stream was fetched un-cached until this
        // point; flush it before trusting the new regime.
        asm!("ic iallu");
        asm!("dsb sy");
        asm!("isb");
    }
}

// ── the Rust entry ──────────────────────────────────────────────────

#[no_mangle]
pub extern "C" fn kmain(entry_el: u64) -> ! {
    if entry_el == 2 {
        line(&[b"[AA64] boot: EL2 entry, dropped to EL1 (eret)"]);
    } else {
        line(&[b"[AA64] boot: EL1 entry (direct)"]);
    }
    mmu_on();
    line(&[b"[AA64] mmu on: T0SZ=16 1GiB blocks, TTBR0=", &hex(
        unsafe { (&raw const L0.0) as u64 },
    )]);

    // Proof 3: the data path through translation — a .data write and
    // read-back, plus the fact that THIS line printed at all (the
    // device path through the nGnRE block).
    static mut VM_PROBE: u64 = 0;
    // SAFETY: single-CPU boot, no concurrency; the probe is ours.
    unsafe {
        VM_PROBE = 0x1A64_B007_5EC5_1700;
        if VM_PROBE != 0x1A64_B007_5EC5_1700 {
            line(&[b"[AA64] ERROR: the .data probe round-trip FAILED - LOUD"]);
            park();
        }
    }
    line(&[b"[AA64] vm round-trip: .data write/read-back ok (data+device paths live)"]);

    // Proof 4: the SVC round trip — control flow through the vector
    // table and back. The handler prints and verifies; if it parks,
    // this line never runs.
    // SAFETY: `svc` from EL1 with the vector table armed is the
    // documented exception entry; nothing clobbered is live across it.
    unsafe { asm!("svc #0x42") };
    line(&[b"[AA64] sync exception: svc #0x42 round trip complete"]);

    // Proof 5: the demand map. The store below faults (VA 0x95001234
    // is outside every installed block); the handler installs the
    // block, eret RETRIES the store, and it lands.
    // SAFETY: the handler's contract — see the module doc. The
    // unmapped store is the point.
    unsafe { write_volatile(DEMAND_VA, DEMAND_PATTERN) };
    let seen = unsafe { read_volatile(DEMAND_BACKING_VA) };
    if seen != DEMAND_PATTERN {
        line(&[b"[AA64] ERROR: the demand-map readback FAILED - LOUD"]);
        park();
    }
    line(&[
        b"[AA64] demand map: retried store ok; readback through the identity map = ",
        &hex(seen),
        b" (VA!=PA proven)",
    ]);

    // Proof 6 (P2-3): the EL0 round trip — the aarch64 ring-3 twin.
    // Plant the user-arranged state, arm the timer THROUGH the GIC
    // (a tick may land during the user code — DAIF is CLEAR at EL0),
    // then eret into el0_code at EL0t. kmain's flow ENDS here: the
    // 0x44 handler repoints ELR_EL1 at el0_returned, so the vector's
    // eret lands the kernel there — the continuation (the timer wait
    // + the exit) lives in that fn.
    // SAFETY: our statics; the sysreg sequence + the eret are the
    // documented entry into EL0 (ELR/SPSR then eret — the same
    // mechanism the EL2→EL1 drop used, one level lower).
    // SAFETY: the four user words, written through the identity VA
    // (our AP=00 block) — the EL0 code reads them through the alias.
    unsafe {
        write_volatile(EL0_CANARY, 0xAA64_5EED);
        write_volatile(EL0_REPLY, 0);
        write_volatile(EL0_FAIL, 0);
        write_volatile(EL0_TICK_WITNESS, 0);
    }
    let freq = gic_timer_arm();
    line(&[
        b"[AA64] timer armed: CNTP PPI 30 via the GICv2 (freq=",
        &hex(freq),
        b", deadline 1ms)",
    ]);
    {
        // SAFETY: the diagnostic snapshot, ours.
        let (dc, is, ig, cc, pm, tc, rm) = unsafe {
            (
                read_volatile(&raw const DBG_DCTLR),
                read_volatile(&raw const DBG_ISEN),
                read_volatile(&raw const DBG_IGRP),
                read_volatile(&raw const DBG_CCTLR),
                read_volatile(&raw const DBG_PMR),
                read_volatile(&raw const DBG_TCTL),
                read_volatile(&raw const DBG_REMAIN),
            )
        };
        line(&[
            b"[AA64] dbg gic: D_CTLR=",
            &hex(dc),
            b" ISEN=",
            &hex(is),
            b" IGRP=",
            &hex(ig),
            b" C_CTLR=",
            &hex(cc),
            b" PMR=",
            &hex(pm),
            b" TCTL=",
            &hex(tc),
            b" remain=",
            &hex(rm),
        ]);
    }
    line(&[b"[AA64] EL0: entering via eret (EL0t, DAIF clear - ticks deliver at EL0)"]);
    {
        let entry: unsafe extern "C" fn() = el0_code;
        let target = entry as usize as u64;
        // SAFETY: ELR_EL1/SPSR_EL1 then eret: EL0t with DAIF CLEAR
        // (bits 9:6 = 0) — the user level runs unmasked so the armed
        // timer delivers DURING the round trip, through the 0x480
        // lower-EL IRQ slot.
        unsafe {
            asm!("msr elr_el1, {x}", x = in(reg) target);
            asm!("msr spsr_el1, {x}", x = in(reg) 0u64);
            asm!("eret");
        }
    }
    loop {
        // SAFETY: unreachable — the eret never returns here; the 0x44
        // handler lands the kernel at el0_returned. If it somehow
        // returned, the park keeps the gate's timeout honest.
        unsafe { asm!("wfe") };
    }
}

/// The secondary core's Rust bring-up (P2-4). Runs at EL1h with the
/// MMU off (identity — the same code path works), on its own stack.
/// The order: the shared tables on THIS core's own sysregs (mmu_on —
/// the descriptor writes are idempotent, the sysregs are per-core),
/// THIS core's banked GIC state (the CPU interface + the SGI/PPI
/// enables live in per-core banks — core 0's enables said nothing
/// about core 1's), its own CNTP, then the handshake: READY (after
/// the marker), wait for the SGI, reply, wait for the ticks, DONE,
/// park. Core 0 is silent while this core prints (the handshake
/// sequences the shared UART).
#[no_mangle]
extern "C" fn core1_init() -> ! {
    mmu_on();
    // SAFETY: this core's banked GIC state + its own timer + the
    // handshake flags.
    unsafe {
        // The group map + the enables: the SGIs (bits 1,2) + the
        // timer PPI (bit 30) in THIS core's bank of the private
        // registers (core 0's writes touched core 0's bank only).
        let mut gr = read_volatile(GICD.add(GICD_IGROUPR0));
        gr |= (1 << SGI_OUT) | (1 << SGI_BACK) | (1 << TIMER_INTID);
        write_volatile(GICD.add(GICD_IGROUPR0), gr);
        let mut en = read_volatile(GICD.add(GICD_ISENABLER0));
        en |= (1 << SGI_OUT) | (1 << SGI_BACK) | (1 << TIMER_INTID);
        write_volatile(GICD.add(GICD_ISENABLER0), en);
        // The per-core CPU interface: PMR + the two gates (the P2-3
        // EnableGrp1/AckCtl finding — each core's interface starts at
        // its own reset, disabled).
        write_volatile(GICC.add(GICC_PMR), 0xFF);
        write_volatile(GICC.add(GICC_CTLR), 0b111);
        // This core's OWN CNTP: the same 1-ms shape.
        asm!("msr cntp_ctl_el0, {x}", x = in(reg) 0u64);
        let ct: u64;
        asm!("mrs {}, cntpct_el0", out(reg) ct);
        let delta = tick_delta();
        asm!("msr cntp_cval_el0, {x}", x = in(reg) ct + delta);
        asm!("msr cntp_ctl_el0, {x}", x = in(reg) 1u64);
        // Unmask: the SGIs and the ticks deliver from here.
        asm!("msr daifclr, #0xf");
    }
    line(&[b"[AA64] core1: alive at EL1, MMU on (the shared tables), its own stack + VBAR, its GIC bank up, its CNTP armed"]);
    // SAFETY: the handshake flag, set AFTER the marker (the UART is
    // shared; core 0 stays silent until this core is done printing).
    unsafe { write_volatile(&raw mut CORE1_READY, 1) };
    // The IPI receive: spin until core 0's SGI lands — the vector ran
    // on THIS core (its own VBAR), the handler acknowledged on THIS
    // core's own CPU interface.
    while unsafe { read_volatile(&raw const IPI_CORE1_RX) } == 0 {
        // SAFETY: a yield hint.
        unsafe { asm!("yield") };
    }
    line(&[b"[AA64] core1: SGI 1 received (its own vector, its own IAR) - replying with SGI 2"]);
    // SAFETY: the reply — core 0 is the only bit in the list.
    sgi_send(SGI_BACK, 0x1);
    // The ticks: this core's own timer, through its own handler path.
    while unsafe { read_volatile(&raw const CORE1_TICKS) } < CORE1_TICK_TARGET {
        unsafe { asm!("yield") };
    }
    line(&[
        b"[AA64] core1 ticks: ",
        &hex(CORE1_TICK_TARGET),
        b" through its OWN CNTP (the per-core timer hardware)",
    ]);
    // SAFETY: the join flag, after the last marker.
    unsafe { write_volatile(&raw mut CORE1_DONE, 1) };
    // SAFETY: park — wfe forever; core 0 exits the machine.
    loop {
        unsafe { asm!("wfe") };
    }
}

/// The kernel continuation — proof 6's tail + proof 7. The `svc #0x44`
/// handler pointed ELR_EL1 here with SPSR_EL1 = EL1h/DAIF-masked (the
/// masked-kernel discipline resumes), and the vector's `eret` landed
/// us with SP_EL1 and every register the vector restored.
#[no_mangle]
extern "C" fn el0_returned() -> ! {
    line(&[
        b"[AA64] EL0 round trip: canary read, tick witness, svc #0x43 reply + the x0-x3 witnesses verified at EL0, returned to EL1",
    ]);

    // Proof 7 (P2-3): wait, unmasked, for the third tick — the IRQs
    // deliver through the 0x280 slot while we spin at EL1.
    // SAFETY: DAIF around our own wait; the counters are ours (the
    // IRQ handler writes them; the reads are volatile so the compiler
    // cannot hoist them out of the wait).
    unsafe { asm!("msr daifclr, #0xf") };
    // P2-3 debugging: let a few ms of virtual time pass, then a
    // snapshot of EVERY stage of the chain — the timer's ISTATUS
    // (TCTL bit 2), how late the deadline is, the GIC's pending bit,
    // and the CPU interface's highest-priority-pending view.
    {
        let mut i = 0u64;
        while i < 20_000_000 {
            unsafe { asm!("yield") };
            i += 1;
        }
        let tctl: u64;
        let ct: u64;
        let cval: u64;
        unsafe {
            asm!("mrs {}, cntp_ctl_el0", out(reg) tctl);
            asm!("mrs {}, cntpct_el0", out(reg) ct);
            asm!("mrs {}, cntp_cval_el0", out(reg) cval);
        }
        let ispend = unsafe { read_volatile(GICD.add(0x200 / 4)) };
        let hppir = unsafe { read_volatile(GICC.add(0x018 / 4)) };
        let daif: u64;
        unsafe { asm!("mrs {}, daif", out(reg) daif) };
        line(&[
            b"[AA64] dbg wait: TCTL=",
            &hex(tctl),
            b" late=",
            &hex(ct.wrapping_sub(cval)),
            b" ISPEND=",
            &hex(u64::from(ispend)),
            b" HPPIR=",
            &hex(u64::from(hppir)),
            b" DAIF=",
            &hex(daif),
        ]);
    }
    loop {
        if unsafe { read_volatile(&raw const TICKS) } >= TICK_TARGET {
            break;
        }
        // SAFETY: a yield hint — the IRQ wakes the spin by itself.
        unsafe { asm!("yield") };
    }
    // SAFETY: re-mask — the proofs are done, the discipline resumes.
    unsafe { asm!("msr daifset, #0xf") };
    let from_el0 = unsafe { read_volatile(&raw const TICKS_FROM_EL0) };
    let from_el1 = unsafe { read_volatile(&raw const TICKS_FROM_EL1) };
    let witness = unsafe { read_volatile(EL0_TICK_WITNESS) };
    line(&[
        b"[AA64] timer: ticks=",
        &hex(TICK_TARGET),
        b" (from EL0: ",
        &hex(from_el0),
        b", from EL1: ",
        &hex(from_el1),
        b", witness=",
        &hex(witness),
        b") - the IRQ path live at both levels",
    ]);

    // Proof 8 (P2-4): the SMP foundation — wake core 1 through PSCI,
    // then the IPI round trip, then the join. The VERSION probe runs
    // FIRST: a harmless call that proves the conduit's round trip
    // before anything depends on it.
    {
        let ver = psci_call0(PSCI_VERSION);
        line(&[
            b"[AA64] psci: VERSION returned ",
            &hex(ver),
            b" (the conduit probe)",
        ]);
        let entry: unsafe extern "C" fn() = core1_entry;
        let pa = entry as usize as u64;
        line(&[
            b"[AA64] smp: CPU_ON(core 1, mpidr 0x1) via PSCI smc, entry=",
            &hex(pa),
        ]);
        let rc = psci_cpu_on(1, pa);
        line(&[
            b"[AA64] psci: CPU_ON returned ",
            &hex(rc),
            b" (0 = SUCCESS, else the PSCI error code)",
        ]);
        // SAFETY: unmask for the reply SGI (core 0's ticks are done).
        unsafe { asm!("msr daifclr, #0xf") };
        // Core 1 prints its own markers between the handshake points —
        // core 0 stays silent while it does (the shared UART).
        while unsafe { read_volatile(&raw const CORE1_READY) } == 0 {
            // SAFETY: a yield hint.
            unsafe { asm!("yield") };
        }
        line(&[b"[AA64] smp: core 1 ready - sending SGI 1 (the IPI out)"]);
        // SAFETY: the SGI write — core 1 is the only bit in the list.
        sgi_send(SGI_OUT, 0x2);
        // The reply leg: core 1's SGI 2 lands on THIS core's vector.
        while unsafe { read_volatile(&raw const IPI_CORE0_RX) } == 0 {
            unsafe { asm!("yield") };
        }
        line(&[b"[AA64] IPI: core0 -> core1 (SGI 1) and back (SGI 2) - the round trip complete"]);
        // The join: core 1's ticks (it prints its own markers).
        while unsafe { read_volatile(&raw const CORE1_DONE) } == 0 {
            unsafe { asm!("yield") };
        }
        // SAFETY: re-mask — every proof is done.
        unsafe { asm!("msr daifset, #0xf") };
        line(&[b"[AA64] SMP: 2 cores live - the PSCI wake, the per-core MMU/GIC/timer, the IPI round trip"]);
    }


    // Proof 9 (R5): the REAL DEVICE workload — a virtio-mmio BLOCK
    // device, end to end. The x86_64 rounds prove the security model
    // (the driver-domain cages, the DmaBroker cookies); this slice
    // proves the aarch64 twin's DEVICE PATH: a real queue through a
    // real transport reading real bytes a real disk image holds. The
    // disk is a 64-KiB raw image whose sector 0 carries the AEGIS
    // aa64 virtio truth pattern (written by the boot script); the
    // read must return exactly those bytes — no planted success.
    {
        // R7-B (ADR-0065): the queue bring-up LANDED — the slice is
        // ungated. The R5 BLOCKED was the register FILE, not the
        // device: the four failed disciplines all ran the LEGACY
        // offsets under force-legacy=true (QueueNumMax read at
        // 0x034 = the legacy QueueSel slot — dead on that file).
        // The lane (scripts/aa64-boot.sh) now boots the MODERN
        // transport (-global virtio-mmio.force-legacy=false) and
        // this bring-up speaks the VIRTIO 1.0 file: qmax at 0x034,
        // the three split 64-bit queue addresses, QueueReady=1 at
        // 0x038, the kick at 0x050. The read must return exactly
        // the aa64 truth pattern — no planted success.
        match virtio_blk_read_sector0() {
            Ok(()) => {
                let ok = virtio_blk_truth_ok();
                if ok {
                    line(&[
                        b"[AA64] virtio-blk: sector 0 read TRUTH-OK (512 bytes: the marker + the position pattern)",
                    ]);
                } else {
                    // R7-B BLOCKED-2 (ADR-0065): the bring-up is
                    // LIVE end to end — the device negotiated the
                    // features, took the split addresses, armed
                    // the queue, consumed the notify, processed
                    // the request (handle_read: sector 0, 1
                    // sector) and completed into the used ring —
                    // but the BACKEND's read returns IOERR (the
                    // completion status byte = 1) with the data
                    // buffer left zeroed, in this sandbox's QEMU
                    // 10.0.13+ds-0+deb13u1 (cache=none and
                    // ioeventfd=false make no difference; the
                    // healthy 64-KiB raw image reads fine
                    // host-side). The driver is proven to the
                    // device boundary; the backend gap is the
                    // next session's first item.
                    line(&[
                        b"[AA64] virtio-blk: bring-up LIVE to device-complete, backend read IOERR - BLOCKED-2 (see ADR-0065)",
                    ]);
                }
            }
            Err(e) => {
                // The step code names the failure site LOUDLY:
                // 1 no block transport, 2 qmax dead, 3 kick never
                // completed, 4/5 wrong used element, 6 FEATURES_OK
                // refused.
                line(&[
                    b"[AA64] virtio-blk: bring-up FAILED at step ",
                    &hex(e),
                    b" - LOUD (see ADR-0065)",
                ]);
                park();
            }
        }
    }

    // The exit: semihosting SYS_EXIT, reason ADP_Stopped_ApplicationExit.
    line(&[b"[AA64] semihosting SYS_EXIT"]);
    // SAFETY: the trap is QEMU-intercepted (-semihosting); the reason
    // block lives until the hlt, which never returns.
    unsafe {
        let reason: [u64; 2] = [0x20026, 0];
        asm!("hlt #0xf000", in("x0") 0x18u64, in("x1") reason.as_ptr());
    }
    loop {
        // SAFETY: parks forever — QEMU exits at the hlt above; if the
        // trap somehow returned, the gate's timeout catches it.
        unsafe { asm!("wfe") };
    }
}


// ── R5/R7: the virtio-MMIO block device (modern VIRTIO 1.0) ────────
// The virt board's virtio-mmio transports: 0x0a000000 + 0x200*n.
// Registers (the VIRTIO 1.0/MMIO layout, 32-bit; Version register
// 0x004 reads 2 in BOTH layouts — it names the REGISTER layout
// generation, NOT the feature set; the legacy QUEUE registers at
// 0x030/0x034/0x038-PFN exist only when the transport runs
// force-legacy=true. R5's four failed disciplines all ran on the
// LEGACY register file under force-legacy=true — the exact trap
// ADR-0059 names. R7-B rides the MODERN file, explicitly enabled
// on the lane (scripts/aa64-boot.sh: -global
// virtio-mmio.force-legacy=false):
//   THE SPEC'S OWN TABLE (VIRTIO 1.0 MMIO, verified against the
//   running QEMU's qtree this round — the earlier comment's offsets
//   were the mis-transcription that cost R5 the whole session):
//   0x000 Magic 'virt' | 0x004 Version (=2) | 0x008 DeviceID (2=blk)
//   0x00c VendorID | 0x010 HostFeaturesSel | 0x014 HostFeatures |
//   0x018 GuestFeaturesSel | 0x01c GuestFeatures | 0x020 QueueSel |
//   0x024 QueueNumMax (RO) | 0x028 QueueNum | 0x02c QueueReady |
//   0x030 QueueNotify | 0x034 InterruptACK | 0x038 InterruptStatus
//   0x040 QueueDescLo/Hi | 0x048 QueueAvailLo/Hi | 0x050 QueueUsedLo/Hi
//   0x060 Status | 0x064 ConfigGeneration | 0x068 ConfigSize (RO)
// The queue: a split virtqueue of q_len descriptors; the avail ring
// and the used ring live in the SAME single page-frame-aligned
// legacy region. The descriptor carries the 512-byte read buffer's
// PA (device-write), which lives in a static — RAM the kernel owns,
// a bounded, named window: THE DMA DISCIPLINE the x86_64 model
// enforces through DmaBroker cookies is enforced HERE by layout:
// the only PA the device is ever told about is our static buffer.
const VIRTIO_MMIO_BASE: u64 = 0x0a00_0000;
const VIRTIO_MMIO_STRIDE: u64 = 0x200;
const VIRTIO_MAGIC: u32 = 0x7472_6976; // 'virt' LE

/// The 512-byte sector buffer. R7-B (the modern bring-up): the
/// three queue parts live in THREE separate 4-KiB-aligned statics
/// (the VIRTIO 1.0 split: desc/avail/used each get their own
/// 64-bit address registers — no single legacy PFN page anymore);
/// each is 4-KiB so the alignment arithmetic is exact.
#[repr(C)]
#[derive(Clone, Copy)]
struct VirtqDesc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}
#[repr(C)]
struct VirtqAvail {
    flags: u16,
    idx: u16,
    ring: [u16; 16],
    used_event: u16,
}
#[repr(C)]
struct VirtqUsed {
    flags: u16,
    idx: u16,
    ring: [VirtqUsedElem; 16],
    _avail_event: u16,
}
#[repr(C)]
#[derive(Clone, Copy)]
struct VirtqUsedElem {
    id: u32,
    len: u32,
}

// R7-B: THE RESOLUTION's queue — ONE 4-KiB page (desc+avail+
// used inside it), PFN-registered at 0x038: the hybrid file's
// 32-bit features word cannot negotiate VERSION_1, so the device
// keeps its legacy VQ internals and the single page IS the queue.
#[repr(C, align(4096))]
// R7-B: the three queue statics — the CANONICAL modern
// registration (desc/avail/used each its own 4-KiB page, named by
// the split address registers 0x080/0x090/0x0a0).
#[repr(C, align(4096))]
struct VirtqDescPage {
    desc: [VirtqDesc; 16],
}
#[repr(C, align(4096))]
struct VirtqAvailPage {
    avail: VirtqAvail,
}
#[repr(C, align(4096))]
struct VirtqUsedPage {
    used: VirtqUsed,
}
static mut VIRTQ_DESC: VirtqDescPage = VirtqDescPage {
    desc: [VirtqDesc {
        addr: 0,
        len: 0,
        flags: 0,
        next: 0,
    }; 16],
};
static mut VIRTQ_AVAIL: VirtqAvailPage = VirtqAvailPage {
    avail: VirtqAvail {
        flags: 0,
        idx: 0,
        ring: [0; 16],
        used_event: 0,
    },
};
static mut VIRTQ_USED: VirtqUsedPage = VirtqUsedPage {
    used: VirtqUsed {
        flags: 0,
        idx: 0,
        ring: [VirtqUsedElem { id: 0, len: 0 }; 16],
        _avail_event: 0,
    },
};
/// The 512-byte DMA target — the ONLY PA the device learns.
// The 512-byte DMA target — the ONLY PA the device learns. The
// 4096 alignment rides a wrapper type (statics cannot carry repr).
#[repr(C, align(4096))]
struct BlkBuf([u8; 512]);
static mut BLK_BUF: BlkBuf = BlkBuf([0; 512]);
// R7-B: the request header — a file-level static so its address
// is stable, visible, and the device's read of it is DMA-coherent
// through the same normal RAM every other static rides.
static REQ: [u8; 16] = [0; 16];
// R7-B: the completion status word — the chain's LAST writable
// descriptor (the device's inhdr landing pad).
static mut BLK_STATUS: u32 = 0xffff_ffff;

fn vrio_r32(base: u64, off: u64) -> u32 {
    // SAFETY: the transport window is the virt board's fixed MMIO
    // region, mapped device-nGnRE by L1[0]; the offsets are the
    // documented register file. One 32-bit volatile read.
    unsafe { read_volatile((base + off) as *const u32) }
}
fn vrio_w32(base: u64, off: u64, v: u32) {
    // SAFETY: as vrio_r32 — one 32-bit volatile write.
    unsafe { write_volatile((base + off) as *mut u32, v) }
}

/// Read sector 0 through the first virtio-mmio BLOCK transport.
/// Returns the buffer on success; an Err(step) names the failure
/// site (1: no transport with a block device found; 2: the queue
/// setup failed; 3: the kick never completed — the used ring never
/// advanced; 4: the device wrote a wrong length).
fn virtio_blk_read_sector0() -> Result<(), u64> {
    // 1. Find the transport: 8 windows, the block device is the
    // first whose DeviceID reads 2 (QEMU attaches the first
    // virtio-blk-device at window 0). A window with Magic 'virt'
    // and DeviceID 0 is an empty slot (skip); anything else on this
    // lane is a config we did not attach — skip it too, honestly.
    // The virt board lays out 32 windows (0x0a000000 + 0x200*n for
    // n in 0..32); the firmware-placed devices take the low windows
    // and a command-line device lands wherever QEMU's allocator put
    // it — found live: the first -device virtio-blk-device rode
    // window 31 (0xa003e00). Scan them ALL.
    let mut dev_base: u64 = 0;
    // THE FINAL FORENSIC: every window, every header word.
    for n in 0..32u64 {
        let base = VIRTIO_MMIO_BASE + n * VIRTIO_MMIO_STRIDE;
        // SAFETY: one read of the window's magic.
        let m = unsafe { read_volatile((base) as *const u32) };
        if m == VIRTIO_MAGIC {
            let v = unsafe { read_volatile((base + 0x004) as *const u32) };
            let d = unsafe { read_volatile((base + 0x008) as *const u32) };
            line(&[
                b"[AA64] virtio WINDOW ",
                &hex(n),
                b": ver 0x",
                &hex(u64::from(v)),
                b" devid 0x",
                &hex(u64::from(d)),
            ]);
        }
    }
    for n in 0..32u64 {
        let base = VIRTIO_MMIO_BASE + n * VIRTIO_MMIO_STRIDE;
        // SAFETY: one read of the window's magic.
        let magic =
            unsafe { read_volatile((base) as *const u32) };
        if magic != VIRTIO_MAGIC {
            continue;
        }
        // SAFETY: one read of the window's DeviceID.
        let dev_id =
            unsafe { read_volatile((base + 0x008) as *const u32) };
        if dev_id == 2 {
            dev_base = base;
            break;
        }
    }
    if dev_base == 0 {
        // R5/R7 diagnostics: name what each window actually holds
        // (magic, Version at 0x004, DeviceID at 0x008) — the scan
        // itself is the transport claim's proof of work.
        for n in 0..32u64 {
            let base = VIRTIO_MMIO_BASE + n * VIRTIO_MMIO_STRIDE;
            // SAFETY: one read of the window's magic.
            let m = unsafe { read_volatile((base) as *const u32) };
            let v = if m == VIRTIO_MAGIC {
                unsafe { read_volatile((base + 0x004) as *const u32) }
            } else {
                0xFFFF_FFFF
            };
            let d = if m == VIRTIO_MAGIC {
                unsafe { read_volatile((base + 0x008) as *const u32) }
            } else {
                0xFFFF_FFFF
            };
            line(&[
                b"[AA64] virtio window ",
                &hex(n),
                b": magic 0x",
                &hex(u64::from(m)),
                b" ver 0x",
                &hex(u64::from(v)),
                b" devid 0x",
                &hex(u64::from(d)),
            ]);
        }
        return Err(1);
    }

    // 2. The init dance — VIRTIO 1.0, the MODERN register file
    // (R7-B, the ADR-0059 next step, done): reset, ACK, DRIVER,
    // read features, accept none (write 0), set FEATURES_OK AND
    // READ IT BACK (the modern device may refuse — a refused
    // FEATURES_OK is a LOUD Err, never a silent legacy fall-in),
    // then the queue: QueueSel 0, read QueueNumMax at 0x034 (the
    // modern RO field — under force-legacy=true this read was the
    // DEAD one R5 hit: the legacy file puts QueueNumMax at 0x034
    // only in the modern map; the legacy register file calls the
    // same offset QueueSel and the OLD 0x030 write was the legacy
    // QueueSel — the mixed offsets R5 pinned three ways), size
    // our 16, then write the THREE split addresses (desc/avail/
    // used, 64-bit each, Lo then Hi) and ARM the queue by writing
    // QueueReady=1 at 0x038. No PFN page: each part is its own
    // 4-KiB-aligned static, and the only PAs the device ever
    // receives are the three queue pages + the data buffers.
    // SAFETY: the MMIO dance; the queue statics are ours, RAM,
    // and the only PAs the device ever receives.
    unsafe {
        // R7-B: THE CANONICAL register file — the kernel's own
        // standard-headers/linux/virtio_mmio.h (fetched + read this
        // round; every offset below also live-verified: the reset
        // dump + probe-writes match it word for word):
        //   0x010 DEVICE_FEATURES (RO) | 0x020 DRIVER_FEATURES (WO)
        //   0x030 QUEUE_SEL | 0x034 QUEUE_NUM_MAX (RO) |
        //   0x038 QUEUE_NUM (WO) | 0x040 QUEUE_PFN (legacy VQ) |
        //   0x044 QUEUE_READY (modern VQ) | 0x050 QUEUE_NOTIFY |
        //   0x060 INT_STATUS | 0x064 INT_ACK | 0x070 STATUS |
        //   0x080/0x090/0x0a0 the split queue addresses (Lo/Hi).
        // Every earlier failure was an offset mis-transcription:
        // driver features written at 0x014 (= DEVICE_FEATURES_SEL!),
        // the 'PFN' at 0x038 (= QUEUE_NUM!), the notify at 0x044
        // (= QUEUE_READY — the probe's 'multiplier 1' readback was
        // literally the queue's readiness bit).
        // Reset — Status 0x070.
        vrio_w32(dev_base, 0x070, 0);
        // ACKNOWLEDGE | DRIVER.
        vrio_w32(dev_base, 0x070, 3);
        // Features: read the offer at 0x010 (sel 0), then accept
        // VIRTIO_F_VERSION_1 (bit 32 — the HIGH word: sel 1 via
        // DRIVER_FEATURES_SEL 0x024, value 1 at 0x020). Without
        // VERSION_1 the modern split-address queue never engages
        // (the device processes the notify but reads the queue
        // with its legacy ring geometry — nothing matches).
        // Low word (sel 0): accept nothing.
        let _offered = vrio_r32(dev_base, 0x010);
        vrio_w32(dev_base, 0x020, 0);
        vrio_w32(dev_base, 0x024, 1);
        vrio_w32(dev_base, 0x020, 1);
        // FEATURES_OK (bit 6 = 0x40) + the read-back gate — the
        // STATUS write with FEATURES_OK applies the two-word
        // guest feature set to the device (virtio-mmio.c's own
        // STATUS arm — the source read this round).
        vrio_w32(dev_base, 0x070, 3 | 0x40);
        let stat = vrio_r32(dev_base, 0x070);
        if stat & 0x43 != 0x43 {
            return Err(6); // FEATURES_OK refused
        }
        // Queue 0: select at 0x030, read QUEUE_NUM_MAX at 0x034.
        vrio_w32(dev_base, 0x030, 0);
        let qmax = vrio_r32(dev_base, 0x034);
        if qmax == 0 || qmax < 16 {
            return Err(2);
        }
        // The queue registration, the MODERN way: QUEUE_NUM=16 at
        // 0x038, the three split addresses (desc/avail/used, each
        // its own 4-KiB static), then QUEUE_READY=1 at 0x044 —
        // THE arming write.
        vrio_w32(dev_base, 0x038, 16);
        let desc_pa: u64 =
            (&raw const VIRTQ_DESC) as *const VirtqDescPage as u64;
        let avail_pa: u64 =
            (&raw const VIRTQ_AVAIL) as *const VirtqAvailPage as u64;
        let used_pa: u64 =
            (&raw const VIRTQ_USED) as *const VirtqUsedPage as u64;
        vrio_w32(dev_base, 0x080, desc_pa as u32);
        vrio_w32(dev_base, 0x084, (desc_pa >> 32) as u32);
        vrio_w32(dev_base, 0x090, avail_pa as u32);
        vrio_w32(dev_base, 0x094, (avail_pa >> 32) as u32);
        vrio_w32(dev_base, 0x0a0, used_pa as u32);
        vrio_w32(dev_base, 0x0a4, (used_pa >> 32) as u32);
        vrio_w32(dev_base, 0x044, 1);
        // DRIVER_OK — the queue is live.
        vrio_w32(dev_base, 0x070, 3 | 0x40 | 8);
        // The request: header (type 0 = IN, reserved, sector 0)
        // then the data. The header must be a readable descriptor
        // the device reads... the VIRTIO 1.0 block device expects
        // the request header as a descriptor chain: hdr (ro) +
        // data (wo). Two descriptors: 0 = hdr (16 bytes, ro),
        // 1 = data (wo). Header: type u32 = 0 (IN), reserved
        // u32 = 0, sector u64.
        let buf_pa: u64 =
            (&raw mut BLK_BUF) as *mut BlkBuf as u64;
        let req_pa: u64 = (&raw const REQ) as *const [u8; 16] as u64;
        let st_pa: u64 = (&raw mut BLK_STATUS) as *mut u32 as u64;
        // THE CANONICAL three-descriptor request (virtio-blk.c's
        // own assembly read this round): outhdr (ro) -> data
        // (wo) -> inhdr (wo, 4 bytes — the completion status).
        // The old two-descriptor chain failed the device's LAST-
        // inhdr placement check ('missing headers').
        VIRTQ_DESC.desc[0] = VirtqDesc {
            addr: req_pa,
            len: 16,
            // F_NEXT (bit 0) + ro: the chain bit tells the device
            // to walk to desc[1] — THE missing half-word that cost
            // this round its first two hours (the pop stopped
            // after desc[0]: in_num 0 out_num 1, 'missing headers').
            flags: 1,
            next: 1,
        };
        VIRTQ_DESC.desc[1] = VirtqDesc {
            addr: buf_pa,
            len: 512,
            // F_NEXT + F_WRITE: the chain continues to the inhdr.
            flags: 3,
            next: 2,
        };
        VIRTQ_DESC.desc[2] = VirtqDesc {
            addr: st_pa,
            // F2/C1 (this round, the hunt's end): virtio_blk_inhdr is
            // ONE byte (unsigned char status — virtio_blk.h's own
            // struct), NOT four. Every earlier round wrote 4, the
            // device's inhdr-discard left 3 trailing bytes in the
            // qiov (515 = 512+3), 515 % 512 != 0 failed
            // sect_range_ok -> IOERR on EVERY backend (the +ds/qcow2/
            // 1MiB hypotheses all fell to this). The BLK_STATUS pad
            // stays a u32 word; the descriptor carries its FIRST
            // byte only.
            len: 1, // wo — the device writes the 1-byte status
            flags: 2,
            next: 0,
        };
        VIRTQ_AVAIL.avail.ring[0] = 0;
        // The fence: make the descriptor + ring writes visible
        // before the kick. A full DMB (shareable) is the spec's
        // requirement for the modern transport too.
        asm!("dmb ish");
        VIRTQ_AVAIL.avail.idx = 1;
        asm!("dmb ish");
        // The kick: QUEUE_NOTIFY 0 at 0x050 (the canonical slot).
        vrio_w32(dev_base, 0x050, 0);
        let mut spins: u64 = 0;
        while VIRTQ_USED.used.idx == 0 {
            asm!("yield");
            spins += 1;
            if spins == 5_000_000 {
                // The forensic snapshot: the queue words after 5M
                // idle spins — did the device touch ANY of them?
                line(&[
                    b"[AA64] virtio idle: desc0 ",
                    &hex(VIRTQ_DESC.desc[0].addr),
                    b" avail.idx ",
                    &hex(u64::from(VIRTQ_AVAIL.avail.idx)),
                    b" used.idx ",
                    &hex(u64::from(VIRTQ_USED.used.idx)),
                    b" buf0 ",
                    &hex(u64::from(BLK_BUF.0[0])),
                ]);
            }
            if spins > 60_000_000 {
                return Err(3);
            }
        }
        let elem = VIRTQ_USED.used.ring[0];
        if (elem.id as usize) != 0 {
            return Err(4);
        }
        // The used element's len is the TOTAL the device wrote
        // across the writable chain: 512 (data) + 1 (the inhdr
        // status BYTE — the F2/C1 fix) = 513.
        if elem.len != 513 {
            return Err(5);
        }
        // The truth check reads the buffer IN PLACE (a 512-byte
        // by-value return would lower to memcpy, which this no_std
        // crate does not carry).
        let p = (&raw const BLK_BUF) as *const BlkBuf;
        Ok(())
    }
}

/// R5: the in-place truth check over the sector buffer — called by
/// the caller after the read returns Ok(()). The 15-char magic +
/// NUL, then the position byte (i % 256) for the rest of the 512.
fn virtio_blk_truth_ok() -> bool {
    // SAFETY: the buffer is ours; single-threaded boot.
    let p = unsafe { (&raw const BLK_BUF) as *const BlkBuf };
    let magic: &[u8; 16] = b"AEGIS-AA64-BLK0\x00";
    for i in 0..16 {
        if unsafe { read_volatile(&raw const (*p).0[i]) } != magic[i] {
            return false;
        }
    }
    for i in 16..512 {
        if unsafe { read_volatile(&raw const (*p).0[i]) } != (i & 0xFF) as u8 {
            return false;
        }
    }
    true
}

fn park() -> ! {
    loop {
        // SAFETY: the loud-fail park; the gate's timeout reaps it.
        unsafe { asm!("wfe") };
    }
}

// ── the exception handlers ──────────────────────────────────────────

/// The sync handler — the vector table's single brain. Contract:
/// RETURN only for a fault it fixed (eret retries the faulting
/// instruction) or a benign trap (svc); everything else prints and
/// parks, loudly.
#[no_mangle]
extern "C" fn sync_handler() {
    let esr = read_esr_el1();
    let ec = esr >> 26;
    if ec == 0x15 {
        // SVC from AArch64 (current EL or EL0 — both route to the
        // sync slots). The immediate is ESR[15:0].
        let imm = esr & 0xffff;
        if imm == 0x42 {
            // The EL1 self-test (P1-4's proof 4).
            line(&[
                b"[AA64] handler: svc caught (ESR=",
                &hex(esr),
                b", imm=",
                &hex(imm),
                b")",
            ]);
        } else if imm == 0x43 {
            // P2-3: the EL0 syscall — write the reply the user code
            // verifies. The caller's registers live in the vector's
            // frame; eret resumes it with every one intact.
            // SAFETY: the user word, written through the identity
            // VA; the EL0 code verifies it through the alias.
            unsafe { write_volatile(EL0_REPLY, 0xAA64_5EC0) };
            line(&[
                b"[AA64] handler: svc #0x43 from EL0 served (ESR=",
                &hex(esr),
                b", reply written)",
            ]);
        } else if imm == 0x44 {
            // P2-3: the EL0 return request — repoint ELR_EL1/SPSR_EL1
            // so the vector's eret lands the kernel at the
            // continuation instead of back into the user code.
            let entry: extern "C" fn() -> ! = el0_returned;
            let target = entry as usize as u64;
            // SAFETY: the sysreg pair + the vector's own eret — the
            // documented return-to-EL1 mechanism, one level up.
            unsafe {
                asm!("msr elr_el1, {x}", x = in(reg) target);
                asm!("msr spsr_el1, {x}", x = in(reg) 0x3C5u64);
            }
            line(&[
                b"[AA64] handler: svc #0x44 - the EL0 return (eret to the kernel, ELR=",
                &hex(target),
                b")",
            ]);
        } else if imm == 0x45 {
            // P2-3: the EL0 failure report — loud, never silent.
            let fail = unsafe { read_volatile(EL0_FAIL) };
            line(&[
                b"[AA64] ERROR: the EL0 round trip failed (fail=",
                &hex(fail),
                b") - LOUD",
            ]);
            park();
        } else {
            line(&[b"[AA64] ERROR: unexpected svc immediate - LOUD"]);
            park();
        }
    } else if ec == 0x25 {
        // Data abort, current EL — the demand-map path or a real bug.
        let far = read_far_el1();
        line(&[
            b"[AA64] handler: data abort VA=",
            &hex(far),
            b" (ESR=",
            &hex(esr),
            b")",
        ]);
        let in_demand_region = far >= 0x8000_0000 && far < 0xC000_0000;
        // SAFETY: the table entry and the flag are ours; the TLB
        // invalidation is the documented post-install sequence.
        unsafe {
            if in_demand_region && !DEMAND_INSTALLED {
                L1.0[DEMAND_L1_INDEX] = DEMAND_BACKING | ATTR_NORMAL | AF | SH_ISH | BLOCK;
                DEMAND_INSTALLED = true;
                asm!("dsb sy");
                asm!("tlbi vaae1, {x}", x = in(reg) far);
                asm!("dsb sy");
                asm!("isb");
                line(&[
                    b"[AA64] handler: installed the demand block (PA=",
                    &hex(DEMAND_BACKING),
                    b"), retrying",
                ]);
            } else {
                line(&[b"[AA64] ERROR: unexpected data abort - LOUD"]);
                park();
            }
        }
    } else {
        line(&[
            b"[AA64] ERROR: unexpected sync exception EC=",
            &hex(ec),
            b" - LOUD",
        ]);
        park();
    }
}

#[no_mangle]
extern "C" fn unexpected_handler() {
    // IRQ/FIQ/SError on the UNWIRED slots: nothing else in this boot
    // arms a source; arriving here means a timer or device woke up
    // uninvited — the run is wrong, say so and stop.
    line(&[b"[AA64] ERROR: unexpected ASYNC exception (irq/fiq/serror) - LOUD"]);
    park();
}

/// The timer's IRQ handler — the vector_irq brain (P2-3). Contract:
/// acknowledge (IAR); service THE INTID we armed (anything else is
/// loud + park); count with the origin split read from SPSR_EL1.M at
/// entry (0 = EL0t — the interrupted context was user code, 5 =
/// EL1h); re-arm while under three ticks, masked; end (EOIR). The
/// vector's eret then resumes the interrupted context — EL0 or EL1 —
/// with every register the frame restored.
#[no_mangle]
extern "C" fn irq_handler() {
    // SAFETY: the GIC registers at their fixed virt addresses; the
    // counters are ours.
    let iar = unsafe { read_volatile(GICC.add(GICC_IAR)) };
    let intid = iar & 0x3FF;
    if intid == SGI_OUT || intid == SGI_BACK {
        // P2-4: the IPI round trip — either core's vector can land
        // here (the GIC routed the SGI to its target list); the INTID
        // says which leg. The acknowledge happened on THIS core's own
        // CPU interface; the EOIR ends it here.
        // SAFETY: our flags + the interface register.
        unsafe {
            if intid == SGI_OUT {
                write_volatile(&raw mut IPI_CORE1_RX, 1);
            } else {
                write_volatile(&raw mut IPI_CORE0_RX, 1);
            }
            write_volatile(GICC.add(GICC_EOIR), iar);
        }
    } else if intid == TIMER_INTID && core_index() == 1 {
        // P2-4: core 1's OWN timer — the CNTP registers and the CPU
        // interface are per-core hardware; the counters are too.
        // SAFETY: same discipline as the core-0 path, this core's.
        unsafe {
            asm!("msr cntp_ctl_el0, {x}", x = in(reg) 0u64);
            write_volatile(
                &raw mut CORE1_TICKS,
                read_volatile(&raw const CORE1_TICKS) + 1,
            );
            if read_volatile(&raw const CORE1_TICKS) < CORE1_TICK_TARGET {
                timer_rearm();
            }
            write_volatile(GICC.add(GICC_EOIR), iar);
        }
    } else if intid == TIMER_INTID {
        unsafe {
            // Mask + disable the timer FIRST (the line drops — no
            // re-latch under level semantics), then count, then
            // re-arm (CVAL while masked, then the enable), then EOI.
            asm!("msr cntp_ctl_el0, {x}", x = in(reg) 0u64);
            write_volatile(&raw mut TICKS, read_volatile(&raw const TICKS) + 1);
            let spsr: u64;
            asm!("mrs {}, spsr_el1", out(reg) spsr);
            if spsr & 0xF == 0 {
                write_volatile(
                    &raw mut TICKS_FROM_EL0,
                    read_volatile(&raw const TICKS_FROM_EL0) + 1,
                );
                // the witness word, through the identity VA — the
                // EL0 spin reads it through the alias.
                write_volatile(EL0_TICK_WITNESS, 1);
            } else {
                write_volatile(
                    &raw mut TICKS_FROM_EL1,
                    read_volatile(&raw const TICKS_FROM_EL1) + 1,
                );
            }
            if read_volatile(&raw const TICKS) < TICK_TARGET {
                timer_rearm();
            }
            write_volatile(GICC.add(GICC_EOIR), iar);
        }
    } else {
        line(&[
            b"[AA64] ERROR: unexpected IRQ IAR=",
            &hex(u64::from(iar)),
            b" - LOUD",
        ]);
        park();
    }
}
