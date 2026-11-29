# 0036 — aarch64 depth past boot: the EL0 round trip + the timer through the GIC

- **Status**: Accepted (P2-3)
- **Date**: 2026-11-29
- **Follows**: the P1-4 SECOND BOOT (checklist row 119), ADR-0017
  (the ring-3 discipline), ADR-0034 (the syscall-entry tick seam)

## Context

P1-4 left the aarch64 second boot with five proofs, all at EL1: the
EL2→EL1 drop, the MMU, translation, `svc #0x42`, the demand map. The
P2-3 ledger row asked for depth past that: the aarch64 twins of what
P0/P1/P2 already prove on x86 — a user level that round-trips a
syscall with its state intact, and a timer tick that arrives while
that user level runs.

## Decision

Two proofs were added to `examples/aarch64-boot` (the same image, the
same gate — now seven proofs):

1. **The EL0 round trip (proof 6, the ring-3 twin).** The RAM block
   stays EL1-only (AP=0b00, the pristine P1-4 descriptor); a **USER
   ALIAS** joins it: `L1[3]` maps [0xC0000000, 0x100000000) at PA
   0x40000000 — the SAME RAM, a 2-GiB VA shift — with AP[1]=1,
   UXN=0, PXN=1. The `el0_code` blob and its four words are LINKED in
   the alias (`.text_el0` at 0xC0001000, `.el0data` at 0xC0002000,
   LMAs 0x40001000/0x40002000 — the offsets within the 1-GiB blocks
   match, so the alias maps them to exactly where the loader put
   them). The kernel erets into EL0t with DAIF CLEAR; the user code
   verifies the planted canary, holds **x0-x3 witnesses** across
   `svc #0x43` (they survive ONLY via the vector's stp/ldp — the C
   ABI preserves x19-x28, not the scratch set), spins a bounded while
   for a tick serviced FROM EL0, verifies the reply, and `svc #0x44`:
   the handler repoints ELR_EL1/SPSR_EL1 so the vector's `eret` lands
   the kernel at `el0_returned` (EL1h, the masked discipline resumes).
   The kernel writes the canary/reply through the identity VA, the
   user reads them through the alias — **the dual-mapping split, the
   aarch64 twin of the x86 kernel/user page split.**
2. **The timer through the GIC (proof 7, the tick twin).** The CNTP
   physical timer (PPI 30, INTID 30) armed for a 1-ms deadline; the
   GICv2 brought up in the order that leaves no latched line:
   IGROUPR → GICD_CTLR (both groups) → GICC_PMR → GICC_CTLR →
   ISENABLER → the deadline → the unmask. Three ticks, each
   IAR-acknowledged and EOIR-ended, the origin split read from
   SPSR_EL1.M at entry (0 = EL0t — the interrupted context was user
   code): `[AA64] timer: ticks=0x3 (from EL0: …, from EL1: …,
   witness=0x1) — the IRQ path live at both levels`. The IRQ vector
   slots 0x280 (current-EL SPx) and 0x480 (lower-EL AArch64) both
   route to `vector_irq` — the same frame discipline as the sync
   entry; the FIQ slots route there too (a group-0 signal lands as
   FIQ at NS-EL1 — the safety net).

## The five live findings (every one named by the boot's own
diagnostics — progress codes, the report block, the read-back line
`[AA64] dbg gic: …`, QEMU's `-d int`)

1. **The SP bank.** Exception entry FROM EL0 switches the SP bank to
   SP_EL1; the boot ran EL1 on SP_EL0 (SPSel at its reset 0), every
   same-EL exception worked coincidentally, and the EL0 syscall's
   vector push wrote to the never-set SP_EL1 — a store into the ECAM
   hole at 0x3F000000, then an abort-on-abort loop (`ESR 0x9600004d`,
   the same instruction faulting forever). Fix: `msr spsel, #1` — EL1
   runs on SP_EL1 for good; every exception lands on the one
   initialized bank.
2. **The AP encoding.** Bits [7:6] are {AP[2] = read-only for BOTH
   levels, AP[1] = EL0-accessible}. `0b11` broke the kernel's own
   stack writes (permission faults, a walk down the stack); `0b01`
   broke the kernel's instruction FETCHES (EL1 does not execute
   user-accessible blocks — `EC 0x21/DFSC 0x0D`). The alias design
   follows: the kernel block pristine, the user block separate.
3. **The linker, three ways.** (a) The assembler's section state
   persists across `global_asm!` fragments — the vector table rode
   into `.el0data` until every block got its own explicit
   `.section`. (b) The `*(.text .text.*)` glob swallowed `.text.el0`
   into the kernel region (el0_code linked at 0x40080088 — the eret
   "worked", the user's first read took a level-1 permission fault);
   the section is `.text_el0` now, which only the alias rule matches.
   (c) Placing the alias rules FIRST made lld propagate their negative
   LMA delta into the kernel's segment (p_paddr 0xffffffffc0080000 —
   QEMU loaded nothing, the boot died in the boot ROM's `udf`); the
   rules go LAST, and `__stack_top` is defined BEFORE them (the
   counter jump must not move the stack into the alias — sp
   0xC000A000, every kernel stack write an abort).
4. **The GIC register offsets scale.** `*mut u32`'s `.add()` scales
   by the pointee: the first cut used the BYTE offsets verbatim and
   every register landed at 4x its address — the PMR write went to
   the EOIR slot and the read-back said 0 while 0xFF was written. The
   one-line read-back caught it; the offsets are `byte / 4` now.
5. **GICC_CTLR's two gates.** Bit 1 (EnableGrp1) is the SIGNALING
   gate — the GIC had the interrupt pending and enabled, PMR passed,
   the CPU unmasked, and nothing moved until that bit was set. Bit 2
   (AckCtl) is the acknowledge gate — QEMU answers this CPU's IAR
   from the "secure" view, and a Group 1 interrupt is acknowledged
   from that view only with AckCtl set (else IAR = 1022 and the
   handler sees a token, not an INTID). The INTID also had to move
   into Group 1 (IGROUPR): a Group 0 PPI is hidden from the
   non-secure view entirely.

## What is NOT claimed

No preemption (three ticks, not a scheduler — the x86 preemptor is
the real proof); no EL0 exception-frame depth beyond the syscall and
the one IRQ (the demand map stays EL1); no aarch64 userland binary
format (the `el0_code` is a hand-written blob, not an ELF loader);
the FIQ safety net is wired but not separately proven. The x86 tree
is untouched by this ADR — the aarch64 example builds with rustc's
bundled LLVM, off the x86 critical path.

## Proof

`scripts/aa64-boot.sh` (the `aa64-boot` gate): seven greps + the
from-EL0 parse (the gate FAILS if no tick was serviced from EL0) +
the semihosting exit required. Output, latest run:

```
[AA64] EL0 round trip: canary read, tick witness, svc #0x43 reply + the x0-x3 witnesses verified at EL0, returned to EL1
[AA64] timer: ticks=0x0000000000000003 (from EL0: 0x2, from EL1: 0x1, witness=0x1) - the IRQ path live at both levels
[AA64] semihosting SYS_EXIT
AA64 BOOT: PASS — P2-3: the EL0 round trip (canary + x0-x3 witnesses + svc #0x43/#0x44)
AA64 BOOT: PASS — P2-3: the timer through the GICv2 at both levels (from EL0: 0x2)
```
