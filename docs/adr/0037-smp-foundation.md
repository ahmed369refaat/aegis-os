# 0037 — the SMP foundation: PSCI CPU_ON, the per-core state, the IPI round trip

- **Status**: Accepted (P2-4)
- **Date**: 2026-11-29
- **Follows**: the P1-4 SECOND BOOT, ADR-0036 (the aarch64 timer/GIC
  depth), ADR-0034 (the entry-seam tick discipline)

## Context

The P2-4 ledger row said "uniprocessor only" — and the aarch64 second
boot, now carrying seven proofs (ADR-0036), had exactly the machinery
a secondary core needs: the timer, the GIC, the vector table, the
per-core exception discipline. What it lacked was the wake, the
per-core state, and the inter-core channel.

## Decision

**Proof 8 joined the second boot (the same image, the same
`aa64-boot` gate, now `-smp 2`).** The shape:

1. **The wake.** Core 0 calls PSCI `CPU_ON` (function ID 0x84000003,
   the SMC conduit — see the findings) with core 1's MPIDR (0x1), the
   trampoline's physical entry, and a context argument the secondary
   echoes. The **trampoline** (`core1_entry`) mirrors the boot stub:
   the EL2→EL1 drop (the same HCR/SPSR/ELR sequence — PSCI enters
   core 1 at the board's boot EL, EL2 here), then `spsel #1`, **its
   own 32-KiB stack** (a shared stack is a data race by construction),
   its own VBAR_EL1, and into the Rust `core1_init`. No .bss zeroing
   — the tables and statics are core 0's work by then.
2. **The per-core state.** `core1_init` runs with the MMU off
   (identity) and calls `mmu_on()` — the SHARED tables on THIS
   core's own MAIR/TCR/TTBR0/SCTLR — then brings up THIS core's
   banked GIC state: the SGI/PPI enables and group map in its own
   ISENABLER0/IGROUPR0 banks (core 0's writes touched core 0's banks
   only), its own CPU interface (PMR + the EnableGrp1/AckCtl gates of
   ADR-0036, at its own reset), and **its own CNTP** — the physical
   timer is per-core hardware. Two ticks land on it.
3. **The inter-core channel.** The IPI round trip through GICD_SGIR:
   core 0 writes SGI 1 with core 1 in the target list → core 1's IRQ
   vector → its own IAR/EOIR → it replies with SGI 2 to core 0's
   list → core 0's vector. The shared `irq_handler` branches on the
   INTID (1/2 = the IPI legs, 30 = the per-core timer split by
   MPIDR) — one brain, two cores, each acknowledging on its own
   interface.
4. **The console discipline.** Every marker goes through an
   LDXR/STXR test-and-set spin lock (`UART_LOCK`): the whole line —
   bytes and newline — is indivisible across the two cores. The
   handshake (READY/DONE flags set after the markers) sequences WHO
   prints WHEN; the lock sequences the BYTES.
5. **The join.** Core 0 waits for `CORE1_DONE`, prints the composite
   marker, and exits the machine via semihosting; core 1 parks in
   `wfe` — it does not return to the parked state, a real
   scheduler's job.

```
[AA64] psci: VERSION returned 0x0000000000010001 (the conduit probe)
[AA64] psci: CPU_ON returned 0x0000000000000000 (0 = SUCCESS...)
[AA64] core1: alive at EL1, MMU on (the shared tables), its own stack + VBAR, its GIC bank up, its CNTP armed
[AA64] core1: SGI 1 received (its own vector, its own IAR) - replying with SGI 2
[AA64] IPI: core0 -> core1 (SGI 1) and back (SGI 2) - the round trip complete
[AA64] core1 ticks: 0x0000000000000002 through its OWN CNTP (the per-core timer hardware)
[AA64] SMP: 2 cores live - the PSCI wake, the per-core MMU/GIC/timer, the IPI round trip
```

## The three live findings of the round (every one caught by the
boot's own markers, QEMU's `-d int`/`in_asm` traces, or the exit code)

1. **The PSCI conduit.** An `hvc #0` from EL1 with `virtualization=on`
   belongs to the GUEST's own EL2 vectors — the empty boot ROM here:
   the trap landed at 0x200, the ROM decoded as `udf`, and the core
   spun in an exception/udf loop at EL2 (the exact P1-4 "PSCI
   dead-ends" signature, finally reproduced and explained). QEMU's
   machvirt routes PSCI through **SMC** when the guest owns EL2
   (`else if (vms->virt) SMC`); the SMC is consumed by QEMU's PSCI
   emulation ("handled as PSCI call" in the trace) and returns.
2. **The function ID.** The first cut used 0x84000008 — which is
   **PSCI SYSTEM_OFF**: QEMU exited cleanly (rc=0, no exit marker, no
   error output) at the "CPU_ON" call. The machine powered itself off
   mid-proof; a silent clean exit in a gate that expects a hang to
   fail LOUDLY is its own small lesson. CPU_ON is 0x84000003.
3. **The shared console.** Without a lock, core 0's "CPU_ON returned"
   marker and core 1's "alive" marker printed ON TOP of each other —
   two cores, one UART, a byte-wise interleave that garbled both lines
   (`[AA[AA6_4] core1: alive aOt EL1, MMU on (thNe shared...`). The
   LDXR/STXR lock (with `dmb ish` acquire/release and a `yield` on
   the contended path) makes each line atomic. One assembler detail
   found live: STXR's status operand must be the **W form** of the
   register — a templated operand could not name it; the fix is a
   single asm block with explicit register views (`stxr w1, x3,
   [x0]`).

## What is NOT claimed

No scheduler, no idle management (core 1 parks in `wfe`, it does not
power off), no CPU_OFF, no per-core EL0 (only core 0 runs the user
round trip), no x86 AP/SIPI bring-up (the x86 tree stays uniprocessor
— explicitly NOT STARTED, the P2 ledger says so), two cores only (the
wake is per-core, not a loop over a topology), and the SGIR target
list is hardcoded to the one secondary. The PSCI 0.2 IDs are used
(QEMU answers VERSION with 0x00010001 — PSCI 1.1 — but the 0.2 CPU_ON
encoding is what this boot speaks).

## Proof

`scripts/aa64-boot.sh` (the `aa64-boot` gate): seven prior greps +
the P2-4 set (the VERSION probe, the CPU_ON SUCCESS literal, the
core-1 alive/receive/ticks markers, the IPI round trip, the composite
SMP line) + the semihosting exit. The gate runs `-smp 2`. Re-verified
three consecutive runs: 5 PASS lines each; the `aa64-smoke` gate
unchanged and green.
