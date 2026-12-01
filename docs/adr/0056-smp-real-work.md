# ADR-0056: R2 — SMP beyond AP-up: the AP's lock-free work queue and the real-work proof

- Status: Accepted (R2-1 / R2-2 / R2-3, residuals named for R2-4)
- Lane: `--verify-smp` (budget 600 s — two live CPUs under TCG; the
  60 s default died mid-E1) — greps: the AP-up marker plus the two
  NEW proof lines (`items=4 done=4 frames_zeroed=yes`, the
  checksum-agreement line). Workspace 1020/0.

## Context

The AP-up round (ADR-0044) ended with the AP parked in a pause
loop — alive, proven, idle. R2's ask: make the second CPU DO
something real, provably, without weakening a single invariant.

## The constraint found by study (before any crash)

**IST6 is one static kernel stack, not per-CPU.** Every interrupt
gate for vectors 32..=112 switches to the same `IST6` array
(`arch/ist_policy`); the IDT is a single global `.bss` table. An AP
that unmasks interrupts would nest its timer/device frames on the
BSP's in-flight IST6 frames — cross-CPU stack corruption, silent.
Everything else in this round (per-CPU IST6, AP timer ticks, IPI
handling) is therefore behind that prerequisite, not behind
willingness.

## Decision

1. **The AP work queue (R2-1/R2-2)** — a bounded SPSC ring of
   `ApWorkItem { arg, kind }`, index-published: data slots carry
   the work; `head`/`tail` are `AtomicU64`. The BSP is the sole
   producer (`try_push`, release), the AP the sole consumer
   (`try_pop`, acquire) — the SPSC shape means each index has one
   writer, so release/acquire pairs are the whole protocol: no
   lock, no shared mutable kernel structure, no kernel-owned state
   touched unsynchronized. The AP keeps **IF=0 forever this slice**
   (the IST6 constraint): its wake channel is the queue's tail
   index, not a timer and not an IPI.

2. **The AP's loop** — `aps_entry` now: alive-mark → poll-pop-run,
   `pause_once()` on empty. Real hardware would move to mwait on
   the tail's cache line; under TCG the pause keeps the vCPU
   cooperative (the frozen-lane lesson from the AP-up round).

3. **The work itself (R2-3)** — `KIND_SCRUB`: scrub a freed pool
   frame (512 qwords of zeros through the direct map — the AP's own
   PML4 copy covers the window), folding the pre-scrub content into
   a running checksum. Frame scrubbing is the pool's own real
   discipline (`memops::scrub_frame`), previously done inline on
   the BSP — this is deferrable work the kernel already has.

4. **The proof, three-way** (`smp_step`'s tail): the BSP fills
   frames 3..6 of the AP's pool set with a KNOWN pattern and its
   OWN expected fold; queues four scrubs; bounded-waits the drain;
   then reads back: (a) `done == pushed`, (b) the frames read ZERO
   through the direct map, (c) the AP's checksum == the BSP's own
   fold of the same bytes. The equality of (c) is the CPU-identity
   proof: the fold ran on the OTHER silicon (the BSP never folded
   its copy into that counter). The final marker names it.

## Found live (this round's own yield)

- **The first draft targeted frames 0..6** — but 0..2 are the AP's
  OWN live trampoline page tables and 7 its stack: scrubbing the
  PML4 the AP stands on kills it. Caught by review before boot;
  the work targets are 3..7.
- **The lane budget**: the AP doing real work makes TCG share
  emulation between two live CPUs; the whole proof walk slowed
  past the 60 s default (died mid-E1). The lane now carries 600 s
  — the same treatment q35/ir/persist earned before it. (And the
  budget override must sit in the per-lane block NEXT to the
  others — a `QEMU_TIMEOUT=600` inside the case arm is stomped by
  the later global default; found live on the second run.)

## Verification

`--verify-smp`: **BOOT VERIFY: PASS** (66 s) — all lane greps
including the two new proof lines; the checksum agreement printed
its two equal hex values in the log. `--verify`: **PASS** (54 s —
no MADT on the base pc machine, the step no-ops). Workspace
**1020/0**, fmt clean.

## Residuals (named, honest)

- **Per-CPU IST6** — the prerequisite for ANY interrupt on the AP:
  per-CPU IST arrays in the TSS (per-CPU TSS + GDT entries), then
  the AP may unmask IF and take ticks. Until then the AP runs
  IF=0, polled work only.
- **AP timer + preemption participation** — after per-CPU IST6:
  the AP arms its own LAPIC timer, joins the scheduler's run queue
  (or takes a work-stealing share), and the CPL0-tick classifier's
  window shapes get an AP-side audit.
- **TLB/IPI story** — the AP shares the BSP's page-table edits
  without shootdown (safe this slice: the kernel edits only
  kernel-window tables before the AP's PML4 copies are made;
  domain teardown during AP work is not yet concurrent). A
  TLB-shootdown IPI lane needs the IPI path + per-CPU IST6 first.
  All three are one dependency chain, named here as the order.
