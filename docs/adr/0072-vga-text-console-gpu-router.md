# 0072 — the ring-0 text console (the M1 legacy plane) + the GPU/CPU work router

- **Status**: Proposed (carried into this tree from the adr-0013-vga-gpu-router branch)
- **Date**: 2026-12-03
- **Complements**: ADR-0041 (virtio-gpu as the ring-3 driver domain — the device
  half), `drvstack/console.rs` (the VBE double-buffered product plane — the
  graphical half)

## Context

The tree had two screens by now: ADR-0041's virtio-gpu driver domain (the
device, ring 3, proof-laned) and the `drvstack/console.rs` VBE text plane
(the product session's mirror, armed only on the product boot). What no lane
or product path had is the ONE thing a legacy machine always has: the VGA
text-mode grid at PA 0xB8000 — 80×25 cells, two bytes each, no VBE mode set,
no PCI enumeration, no driver domain. It is the console that works on every
machine the stub can boot, before anything else exists, and the kernel's
own boot log had no screen at all (serial only, `-display none` in every
lane).

The second gap is a policy: which engine runs which work. ADR-0041 puts the
GPU behind a driver domain but says nothing about WHO gets to submit to it.
A workload declaring "I am GPU-shaped" would be an attacker's free pass to
the accelerator queue (submit-classification attacks on GPU command queues
are exactly this).

## Decision

1. **`kernel-x86_64/src/vga.rs` — the ring-0 text console.** The grid
   engine (bounds, newline/tab handling, scroll, attributes) is a PURE
   `Console` structure host-tested standalone; the screen instance (the
   `console` module) holds the state in one `AtomicU16` per cell (a cell —
   character + attribute — is never torn) behind a one-writer `AtomicBool`
   ticket that keeps multi-cell operations (scroll, clear) coherent as
   units. Device writes are exactly 2-byte MMIO transactions through the
   existing `memops::write_u16` (ADR of the exact-width MMIO discipline —
   no new primitive was needed) and the 6845 CRT cursor pair via `hw::outb`.
   **Zero `unsafe` in the module** (outside the allowlist; the same
   discipline `drvstack/console.rs` uses). Bounds before every cell write:
   an out-of-range index is refused, never wrapped — a runaway cursor
   cannot write past the framebuffer. No ring-3 surface: not a syscall,
   not a capability, not shared memory. The kernel's `out` closure in
   kmain mirrors EVERY boot-log line to it, so the whole verify/product
   boot is visible on the machine's own display (the `SCREEN=1` boot.sh
   mode keeps CI headless).

2. **`src/gpu_sched.rs` — the GPU/CPU work router (policy core).**
   Placement decided from OBSERVED BEHAVIOR per window: repetition %
   (byte-identical submissions / total) and complexity % (divergent
   control-flow events / total). A window is GPU-shaped iff repetition ≥
   70 AND complexity < 40 — long steady streams of the same work. Complex
   or irregular (either ratio failing) is CPU-shaped, where branch
   speculation is the actual accelerator. Anti-flap: the placement flips
   only after 2 consecutive disagreeing windows (hysteresis); one spiky
   window never moves a domain. Supervisor override is immediate and
   resets the streak. Fail-closed defaults: unknown work starts and stays
   on the CPU; an empty window is CPU-shaped; unknown domain ids are
   `Err`, never panics. u128 intermediates (u64::MAX counters cannot
   wrap); the table is bounded (`MAX_ROUTED`); integer-only math.
   A domain cannot vote itself onto the GPU — it can only behave in a
   way the score recognizes, and every input is capped and saturating.

3. **The live proof.** kmain runs a stand-in segment on the verify lane:
   a repetitive-stream domain (4,096 identical ops, no branches)
   migrates to the GPU after the hysteresis; a complex-irregular domain
   (fresh branches only) stays on the CPU through the same window count;
   a supervisor override is forced and reverted. The markers
   (`[GSR ] window 2: long-repetitive stream -> GPU, complex irregular -> CPU`,
   `[GSR ] work router live: gpu-placed=1 cpu-placed=1`) are asserted by
   `boot.sh --verify` next to the `[VGA ]` console marker.

## What this is NOT

Not a replacement for ADR-0041's driver domain (this console touches no
PCI device), not the product plane (`drvstack/console.rs` remains the
session's screen), and not a scheduler: the CFS scheduler picks WHEN; the
router picks WHICH ENGINE the work is submitted to.

## Evidence (from the branch the work rode in on)

14 vga host tests + 13 gpu_sched host tests; `BOOT VERIFY: PASS` with the
new markers; the workspace suite green on that branch's tree. The branch
predates this tree's console work and carries its own memops `write_u16`
(which this tree already grew for virtio — the merge therefore adds NO
unsafe baseline movement: 132 stays 132).
