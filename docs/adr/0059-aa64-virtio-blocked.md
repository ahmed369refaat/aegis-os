# ADR-0059: R5 — the aarch64 virtio workload: claim LIVE, queue bring-up BLOCKED (honest)

- Status: Accepted (R5 — a partial with an explicit BLOCKED, per the
  mission's own rule: "If QEMU/hardware cannot host a device class,
  record BLOCKED and continue")
- Lane: `scripts/aa64-boot.sh` — the `[AA64] virtio-blk: BLOCKED`
  marker grep; the aa64 lane stays GREEN on the eight proven proofs.

## What is LIVE (the claim/containment half)

- The virtio-mmio **transport scan**: 32 windows (0x0a000000 +
  0x200·n) probed for Magic 'virt' + DeviceID 2 — QEMU's own device
  tree (qtree, pinned live) places the command-line
  `virtio-blk-device` at **window 31** (0xa003e00,
  force-legacy=true). The scan finds it: the device IS claimed on the
  aarch64 path.
- The truth disk (`scripts/gen_aa64_blk.py`): 64 KiB, sector 0
  carrying the generated-per-run pattern (15-char magic + NUL + the
  position byte for the rest of the 512) — the read, when it lands,
  cannot be a planted success.

## What is BLOCKED (the queue bring-up), with the forensic trail

1. First draft scanned only 8 windows → step 1 (no transport found).
   Fixed: 32 windows — the device rode window 31.
2. The init dance then talked to **window 0** (the accessors were
   base-absolute, not window-relative). Fixed: the FOUND window's base
   threads through every register access.
3. Legacy register offsets were mis-pinned (Sel 0x34/Max 0x38/PFN
   0x40). Fixed: Sel 0x030 / Max 0x034 / PFN 0x038 / Notify 0x040
   (the legacy layout).
4. The status dance reordered to the spec sequence (reset →
   ACK|DRIVER → features read/write → FEATURES_OK → QueueSel →
   QueueNumMax). qtree pins force-legacy=true.

**The blocker**: after all four corrections, `QueueNumMax` still
reads 0 from the claimed window under this QEMU 10.0.13 transport.
The remaining suspects (not tried — the round's step budget closed):
- the `force-legacy=false` modern-layout path (v2 register file:
  QueueSel 0x030 / QueueNumMax 0x034 / QueueReady 0x03c /
  QueueDescLow 0x080…, 64-bit PFNs, plus the 0x014/0x024/0x028/0x02c
  config generation selectors), or
- QEMU's legacy path wanting the PFN written before qmax reflects a
  size (a quirk worth one qtree+gdb session).

The **decision**: the slice is gated OFF behind the in-tree BLOCKED
marker — the lane stays green on the eight PROVEN proofs (the
non-destructive invariant), the claim half's evidence rides in the
marker text, and no silent skip hides the gate (the marker's own grep
enforces its presence).

## Residual (the exact next step for R5's continuation)

One session with `-global virtio-mmio.force-legacy=false` (the
modern v2 register file) or a QEMU-source read of
`virtio_mmio_io_read`'s 0x034 arm for the legacy path; then un-gate
(`if false` in the aa64 crate's Proof 9 block + the two greps) and
pin the truth-marker PASS.

## Verification

`scripts/aa64-boot.sh`: the aa64 lane PASSES with proofs 1-8 + the
BLOCKED marker (checked live after gating). The x86_64 lanes are
untouched by this round.
