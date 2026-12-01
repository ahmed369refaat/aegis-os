# ADR-0057: R3-A/R3-B — the driver expansion round: the e1000e lane (the NIC family beyond e1000) and the NVIDIA claim/containment slice with an honest BLOCKED

- Status: Accepted (R3-A-1 done; R3-A items 2-4 already proven by
  existing lanes — NVMe multi-queue, AHCI, HDA hardening, the staged
  GPU display path is virtio-gpu; R3-B BLOCKED-as-scoped, the claim
  gate host-proven)
- Lanes: `--verify-e1000e` (NEW — PASS, 49 s); `--verify-q35` (the
  NVD BLOCKED marker in its greps — PASS). Workspace **1023/0** (+3:
  nvdom's identity/claim/containment tests).

## R3-A-1: the Intel NIC family beyond e1000

QEMU models BOTH successors of the 82540EM this driver stack can
reach: `e1000e` (82574L, PCI id 8086:10D3) and `igb` (82576). The
live probe found the fact this round is built on: **the existing
e1k driver — unchanged — drives the e1000e to a FULL DHCP
TX→slirp→RX round trip through the IOMMU.** The legacy register map
the driver programs (STATUS/RCTL/TCTL/RDBAL..TDT/RAL/RAH) is the
same set the 82574L answers.

The gap was not the driver — it was the LOG's honesty: a boot on
e1000e silicon printed no differentiator and could imply 0x100E ran.
The fix: the **silicon-id witness** — `[E1K] alive: …
silicon=0x…10d3` names the PCI device id that answered, and the NEW
`--verify-e1000e` lane greps it (plus the OFFER line), so the fact
"NIC family beyond e1000, driven, proven" is greppable and can never
silently regress to an e1000-only claim. The e1000 lanes stay green
untouched (the driver, the broker path, the teardown are all shared).

## R3-A items 2-4 (already-proven, named here for the ledger)

- Intel storage: NVMe (with multi-queue: `num_queues=2` on the q35
  lane) and AHCI are both live, claimed through the broker and torn
  down — nothing to add this round.
- Intel HDA: the ring-3 audio domain (hdadom) carries the WAV
  round-trip proof on its own lane.
- Intel graphics: the staged display path exists as the virtio-gpu
  domain (Stage-2-equivalent: ring-3 domain + scanout dump + pixel
  compare). An i915-class BAR-level probe would need QEMU to model
  Intel display silicon — it does not; the honest scope is
  virtio-gpu, already at Stage 2.

## R3-B: NVIDIA — claim/containment slice, BLOCKED stated as fact

The mission's own stage plan: "If full GPU compute/display cannot be
proven in CI/QEMU: mark BLOCKED and keep detection/containment
tests." This QEMU build models **no 0x10DE function** (verified:
`-device help` lists no NVIDIA model; no vfio in CI) — BLOCKED is
the honest verdict, and the slice ships the parts the environment
CAN hold:

1. **Identity** (`is_nvidia_gpu`): vendor 0x10DE AND class 03xx —
   host-tested for all four shapes (an NVIDIA NIC is not a GPU claim;
   an AMD GPU is not ours).
2. **The claim gate**: an NVIDIA GPU endpoint passes the SAME
   `check_claim` every claimed real device passes (endpoint + live
   IOMMU + no RMRR); bridge-header / RMRR-covered / no-IOMMU shapes
   refuse with the typed errors. Shared code, not a copy — the day
   silicon appears (a vfio lane, a physical box), the same function
   runs unchanged.
3. **The containment bounds** (`probe_bounds_ok`): stage-1's
   read-safe probe policy — in-window bounded reads pass,
   out-of-window and edge-straddling offsets are REFUSED before any
   bus cycle, and NO write arm exists at stage 1 (the mission's "no
   unbounded MMIO" rule, compile-time shaped).
4. **The tripwire marker**: the boot step prints
   `[NVD] NVIDIA: BLOCKED — …` when the scan finds no 0x10DE
   function; the q35 lane GREPS it. The day a lane models or
   passes through real NVIDIA silicon, the marker stops printing,
   the lane goes red, and the claim-gate arm (already written) runs
   instead — a BLOCKED that cannot silently persist.

## Found live (the round's own yield)

- `strutil::hex` prints 16-wide with its own `0x` — a hand-written
  `" silicon=0x" + hex()` doubled to `0x0x` (the lane caught it on
  its first run; the grep now matches the printed form exactly).
- The mission text's "priority order" said e1000e/igb-class "if
  modelable in QEMU" — the probe answered YES for both, and the
  82574L became the lane.

## Verification

`--verify-e1000e`: **BOOT VERIFY: PASS** (49 s; the two greps — the
silicon-id witness 0x10d3 and the full OFFER line). `--verify-q35`:
**PASS** (the NVD BLOCKED marker in its grep set). `--verify`,
`--verify-smp` unchanged from R2's green. Workspace **1023/0**
(+3), fmt clean.

## Residuals (named)

- NVIDIA stage 2+ (BAR map through the broker, ring-3 window,
  firmware handling): BLOCKED on the environment (no model); the
  gate + bounds are the ready surface.
- igb (82576): the driver's compatibility is the same register
  family; a lane can be added the moment a need names itself —
  the e1000e lane is the template (one MACHINE_ARGS + two greps).
