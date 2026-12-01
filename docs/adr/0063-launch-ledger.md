# ADR-0063: R6-D — the launch ledger (the work order's final item)

- Status: Accepted (R6 — the ledger IS the close-out document)
- The ledger: `docs/LAUNCH-LEDGER.md` (the file, not this ADR's
  summary, is the source of truth)

## What the ledger is

One page, three sections, no adjectives:

- **DONE** — one row per proven surface, each carrying its PROOF
  LINK (a lane invocation whose markers the scripts grep, or a
  host test suite). Every lane named in the ledger exists in
  `boot.sh`'s dispatch (`--verify`, `--verify-product`, `--iso`/`
  --verify-iso`, `--verify-smp`, `--verify-q35-ir`, `--verify-ps2`,
  `--verify-e1000e`, `--verify-audio`, `--verify-gpu`,
  `--verify-shell`, `--verify-persist`) or the scripts tree
  (`scripts/aa64-boot.sh` for the aarch64 twin) — the honesty
  rule: a ledger line naming a lane that does not exist is a
  fabrication, so every name was verified against the tree
  before the ledger landed.
- **OPEN** — designed, deliberately NOT in the v1 image (UEFI boot
  by ADR-0060, the v2 ABI by ADR-0061, the roadmap's own later
  menu). An OPEN line is a future session's entry point, never a
  promise the image silently fails to keep.
- **BLOCKED** — the environment's own limits, each with its
  reason AND its exact next step: the aarch64 virtio queue
  bring-up (ADR-0059 — force-legacy=false or read QEMU's arm for
  offset 0x034) and the NVIDIA workload (ADR-0057 — the card is
  not in this sandbox). The claim/containment halves of both are
  LIVE; only the workload proofs are gated.

## Why this closes the work order

The order's six rounds (R1 drivers → R6 launch shape) each asked
for work + its record. The ledger is the RECORD OF RECORDS: a
vendor, an auditor, or the next session can start from
`docs/LAUNCH-LEDGER.md` and reach, in two hops, every proof the
tree actually holds — and nothing the tree does not.

The v1 statement the ledger makes: **the image is launch-shaped**
— BIOS/ISO boot (ADR-0043/0060), the frozen ABI (ADR-0061), the
SDK that speaks it (ADR-0062), the supervisor services under PID 1
(ADR-0058), the package manager with the signed repo (K22/K23),
and the twelve lanes + twin lane that keep all of it green.
