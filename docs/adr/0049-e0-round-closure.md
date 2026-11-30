# ADR-0049: the E0 round closure — the threat checklist and the no-regression gate

- Status: Accepted (E0-5)
- Date: 2026-11-30
- Artifact: `docs/E0-THREAT-CHECKLIST.md` (the single source of truth)

## What this round closed (the E0 work order)

| phase | headline | ADR |
| --- | --- | --- |
| E0-1 | the RCX/R11 handover defect — the dormant iretq branch ARMED, the in-loop pair witness, per-domain attribution (~8-9k iretq handovers per storm now provably restoring the pair) | 0045 |
| E0-1b | the COW/slide hang ROOT-CAUSED (FrameShares pinned to the fixed POOL_BASE; fork ENOMEM above the old window; small slides passed by accident) — geometry retargeted at bring-up, the 8-MiB KASLR cap LIFTED to the full direct-map room, the forced-slide matrix 16/32/48/64/80/96 MiB + a natural ~77-MiB draw all green | 0046 |
| E0-2 | the MBR/GPT corpus fuzz (3000 seeds) + the e1k descriptor wire fuzz (5000 hostile shapes) + the rogue-containment and DMA-lane maps | 0047 |
| E0-3 | the crypto KAT map + the TOCTOU valve's direct test (the racing writer refused, the honest file passed) | 0048 |
| E0-4 | the memory-safety sweep re-proven live (W^X/NX/SMEP/SMAP selftests, CoW reclaim, quota fill/refuse, stack high-water, the lifted full-range KASLR) | this ADR |

## The no-regression gate (all eight lanes, this round)

`--verify`, `--verify-q35`, `--verify-q35-noiommu`, `--verify-q35-ir`,
`--verify-smp`, `--verify-persist`, `--verify-shell`: **BOOT VERIFY:
PASS** each. `scripts/aa64-boot.sh`: **PASS** with all five markers
(EL2→EL1 + MMU, demand map, the EL0 round trip, the GIC timer from
EL0, PSCI wake + IPI on 2 cores).

Host batteries: kernel 346/346, core 480/480, pkg 49/49, the TLS
suite green. clippy `-D warnings`: clean.

## The residuals (owned, not hidden)

See the checklist's residual table: the vnet/gpu/hda corpus nicety
(R1), the sysstorm witness's non-deterministic reproduction (R2), the
aarch64 policy-core port (R3, E2 scope), and the zero-known-is-a-
release-state claim (R4). Each names its boundary and its owner.

## Environment note (recorded for the next round)

The sandbox recycled between sessions: the toolchain (rustc 1.100.0,
the no_std targets, the aarch64 softfloat target), QEMU 10.0.13 with
its firmware symlinks, and `tools/env.sh`'s RUSTUP_HOME were all
restored this round; `aa64-boot.sh`'s GCC_LD path is bridged by a
symlink at the recycled location. If the sandbox recycles again, that
is the restore list.
