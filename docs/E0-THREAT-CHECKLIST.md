# E0 Threat Checklist — the shipped attack surface, item by item

Round: the E0 security-hardening round (this session). Every item is
**CLOSED** with its lane/proof, or carries an **explicit residual**
with the owning ADR. No silent gaps. This is the single source of
truth the ADRs 0045-0049 document in depth.

## E0-1 syscall / entry surface

| # | item | status | proof |
| --- | --- | --- | --- |
| 1.1 | RCX/R11 handover (frame-parked resume destroyed the pair) | **CLOSED** | ADR-0045: the dormant iretq branch ARMED (`park_from_frame` flags its images); the storm witness (in-loop canary pair, RAX-only checks) fails the domain on any clobber; per-domain attribution (`handovers(iretq=N)` ~8-9k/frame park era) on the `--verify` result line; 345+ host tests; the disarmed negative control documented |
| 1.2 | syscall entry window (ticks mid-stub) | **CLOSED** (pre-existing, re-proven) | `window_ticks>0`, `before_swapgs=N after_swapgs=0` every storm — ticks kept on IST6, no switch, no user-stack write |
| 1.3 | IST6 nesting rule (a dispatcher may never idle on IST6) | **CLOSED** (pre-existing) | ADR-0034 §9 guard + the window-keep selftest (11 cases, failed=0) every boot |
| 1.4 | sysstorm (preemption under hostile load) | **CLOSED** (pre-existing, re-proven) | `--verify`: 24k yields, ~8.8k preempt switches, user state intact (callee-saved canaries + 32 sentinels + RSP + the RCX/R11 pair), zero panics, zero mask-widening, zero stack corruption |

## E0-2 driver / DMA surface

| # | item | status | proof |
| --- | --- | --- | --- |
| 2.1 | MBR/GPT wire fuzz | **CLOSED** | ADR-0047: 3000-seed corpus (typed refusal or bounded geometry; never a panic); found + fixed a wrapping fixture while writing it |
| 2.2 | e1k descriptor wire fuzz | **CLOSED** | ADR-0047: 5000 hostile shapes; neighbor-page guard pins field isolation; DD predicate reads bit 0 only |
| 2.3 | ext2/fat32/ELF/NVMe/AHCI/dhcp wire fuzz | **CLOSED** (pre-existing) | ADR-0047's map: 2000-image ext2 + fat32 corpora, 600k ELF mutations, 1000 lying-device CQEs, 1000 hostile LBAs, hostile MACs |
| 2.4 | rogue ring-3 driver containment | **CLOSED** | dedicated rogue lanes (vblk/vnet/e1k: channel closed, boot continues) + counted-refusal probes inside every newer domain step (nvme/ahci/hda/gpu) |
| 2.5 | MMIO window expansion at runtime | **CLOSED** (pre-existing) | every domain step refuses unregistered regions and past-window offsets AND counts them |
| 2.6 | unmapped DMA faults (positive proof) | **CLOSED** | `--verify-q35`: `[VBLK] enforcement: PPF=yes` (the IOMMU faulted the broker-unmapped access) + `slpte P=0 after unmap` + the no-pass-through trace assertion |
| 2.7 | DMA without an IOMMU (negative) | **CLOSED** | `--verify-q35-noiommu`: `dmar: absent`, `dma-drivers=0 (fail-closed: no broker)` — BOOT VERIFY: PASS |
| 2.8 | DmaBroker order/quota/revoke | **CLOSED** (pre-existing) | `--verify-q35`: AbortRequired-before-unmap, quota enforced, revoke_all proven |

## E0-3 crypto / supply chain

| # | item | status | proof |
| --- | --- | --- | --- |
| 3.1 | TLS known-answer tests | **CLOSED** (pre-existing, mapped) | ADR-0048: x25519 RFC 7748, ChaCha20/Poly1305/AEAD RFC 8439, HKDF RFC 5869, randomized pairs, the 300-case AEAD corpus |
| 3.2 | TLS hostile battery | **CLOSED** (pre-existing, mapped) | every-byte mutation sweeps, every truncation, header lies, structural downgrade refusal, trust flags by name, flight replay, storm-then-real |
| 3.3 | pkg signatures KAT | **CLOSED** (pre-existing) | Ed25519 RFC 8032 + FIPS SHA-256/512 + CRC32 + `ct_eq` fold-xor |
| 3.4 | **TOCTOU on install** | **CLOSED** | ADR-0048: `reverify_staged` (the fresh-open re-hash valve, THREAT_MODEL §5) — BOTH directions now tested on the real valve: the honest file passes, a racing writer's one flipped byte refuses typed `HashMismatch`; pkg 49/49 |
| 3.5 | epoch replay defense | **CLOSED** (pre-existing) | downgrade block + same-epoch update tests in the dbtx battery |

## E0-4 memory safety invariants

| # | item | status | proof |
| --- | --- | --- | --- |
| 4.1 | W^X on the kernel image | **CLOSED** (pre-existing, re-proven) | `--verify`: write to .text/.rodata faulted (CR0.WP), exec from .data faulted (I/D) |
| 4.2 | NX per-domain selftest | **CLOSED** | A's RW page NX-faulted on exec, the RX page executed |
| 4.3 | SMEP | **CLOSED** | kernel jump into a user RX page faulted, resumed |
| 4.4 | SMAP | **CLOSED** | kernel read outside the STAC window faulted; the ADR-0031 AC excursion's entry `clac` re-proven after the forge |
| 4.5 | CoW correctness + reclaim | **CLOSED** | `--verify`: `cow: fork shared, 2 CoW copies served, both exits clean, frames reclaimed` + the fork/reclaim model tests |
| 4.6 | quota: no leaks, no shared-frame overflow | **CLOSED** | `leaked_frames=0`, `scrub_readback=yes`, `[CAP] fill/refuse/drain/reuse ok (all layers honest)`, over-quota exec refuses with the old image intact |
| 4.7 | exec quota | **CLOSED** | `quota-refused exec: the old image lives` + pool conserved |
| 4.8 | stack quota | **CLOSED** | 8 MiB guarded stacks; high-water accounting on every pkg run (`N of 8388608 B below the 8 MiB stack top`) |
| 4.9 | KASLR full-range slide | **CLOSED** (this round's headline) | ADR-0046: the 8-MiB cap was masking a real bug (FrameShares pinned to the fixed POOL_BASE — fork ENOMEM above the old window). Geometry retargeted at bring-up; the cap is LIFTED to the full direct-map room; forced slides 16/32/48/64/80/96 MiB all PASS + a natural ~77 MiB draw full `--verify` PASS |
| 4.10 | KASLR entropy | **CLOSED** (pre-existing) | rdseed+rdrand+tsc sources + the decorrelation canary, grepped every `--verify` |

## Explicit residual risks (accepted, owned)

| # | risk | owner | boundary |
| --- | --- | --- | --- |
| R1 | ~~vnet/gpu/hda wire fuzz rides the domain-step probes~~ **CLOSED (E2-2/ADR-0053)** | ADR-0053 | the ext2-style corpus discipline for all three: vnet 6000 seeded draws (publish wrap-edge + neighbor guard / validate / negotiate / used-read field isolation), gpu 4000 (used-ring + completion validation over its own geometry), hda 4000 (CORB verb + RIRB response slots verbatim, position-counter wrap math) — both-outcomes non-degenerate, on every host test run |
| R2 | the sysstorm RCX/R11 witness cannot deterministically reproduce the destructive handover on demand (the scheduler funnels such resumes through the correct paths today) | ADR-0045 §Honest | the closure is by construction (the armed branch, host-pinned) + the in-loop witness + per-domain counters |
| R3 | aarch64 remains the boot/EL0/timer/PSCI-IPI lane; the policy-core domains port is a later round | E2 scope | `AA64 BOOT: PASS` ×5 markers this round; no security claim beyond the booted surface |
| R4 | "zero known vulnerabilities" is a release-state claim, not a forever claim | the mission's own wording | the process: this checklist re-audited every E0 item; the ADR chain (0045-0049) carries the mechanism-level evidence |

## Verdict

**The E0 surface is CLOSED as of this round** — every named hole
(ADR-0045's RCX/R11, ADR-0046's share-table geometry, ADR-0047's
partition/e1k fuzz gaps, ADR-0048's untested TOCTOU valve) is fixed,
lane-proven, and documented. The baseline gates all re-proven green:
`--verify`, `--verify-q35`, `--verify-q35-noiommu`, `--verify-q35-ir`,
`--verify-smp`, `--verify-persist`, `--verify-shell`,
`scripts/aa64-boot.sh`.
