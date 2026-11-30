# ADR-0047: E0-2 — the driver-surface fuzz map, rogue containment, and the DMA lanes

- Status: Accepted (E0-2 closure round)
- Date: 2026-11-30
- Scope: every ring-0/ring-3 driver's WIRE FORMAT, every ring-3
  driver's rogue containment, and the positive+negative DMA proofs.

## The wire-fuzz map (what existed, what was added)

| surface | fuzz before | this round |
| --- | --- | --- |
| ext2 (core parser) | 2000-image deterministic corpus (`fuzzed_images_never_panic`) | kept |
| fat32 (core parser) | 2000-image deterministic corpus | kept |
| ELF loader | mutation fuzz, 600k mutations / 118 accepted images | kept |
| NVMe CQE | 1000 lying-device draws (`poll_survives_a_lying_device`) | kept |
| AHCI FIS/PRDT | 1000 hostile LBAs (`read_dma_survives_hostile_lbas`) | kept |
| dhcp (netutil) | hostile-MAC fuzz | kept |
| **MBR/GPT parsers** | **none** | **+3000 seeded corruptions: typed refusal or bounded geometry, never a panic; the corpus proves itself non-trivial (walkable mutations >= 3)** |
| **e1k descriptors** | field checks only | **+5000 hostile shapes: the builder writes ONLY its documented fields (a neighbor-page guard pins it), the DD predicate reads only bit 0 of byte 12, no panic** |

The new tests live in `src/part.rs` (core, host-tested) and
`kernel-x86_64/src/drvstack/e1k.rs`.

## The rogue-containment map

Dedicated rogue-domain LANES (a spawned rogue blob, channel closed,
boot continues): vblk (`[VBLKD] rogue driver domain contained`),
vnet (`[VNETD] rogue driver domain contained`), e1k
(`[E1KD] rogue driver domain contained`).

Counted-refusal probes INSIDE each domain step (the same ladder the
vblk rogue proves): nvme (`counted refusals — one UNREGISTERED-region
probe refused`), ahci (broker-verdict-mandatory + the two containment
probes), hda (offset past the window refused AND counted), gpu (offset
past the common-config window refused AND counted).

## The DMA lanes (both re-proven this round)

- `--verify-q35` (positive): `[VBLK] enforcement: PPF=yes` (the IOMMU
  faulted the access to a broker-unmapped page) + `slpte P=0 after
  unmap` + the no-pass-through trace check + the broker's
  AbortRequired-before-unmap ordering + quota + revoke_all.
- `--verify-q35-noiommu` (negative): `[IOMMU] dmar: absent` and
  `dma-drivers=0 (fail-closed: no broker)` — no device may claim DMA
  without the broker.

Both lanes: BOOT VERIFY: PASS this round.

## Residual risks (named)

- The vnet/gpu/hda wire fuzz rides the existing virtio-ring tests and
  the domain-step probes, not a dedicated corpus; a future round can
  lift them to the ext2-style corpus pattern.
- The rogue-domain lane exists for the three legacy domains; the newer
  domains prove containment with counted refusals inside their steps
  (an equivalent, less theatrical proof).
