# 0035 — NVMe as a ring-3 driver domain

- **Status**: Accepted (P2-2)
- **Date**: 2026-11-29
- **Follows**: ADR-0017 (the driver-domain shape: SYS_DEVREG + core
  windows + broker mapping + teardown), ADR-0016 (windowed MMIO),
  ADR-0014 (the IOMMU is real or nothing)

## Context

After P1 the NVMe controller was driven entirely from ring 0
(`drvstack/nvme.rs`: the reset cycle, admin qpair, Identify,
CreateIoCq/CreateIoSq, one LBA-0 read). The mission's P2-2 item asks
for the same discipline the virtio-blk (K19), the NIC (K20/P0-4) and
the e1000 (K26) already have: the ring-0 half shrinks to the claim +
the registered core window + the broker mapping + the teardown, and
the DRIVER LOGIC — queues, doorbells, completions — runs at CPL=3,
where a confused deputy can only corrupt its own queues.

## Decision

1. **The ring-0 half** (`drvstack/nvmedom.rs`): find the device
   (0x1B36:0x01), refuse closed when the broker's verdict is absent
   (IOMMU mandatory — the domain's DMA rides it), resolve BAR0, spawn
   the domain with the driver profile (DEVREG+EXIT, nothing else),
   register the ONE core window (BAR0, region 0) in the
   `SYS_DEVREG` routing table, broker-map the queue frames, run, and
   tear down in the ADR-0017 order: channel first (unregister), broker
   mapping second (session close), identity last (frames + domain).
2. **The queue pages.** Every queue base must be PAGE-ALIGNED — found
   live, twice, on this exact QEMU 10.0:
   - `nvme_start_ctrl` rejects an admin queue at a page+offset
     address (`pci_nvme_err_startfail_asq_misaligned`, CSTS.CFS set);
   - `CreateIoCq` rejects an I/O queue at a page+offset address
     (SC 0x13, `NVME_INVALID_PRP_OFFSET`, DNR set).
   So the kernel allocates three dedicated frames (ASQ, ACQ, IOCQ) and
   maps them into the domain's cage at the free VAs 0x404000/0x405000/
   0x406000 with `PageTables::map_user_page` (the guard gap between
   the data and stack pages is never mapped, so no remap); the IOSQ
   rides at the data page's own page-aligned start; the 512-byte read
   buffer stays at the data page's +0x400 — DATA PRPs may carry page
   offsets, only queue bases may not. The frames are allocated under
   the domain's owner tag (pool `alloc_for`), broker-mapped by the
   session, and reclaimed by `free_all_owned` on every exit path.
3. **The driver logic at CPL=3** (`examples/ring3-nvmed`): the
   containment probe (an UNREGISTERED region read must refuse), CAP
   read (the doorbell stride from DSTRD), the reset cycle (CC=0 → wait
   CSTS.RDY=0 → program AQA/ASQ/ACQ → CC=0x00460001 — this QEMU's
   IOSQES=6/IOCQES=4 layout, the value the ring-0 path measured → wait
   RDY=1), CreateIoCq (opcode 0x05, QID 1, 4 entries, PC=1), CreateIoSq
   (opcode 0x01, QID 1 → CQ 1), then READ LBA 0 of namespace 1 — every
   register access a devreg message; every completion polled from the
   domain's own pages (no syscall); the F11 quirks carried over from
   the ring-0 path (the data pointer at BOTH SQE +16 and +24; the CQE
   phase at DW3 bit 16, not bit 0).
4. **The byte-identity proof.** The q35 disk image now carries a known
   nonzero pattern at LBA 0 (`AEGIS-NVME-LBA0-TRUTH-…`, written by
   boot.sh — an all-zero image would make the identity vacuous); the
   ring-0 path records its read (`nvme::lba0_truth`) and the domain's
   read must match it byte-for-byte. Two independent paths through the
   same device, one broker-mapped page each, agree — neither side's
   claim stands alone.
5. **What is NOT claimed.** No interrupts (the domain polls — IV=0,
   the same contract as the ring-0 path); no MSI-X from ring 3; the
   counted-refusal ladder for out-of-window offsets INSIDE a
   registered region stays the vblk rogue's proof (the NVMe domain
   proves the unregistered-region refusal shape); the controller is
   left in the domain's enabled state after the teardown, exactly as
   the ring-0 path leaves it (the boot's other drivers do not touch
   NVMe; SeaBIOS leaves it enabled before the kernel ever runs).

## Proof (markers, lanes, host tests)

- `[NVMED] driver-domains=1: the ring-3 domain ran the controller
  reset, its OWN admin qpair, CreateIoCq/CreateIoSq and the LBA-0 read
  through the devreg channel (14 ops served, 0 counted refusals — one
  UNREGISTERED-region probe refused; the counted-refusal ladder is the
  vblk rogue's proof) — the second migrated storage driver`
- `[NVMED] read LBA 0 at CPL=3: status=OK data[0..8]=0x564e2d5349474541
  — byte-identical to the ring-0 path's read of the same sector`
- `[NVMED] domain torn down: channel, mapping, identity`
- The no-NVMe lanes skip honestly (`[NVMED] no NVMe to drive on this
  machine — the domain path skips`); the no-IOMMU lane refuses closed
  (the IOMMU is mandatory for the domain's DMA).
- `boot.sh`'s q35 verify block greps both markers; the ring-0
  `[NVME] read LBA0: …` line (now carrying the pattern) still gates the
  lane.
- Lanes: `--verify-q35` green with the full marker set (the lane log
  also carries the ring-0 Identify/serial proof before the domain's);
  the rest of the matrix and the 12 gates unchanged-green.

## The two alignment findings (the ADR's reason to exist)

Both were found by the domain's own failure reports (progress codes +
the last CQE DW3/CSTS in the report block) plus QEMU's trace events —
the diagnostic loop is part of the design: a driver domain that fails
loudly with its state is a debugging tool, not just a proof.
