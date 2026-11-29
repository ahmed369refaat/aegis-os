# 0039 — AHCI as a ring-3 driver domain

- **Status**: Accepted (P3-1)
- **Date**: 2026-11-29
- **Follows**: ADR-0017 (the driver-domain shape: SYS_DEVREG + core
  windows + broker mapping + teardown), ADR-0035 (the NVMe domain — the
  storage-migration template this slice mirrors), ADR-0014 (the IOMMU
  is real or nothing)

## Context

The q35 ich9 AHCI (8086:2922) was driven entirely from ring 0 since
ADR-0014: `drvstack/ahci.rs` enables the HBA, programs port 0's
command list / FIS receive / command table on ring-0 frames, runs
IDENTIFY DEVICE and READ DMA EXT, and `ext2_over_ahci`/the FAT32
transport/`ahci_read_dma` serve every kernel disk read through that
one ring-0 exchange. The README's "NVMe and AHCI still run ring-0
proofs" line was half stale (NVMe migrated in P2-2) and half true
(this file). The discipline is the one the virtio-blk, virtio-net,
e1000 and NVMe migrations already carry: the ring-0 half shrinks to
the claim + the registered core window + the broker mapping + the
teardown, and the DRIVER LOGIC — the port stop/reprogram/start cycle,
the command headers, the FIS, the PRDT, the completion polls — runs
at CPL=3.

## Decision

1. **The ring-0 half** (`drvstack/ahcidom.rs`): find the device by
   (vendor, device) = (0x8086, 0x2922), refuse closed when the
   broker's verdict is absent (IOMMU mandatory — the port's DMA rides
   it), resolve BAR5 (ABAR), require `ahci_truth()` (the ring-0
   path's four disk witnesses, captured by `ahci_step` right after
   its own sector-0 read), spawn the domain with the driver profile
   (DEVREG+EXIT, 16 pages), register the ONE core window (ABAR,
   region 0, the whole BAR length), broker-map the domain's single
   data page, run, and tear down in the ADR-0017 order: channel
   first (unregister), broker mapping second (session close), identity
   last (frames + domain).
2. **The whole port in ONE page.** Every AHCI base lands on its
   spec'd alignment inside the domain's only page (0x403000): the
   command list at the page start (1-KiB aligned), the FIS receive
   area at +0x300 (256-byte aligned), the 512-byte data buffer at
   +0x400, the command table at +0x600 (128-byte aligned, 0x90 B with
   one PRDT entry), the boot info + reports at +0x800. The kernel
   patches the page's PA, the table's PA and the window's length into
   the blob's data page before the launch (the NVMe/vblk convention).
   A confused deputy can only corrupt its own command list.
3. **The driver logic at CPL=3** (`examples/ring3-ahcid`): the two
   containment probes first (an UNREGISTERED region read must refuse;
   the first offset PAST the window must refuse AND be counted — the
   vblk rogue's ladder shape, here inside the well-behaved driver),
   GHC.AE/PI, the port's SIG (0x101 = a SATA disk), the spec-ordered
   STOP of the port on the ring-0 proof's list (ST=0 → wait CR=0,
   FRE=0 → wait FR=0 — those frames are gone, the session revoked
   them), the TFD-clean wait, the port reprogrammed onto the domain's
   OWN page (CLB/FB/CTBA, upper dwords 0), FRE|ST read back, IDENTIFY
   DEVICE (0xEC) and READ DMA EXT (0x25) of sector 0 — every register
   access a devreg message; every completion polled from the domain's
   own page (no syscall inside a poll); the port STOPPED again on the
   way out (the driver leaves no running engine on a page that is
   about to be revoked).
4. **The byte-identity proof.** The ring-0 path records four
   witnesses (`AhciTruth`: IDENTIFY word 0, the serial's first 8
   bytes, sector 0's u64 at +0x1C0 and +0x1F8 — the protective MBR's
   partition entry and its 0xAA55 signature, known-nonzero on the
   lane's image); the domain's reads must match all four. Two
   independent paths through the same disk, one page each, agree.
5. **What is NOT claimed.** No interrupts (the domain polls); no NCQ
   (one command slot, queue depth 1); port 0 only; and the kernel's
   OWN disk reads (the ext2 mount, the FAT32 ESP, the exec registry's
   disk slot) still ride the ring-0 `ahci_read_dma` exchange, which
   runs BEFORE the domain step on every lane — a ring-3 block server
   serving those reads over IPC is its own follow-up, not this slice.

## Proof (markers, lanes, host tests)

- `[AHCID] driver-domains=1: … (28 ops served, 1 counted refusal) — the
  third migrated storage driver`
- `[AHCID] read sector 0 at CPL=3: IDENTIFY w0=0x40 serial=… sector0
  [0x1C0]=0x0001000000ee0000 sector0[0x1F8]=0xaa55000000000000 —
  byte-identical to the ring-0 path's reads of the same disk`
- `[AHCID] containment: region 1 (never registered) refused, offset
  0x1000 (one past the registered window's length) refused AND counted
  by the core — the channel stayed open; the port stopped cleanly`
- `[AHCID] domain torn down: channel, mapping, identity`
- `boot.sh`'s q35 verify block greps the four markers; the ring-0
  `[AHCI] witnesses captured …` line precedes them (the truth the
  domain is verified against).
- Lanes: the full 7-lane matrix green with the markers on the five
  DMAR lanes (q35 66.6 s, q35-ir 58.3 s, persist 41.1 s, shell
  44.3 s, ps2 39.2 s wall); the pc lane (no DMAR → the domain arm is
  not entered) and the no-IOMMU control lane print nothing from
  AHCID, exactly as NVMED does.

## Findings

- **The TFD-clean gate is load-bearing on this QEMU** (carried from
  the ring-0 path, re-proven from ring 3): a command issued while
  TFD.BSY|DRQ is still set is silently SKIPPED by `handle_cmd`, so
  the domain polls TFD clean before every CI write (two polls: after
  IDENTIFY and after the stop/start cycle).
- **A build-time finding, not a boot one**: GNU as rejects a qword
  memory immediate at or above INT32_MAX (`mov qword ptr […], 0xE0EC8027`
  → "invalid operand for instruction"); the FIS and the command
  headers are written in dword forms instead.
- The domain path came up on its first q35 boot (no live failure to
  report) — the diagnostics that make that cheap are structural: the
  report block (progress + last register + the witnesses) is read
  back by the kernel on EVERY exit path, and a refusal, a poll
  timeout, a TFD error and a stuck stop each carry their own exit
  code.
