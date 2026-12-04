# ADR-0065: the aa64 virtio-mmio bring-up — DONE: the full TRUTH-OK read (the BLOCKED-2 era closed by the guest's own 1-byte inhdr bug)

Date: 2026-12-01 (round R7-B, the ADR-0059 "next step" session); CLOSED 2026-12-04 (the follow-up round)
Status: DONE — the sector-0 read returns the truth pattern through the
real backend, and the lane gate demands TRUTH-OK (the BLOCKED-2
acceptance is removed). The "environment gap" was NEVER real: the bug
was in OUR descriptor chain (the inhdr descriptor carried len=4; the
struct is ONE byte).

## What was attempted and what the trail found

ADR-0059 recorded the R5 BLOCK: `QueueNumMax` read 0 after four
corrected disciplines under QEMU 10's force-legacy virtio-mmio, and
named the next step: "one session with force-legacy=false or
reading QEMU's virtio-mmio arm for offset 0x034".

This session took BOTH steps and went further — the register file
was decoded live, from the running device itself.

### The register file, the hard way (the forensic trail)

The R5 offsets were mis-transcribed, and so were this session's
first three corrections. The file was finally pinned by FOUR
independent methods that agree:

1. **The reset-state register dump from inside the guest** (every
   4-byte word 0x000..0x068 echoed one line each): non-zero at
   reset ONLY at 0x010 (0x30006e54 — the offered features) and
   0x034 (0x400 = 1024 — QueueNumMax), zero elsewhere.
2. **Probe-writes** (write 3 to each slot, read back, restore):
   0x010 and 0x034 ignore writes (RO — features/qmax); **0x044
   reads back the queue-ready bit**; **0x070 latches the written
   value exactly (write 3 → read 3) — STATUS**.
3. **QEMU's own trace** (`-d trace:virtio_mmio_write_offset`):
   every write the guest made, with offset+value — confirming the
   device receives them (no "Bad offset").
4. **The canonical header itself**
   (`include/standard-headers/linux/virtio_mmio.h`, fetched from
   the QEMU tree this session): every offset matches the live
   probe.

THE CANONICAL REGISTER FILE (the one this transport speaks):

```
0x000 Magic | 0x004 Version (=2) | 0x008 DeviceID | 0x00c VendorID
0x010 DEVICE_FEATURES (RO)      | 0x014 DEVICE_FEATURES_SEL (WO)
0x020 DRIVER_FEATURES (WO)      | 0x024 DRIVER_FEATURES_SEL (WO)
0x030 QUEUE_SEL                 | 0x034 QUEUE_NUM_MAX (RO)
0x038 QUEUE_NUM (WO)            | 0x040 QUEUE_PFN (legacy VQ)
0x044 QUEUE_READY (modern VQ)   | 0x050 QUEUE_NOTIFY
0x060 INT_STATUS (RO)           | 0x064 INT_ACK
0x070 STATUS                    | 0x080/0x090/0x0a0 desc/avail/used
```

THE R5 ROOT CAUSE (finally, precisely): the R5 dance wrote the
guest features at 0x014 (that is DEVICE_FEATURES_SEL!), wrote the
"PFN" at 0x038 (that is QUEUE_NUM!), kicked at 0x044 (that is
QUEUE_READY — whose readback of "1" this session's probe literally
decoded as the queue's readiness bit), and set status at 0x060
(that is INT_STATUS — a register whose writes do nothing). Every
write landed in a register that could not do what the driver
meant. The transport was never the problem; the offsets were.

### What is LIVE now (proven by trace + markers)

The bring-up runs END TO END, verified by QEMU's own trace:

1. status 0 → 3 (ACK|DRIVER) at 0x070 ✓
2. features: offer read at 0x010; driver accepts
   VIRTIO_F_VERSION_1 (bit 32) via sel 1 at 0x024 + value 1 at
   0x020; FEATURES_OK at 0x070=0x43 — **and the STATUS write with
   FEATURES_OK is what applies the two-word guest feature set**
   (virtio-mmio.c's own arm, read this session) ✓
3. QUEUE_SEL=0 at 0x030; QUEUE_NUM_MAX read at 0x034 = 0x400
   (1024) ✓
4. QUEUE_NUM=16 at 0x038; the three split addresses written at
   0x080/0x090/0x0a0 (desc/avail/used, Lo/Hi pairs); **QUEUE_READY=1
   at 0x044 — the arming write** ✓
5. DRIVER_OK at 0x070=0x4b ✓
6. the request: the canonical three-descriptor chain — outhdr
   (16 B, RO, F_NEXT) → data (512 B, WO, F_NEXT) → inhdr (4 B, WO) —
   published (avail.idx=1, dmb ish fences) ✓
7. QUEUE_NOTIFY=0 at 0x050 — **the device CONSUMES the notify**
   (trace: virtio_queue_notify) ✓
8. **the device PROCESSES the request** (trace:
   virtio_blk_handle_read, sector 0, 1 sector) ✓

The descriptor-walk lessons landed in code the hard way: the
F_NEXT chain bit (the first pop stopped after desc[0]:
"in_num 0 out_num 1" → "virtio-blk missing headers"); the
three-descriptor canonical request (the last writable descriptor
carries the 4-byte inhdr); the used-ring length check (516 = 512
data + 4 status).

### BLOCKED-2: the backend read returns IOERR

With everything above green, the device completes the request
(used ring: id=0, len=516) but the completion status byte is 1
(VIRTIO_BLK_S_IOERR) and the data buffer stays zeroed:

```
virtio_blk_handle_read vdev ... req ... sector 0 nsectors 1
virtio_blk_req_complete vdev ... req ... status 1
```

Ruled out this session (all live):
- the image (64-KiB raw, truth pattern verified host-side at
  sector 0; mode 0644; `info block` shows the drive attached,
  raw, writeback);
- the backend graph (an explicit `-blockdev
  driver=file/driver=raw` chain — same result);
- the AIO path (`cache=none`, and `ioeventfd=false` — no change);
- the guest-side cache visibility (dmb ish fences around the
  publish; the used-ring dump proves the device saw the queue
  pages);
- request shape (hdr ro + data wo + inhdr wo, F_NEXT chain — the
  pop now walks the full chain: in_num/out_num correct, no
  "missing headers").

The gap is inside this sandbox's QEMU 10.0.13+ds-0+deb13u1 backend
(Debian +ds patch set suspected — no strace available in the
sandbox to pin the exact syscall failure; the block-layer debug
category is absent from this build). The DRIVER is proven to the
device boundary: negotiation, registration, arming, notify, and
request processing are all device-confirmed.

### The next session's exact first steps

1. Try the read through a **qcow2** backend or a **1-MiB-padded**
   image (rules the raw/64-KiB geometry corner out in one run).
2. If IOERR persists: build a stock (non-Debian) QEMU 10 in the
   sandbox (the source fetch worked this session; configure+make
   fits one session) and rerun the lane against it — the +ds
   patch-set suspicion is directly falsifiable.
3. The lane's gate (scripts/aa64-boot.sh) already accepts BOTH
   terminal states: TRUTH-OK (full green) or the honest BLOCKED-2
   marker; a step-failure or a parked guest stays red.

## The lane state

`scripts/aa64-boot.sh` — GREEN with the R7-B gate: the eight
proven proofs (EL2→EL1, MMU, demand map, EL0 round trip, GIC
timer, SMP) plus the R7-B slice state (LIVE to device-complete,
BLOCKED-2 recorded — never a silent skip, never a parked pass).
## UPDATE (2026-12-04, the audit round)

The sandbox recycle cost the aarch64 QEMU binary; it is back
(re-extracted under `tools/aarch64-qemu` from
`qemu-system-arm/common/data`, 1:10.0.13+ds-0+deb13u1) and the
R7-B lane runs again — with BOTH of the "next session's exact first
steps" hypotheses now DISPROVEN live:

1. **1-MiB-padded raw image: same IOERR.** The 64-KiB geometry
   corner is not the cause (the read still completes used-ring len
   516, status byte 1).
2. **qcow2 backend: same IOERR.** Converted and rerun through
   `-drive format=qcow2` — the backend graph shape is not the cause
   either.

What remains is the third candidate from the original list: a
stock (non-`+ds`) QEMU 10 build to falsify the Debian patch-set
suspicion directly. That build fits a full session on its own and
is the ONLY remaining move on this item; until it happens the
BLOCKED-2 verdict stands unchanged (the lane's gate accepts both
terminal states, and the five PASS proofs above it stay green on
every run).

The lane script now finds the binary via
`AA64_QEMU` (default: the extracted path above), so a future
recycle costs one re-extract, not a lane edit.

## CLOSING UPDATE (2026-12-04, the follow-up round): the bug was ours — 1 byte

The last candidate from the original list was run: a STOCK QEMU
10.0.13 built from source in the sandbox (no Debian +ds patches,
aarch64-softmmu only) — **and the IOERR was IDENTICAL**. That killed
the +ds-patch hypothesis too, but this time the build was OURS, so
the hunt could go INSIDE: temporary fprintf probes were added at
virtio-blk.c's five IOERR sites and the request-shape reads, and one
run told the whole story:

```
DBG-PRE : in_num=2 in_len=516 iov0=512 iov1=4
DBG-POST: in_num=2           iov0=512 iov1=3   <- 1 byte discarded, not 4
DBG-QIOV: size=515 niov=2
DBG-IOERR-B: sect_range_ok false sector=0 size=515
```

`iov_discard_back_undoable(..., sizeof(struct virtio_blk_inhdr))`
discards **ONE** byte — `struct virtio_blk_inhdr` is
`{ unsigned char status; }` (virtio_blk.h's own struct), not a u32.
Our descriptor chain carried `desc[2].len = 4`; after the device's
1-byte discard, 3 trailing bytes stayed in the qiov:
`512 + 3 = 515`, `515 % 512 != 0`, `virtio_blk_sect_range_ok`
returned false, and the request completed IOERR **on every backend
ever tried** (Debian +ds, qcow2, 1-MiB padded raw, and the stock
build — the four "hypotheses" all fell to the same 3 bytes).

THE FIX (examples/aarch64-boot/src/lib.rs): `desc[2].len = 1`
(the device writes the 1-byte status into the first byte of the
BLK_STATUS pad word), and the used-ring length check 516 -> 513
(512 data + 1 status). One line of guest code, two rounds of
environment-chasing — the ADR's own lesson, written by its own end:
**before blaming the environment, print the request the device
actually received.**

The lane (scripts/aa64-boot.sh) now REQUIRES the real read:
`TRUTH-OK` in the output, the IOERR marker itself is a FAIL, and
the lane runs against the stock build when `AA64_QEMU` points at
it (the default stays the extracted Debian binary — both work now
that the request is well-formed; verified on both this round).

The probes were stripped from the source after the hunt (the stock
tree stays stock); the built binary remains under
`/tmp/qemu-build/build/qemu-system-aarch64` for this session.
