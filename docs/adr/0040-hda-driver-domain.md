# 0040 — Intel HD Audio as a ring-3 driver domain

- **Status**: Accepted (P3-2)
- **Date**: 2026-11-29
- **Follows**: ADR-0017 (the driver-domain shape: SYS_DEVREG + core
  windows + broker mapping + teardown), ADR-0039 (the AHCI domain —
  the template this slice mirrors for a device with NO ring-0 past),
  ADR-0014 (the IOMMU is real or nothing)

## Context

The audit's third gap: "no audio support (no Intel HDA / USB Audio)".
Nothing in the tree touched a sound card — no ring-0 path to migrate,
no codec code, no PCM plumbing. QEMU's q35 can carry the ich9 HD
Audio controller (`-device ich9-intel-hda`, 8086:293e, class 0403,
a 16-KiB BAR0) with the `hda-duplex` codec on its internal bus and a
`wav` audiodev as the codec's output voice — so the whole stack, the
controller, the codec and the HOST's ears, exists on the lane. The
decision is the one every migration since ADR-0017 carries, applied
from a blank page: the driver is written AT ring 3 from the start
(the ring-0 half never exists), and the proof has three independent
witnesses — the codec's answers, the DMA engine's own position
counter, and the WAV file the host heard.

## Decision

1. **The ring-0 half** (`drvstack/hdadom.rs`): find the device by
   (vendor, device) = (0x8086, 0x293e), refuse closed when the
   broker's verdict is absent (IOMMU mandatory — the controller's
   CORB/RIRB/BDL DMA rides it), resolve BAR0 (require ≥ 0x120: the
   global registers plus stream descriptor 4's block), spawn the
   domain with the driver profile (DEVREG+EXIT, 16 pages), register
   the ONE core window (BAR0, region 0, the whole BAR length),
   broker-map the domain's data page and its two sample pages, run,
   and tear down in the ADR-0017 order: channel first (unregister),
   broker mapping second (session close), identity last (frames +
   domain). The PCI claim table (`drvstack/pci.rs`) grows the row
   (0x8086, class 04xx, "hda") so the controller has its OWN IOMMU
   domain before the step runs.
2. **The driver's memory in ONE data page + two sample pages.** The
   domain's data page (0x403000) holds the CORB at the page start
   (the device reads index rp+1 first — verb k sits at +4k, so the
   write pointer IS the verb count), the RIRB at +0x400 (response k
   at +0x400+8k), the 2-entry BDL at +0x600, the DMA position buffer
   at +0x700 (OUT0's dword at +0x720), the boot info + reports at
   +0x800. The two sample pages (4096 B each, the BDL's two entries,
   CBL 8192, LVI 1) are the ring the output engine walks; every
   address the device is handed is a page the broker mapped for THIS
   domain, and nothing else.
3. **The driver logic at CPL=3** (`examples/ring3-hdad`, a 4.8-KiB
   flat blob): the two containment probes first (an UNREGISTERED
   region read must refuse; the first offset PAST the window must
   refuse AND be counted), then what a real HDA driver does in the
   real order — GCTL.CRST 0 → 1 (the controller reset; STATESTS then
   reports codec 0 present, cleared by writing ones), the CORB/RIRB
   pair programmed on the domain's own page, the codec walk over the
   verb ring (VENDOR_ID, the root and AFG node counts, the four
   widget caps, the output pin's connection list and config default),
   the DAC bound to stream 4 (SET_CHANNEL_STREAMID 0x40,
   SET_STREAM_FORMAT 0x0011 = 48 kHz / 16-bit / stereo — both read
   back; GET_AMP_GAIN_MUTE read, the gain LEFT at the codec's default
   0x4a), the output pin's OUT_EN (read back), the output stream
   descriptor 4 (OUT0 at 0x100) reset through SRST (FIFO_READY),
   tagged, pointed at the BDL and the position buffer, RUN — and the
   engine's LPIB polled until it has wrapped the two-page ring EIGHT
   times (nothing but the codec's pull advances LPIB), then RUN = 0,
   the rings and the position buffer off, exit 0.
4. **The three witnesses.** (a) *The codec answered*: the kernel
   verifies the reported read-backs against the duplex codec's known
   shape (root 0x00010001, AFG 0x00020004, widget types 0x04010400 =
   DAC / pin / ADC / pin, the pin's connection list = the DAC's nid
   2, conv 0x40, fmt 0x11, unmuted, pin 0x40, STATESTS bit 0, GCAP
   nonzero, RIRBWP = the 17 verbs issued); (b) *the DMA engine moved*:
   LPIB wrapped exactly eight times, the last four pre-wrap positions
   and the position buffer's dword reported, the stream stopped
   cleanly; (c) *the host heard it*: the lane's `-audiodev wav` wrote
   the codec's output voice to `target/hda-proof.wav`, and
   `scripts/check_wav.py` compares EVERY frame with the exact pattern
   the domain placed in its two pages (page 0 a 1.5-kHz square, page
   1 a 3-kHz square, ±8000 on both channels) — zero mismatches, and
   at least four full 8192-byte cycles.
5. **What is NOT claimed.** No interrupts (the domain polls LPIB);
   one output stream (no capture, no input stream); the codec's mixer
   is left at unity (no volume control surface); no audio SERVICE —
   nothing in userland can play sound yet (a ring-3 audio server over
   IPC, like the block server, is its own follow-up); USB Audio is
   not touched (the xHCI domain enumerates a HID keyboard only).

## Proof (markers, lanes, host checks)

- `[HDAD] driver-domains=1: … GCAP 0x4401 … vendor 0x1af40022 …
  through 137 ops served, 1 counted refusal — the first audio driver
  in the tree, written at ring 3 from the start`
- `[HDAD] the DMA engine moved the data: LPIB wrapped 8 times (the
  last four pre-wrap positions 0x…), the position buffer holds 0x…`
- `[HDAD] containment: region 1 refused, offset 0x4000 (one past the
  window) refused AND counted — the channel stayed open`
- `[HDAD] domain torn down: channel, mapping, identity`
- `[HDAD] HOST: wav …: 14919 frames (310 ms) = 7 full cycles + 583
  frames; mismatched frames 0/14919 … PASS` (the audio lane), 7 full
  cycles + 411 frames, 0 mismatches on the q35 lane
- `boot.sh`: a dedicated `--verify-audio` lane (q35 + intel-iommu +
  ich9-intel-hda + hda-duplex on a `wav` audiodev; the five `[HDAD]`
  greps + the claim grep; `check_wav.py` after the boot), and the
  SAME device + greps + host check on the q35 lane (73.7 s wall).

## Findings

- **A 1-byte register read lies on this device.** The device core
  synthesizes a 1-byte read as the byte selected from the dword at
  `off & !3`, but QEMU's HDA model dispatches by the access's START
  address (its register table is indexed by byte address) — a 1-byte
  read of VMAJ (0x03) would return byte 3 of GCAP = 0. The driver
  therefore reads NO 1-byte register (GCAP at 0x00 is the controller
  witness) and writes the byte registers CORBCTL / RIRBCTL with
  2-byte stores, whose high byte the model masks off.
- **The verb word is nid<<20 | verb<<8 | payload**, and the verb id
  is 4 bits for the 0xFxx/0xBxx/0x2xx/0x3xx commands but 12 bits for
  the 0x7xx/0xF0x commands: QEMU decodes `(data & 0x70000) == 0x70000`
  as the 12-bit form. `SET_CHANNEL_STREAMID` is therefore
  `0x0027_0640` (12-bit 0x706) while `SET_STREAM_FORMAT` is
  `0x0022_0011` (4-bit 0x2).
- **The mixer gain must be left alone.** With `mixer=on` (the
  default) the duplex codec scales its software mix volume by
  `gain × 255 / 0x4a`; the codec's default gain 0x4a IS unity, and
  the first draft's "set 0x7f" would have scaled the samples by
  437/255 and broken the byte-identity. The driver only reads it.
- **The host hears a PREFIX.** The first live boot moved 4 cycles
  through the DMA and wrote 3.29 cycles to the WAV: when the stream
  stops, the audio core drops what its mix buffer still holds (and
  the rate control had not yet written). The wrap target is eight so
  the host-side floor (four full cycles) is half of what moved; the
  checker prints the real count.
- The domain came up on its first audio-lane boot — no live failure
  to report; the report block (progress + last register + every
  read-back) is read by the kernel on every exit path, and each
  failure (an unanswered verb, a wrong node count, a refused write, a
  stream that never starts, an engine that never wraps, a stuck stop)
  carries its own exit code (8..23).
