# 0041 — virtio-gpu as a ring-3 driver domain

- **Status**: Accepted — P3-3 CLOSED (the lane and the host pixel
  check both pass; see "Live state")
- **Date**: 2026-11-29
- **Follows**: ADR-0017 (the driver-domain shape), ADR-0040 (the
  HDA domain — the same blank-page template)

## Context

The audit's second gap: "no GPU support (no i915/amdgpu/nouveau)".
The tree had nothing display-related at ring 3. What QEMU can
emulate on the lane is `virtio-gpu-pci` (a loadable module of the
QEMU build: `QEMU_MODULE_DIR` must point at the toolchain's module
dir, `boot.sh` exports it). There is NO i915 / amdgpu / nouveau
model in QEMU — a driver for those cannot be proved on this lane,
and the claim "GPU support" is therefore made ONLY for virtio-gpu.

## Decision

1. The ring-0 half (`drvstack/gpudom.rs`, `GPUD_DOM = 87`): find the
   device (1af4:1050 modern-only, 1af4:1010 transitional), refuse
   closed without the IOMMU verdict, register the FOUR modern
   virtio-pci windows (common config, notify, ISR, device config),
   map the domain's data page and its four pixel pages (64x64
   B8G8R8A8 = 16384 B at 0x40D000..0x410FFF) through the broker, run,
   tear down in the ADR-0017 order. The claim table grows
   `(16, "virtio-gpu")`.
2. The driver at CPL=3 (`examples/ring3-gpud`): the two containment
   probes (region 4 never registered; the offset one past the
   common-config window — counted), the modern negotiation
   (VERSION_1 | ACCESS_PLATFORM), the control queue shrunk to 8 on the
   domain's own page, the device config (num_scanouts, num_capsets),
   then seven commands one at a time with the response polled on the
   used ring: GET_DISPLAY_INFO (0x0100, 24 B), RESOURCE_CREATE_2D
   (0x0101, 40 B — id 1, B8G8R8A8, 64x64), RESOURCE_ATTACH_BACKING
   (0x0106, 32 B + the four 16-B entries), SET_SCANOUT (0x0103,
   48 B — scanout 0 <- resource 1, 0,0,64,64), TRANSFER_TO_HOST_2D
   (0x0105, 56 B — the whole rect from offset 0), RESOURCE_FLUSH
   (0x0104, 48 B), RESOURCE_DETACH_BACKING (0x0107, 32 B). The image
   is palette[((x >> 3) + (y >> 3)) & 3] (red, green, blue, white).
3. The host witness: the dedicated `--verify-gpu` lane AND the q35
   lane carry the device + a QMP socket; `scripts/qmp_drive.py`
   (mode "gpu") dumps the scanout of the NAMED device after the
   teardown marker; `scripts/check_gpu.py` compares every pixel with
   the formula.

## Live state (2026-11-29, `target/lane-logs/gpu.log`)

The domain negotiates (status 0xF read back), reads the device
config (1 scanout, 0 capsets), GET_DISPLAY_INFO answers 0x1101 with
408 bytes (scanout 0 enabled, 1280x800), CREATE_2D + ATTACH +
SET_SCANOUT + TRANSFER + FLUSH + DETACH all answer 0x1100 (used idx
7), the used ring's lens are 408/24, the first/last pixel read back
red/blue — 31 ops served, 1 counted refusal, and the teardown is
clean. The HOST half: the QMP `screendump` of device `gpud` is a
64x64 PPM whose 4096 pixels are exactly the domain's four-color
8x8-cell checker — 0 mismatched pixels (`check_gpu.py`: PASS on the
gpu lane and on q35).

The two bugs that the first draft had, both found the honest way
(guest_errors + the device's own refusal codes, no guessing):
- the command TYPE numbers were one-off wrong (ATTACH sent as
  0x0102 = RESOURCE_UNREF, which destroyed the resource right after
  creating it; SET_SCANOUT sent as 0x0104 = RESOURCE_FLUSH, reading
  resource 0 → 0x1203 INVALID_RESOURCE_ID);
- TRANSFER_TO_HOST_2D's command length is the FULL struct size
  (56 B) — the device rejects a short one ("command size incorrect
  48 vs 56") and the display-info response is 24 + 16*24 = 408 B,
  not 280.

## What is NOT claimed

No cursor queue (queue 1 left untouched), no interrupts (the
completion is polled on the used ring), no 3D/virgl, no
i915/amdgpu/nouveau (QEMU has no such model), no display SERVICE in
userland, and the scanout is not re-programmed after the teardown —
the proof is the one-shot image the domain transferred.
