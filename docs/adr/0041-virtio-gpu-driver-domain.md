# 0041 — virtio-gpu as a ring-3 driver domain (IN PROGRESS)

- **Status**: Proposed — P3-3 OPEN (the domain runs, the first command
  is answered, the second is refused by the device; see "Live state")
- **Date**: 2026-11-29
- **Follows**: ADR-0017 (the driver-domain shape), ADR-0040 (the
  HDA domain — the same blank-page template)

## Context

The audit's second gap: "no GPU support (no i915/amdgpu/nouveau)".
The tree had nothing display-related at ring 3. What QEMU can
emulate on the lane is `virtio-gpu-pci` (a loadable module of the
QEMU build: `QEMU_MODULE_DIR` must point at the toolchain's module
dir, `boot.sh` exports it). There is NO i915 / amdgpu / nouveau model
in QEMU — a driver for those cannot be proved on this lane, and the
claim "GPU support" is therefore made ONLY for virtio-gpu.

## Decision (what is in the tree)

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
   used ring: GET_DISPLAY_INFO, RESOURCE_CREATE_2D (id 1, B8G8R8A8,
   64x64), RESOURCE_ATTACH_BACKING (the four pixel pages), SET_SCANOUT
   (0 <- 1, 0,0,64,64), TRANSFER_TO_HOST_2D, RESOURCE_FLUSH,
   RESOURCE_DETACH_BACKING. The image is
   palette[((x >> 3) + (y >> 3)) & 3] (red, green, blue, white).
3. The host witness: `--verify-gpu` (a lean q35 + IOMMU + the device +
   a QMP socket), `scripts/qmp_drive.py gpu` dumps the scanout of the
   named device after the teardown marker, `scripts/check_gpu.py`
   compares every pixel with the formula.

## Live state (2026-11-29, `target/lane-logs/gpu.log`)

The domain comes up, both probes are refused (probe 2), the
negotiation completes (status read back 0xF), the queue is enabled,
GET_DISPLAY_INFO is ANSWERED (0x1101, 280 bytes, scanout 0 enabled
1024x768 — progress 5) and RESOURCE_CREATE_2D is REFUSED by the
device with response 0x1203 (progress 5, exit 21). 28 ops served,
1 counted refusal; the teardown is clean ("not proved — the domain is
torn down all the same"). The open question is the command body:
QEMU's `struct virtio_gpu_ctrl_command` holds a plain 24-byte
`cmd_hdr`, so WHERE the model reads the 40-byte CREATE_2D body from
must be read from `hw/display/virtio-gpu.c` before the next boot —
the first draft assumed hdr+body contiguous in one descriptor.

## What is NOT claimed

No pixel was ever shown; the lane is NOT part of `lanes_all.sh`
(`--verify-gpu` is an explicit WIP lane, expected to print its LOUD
marker); the q35 lane does not carry the device. No cursor queue, no
interrupts (polled), no 3D/virgl, no i915/amdgpu/nouveau (QEMU has
no such model), and no display SERVICE in userland.
