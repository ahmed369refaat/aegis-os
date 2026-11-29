#!/usr/bin/env python3
"""P3-3 (ADR-0041): the host half of the GPU proof.

The ring-3 domain filled its OWN four pages (the resource's backing,
mapped by the broker) with a known image — 64x64 B8G8R8A8, pixel
(x, y) = palette[((x >> 3) + (y >> 3)) & 3], an 8x8-cell four-color
checker (red, green, blue, white) — and asked virtio-gpu to transfer
it to the host and show it on scanout 0. The lane's QMP `screendump`
on the device wrote what the HOST displays; this script compares every
pixel with the formula.

  usage: check_gpu.py [/tmp/screen-gpu.ppm]
"""
import os
import sys

import numpy as np

SIZE = 64
PALETTE = np.array([[255, 0, 0], [0, 255, 0], [0, 0, 255], [255, 255, 255]], np.int16)
TOL = 3  # the display surface is 32-bit; the dump is 8-bit RGB — exact


def fail(msg):
    print(f"[GPUD] HOST: SCREEN CHECK FAIL: {msg}")
    sys.exit(1)


def expected():
    ys, xs = np.mgrid[0:SIZE, 0:SIZE]
    cell = ((xs >> 3) + (ys >> 3)) & 3
    return PALETTE[cell]  # (64, 64, 3)


def read_ppm(path):
    data = open(path, "rb").read()
    if data[:2] != b"P6":
        fail(f"{path} is not a binary PPM (magic {data[:2]!r})")
    # "P6" then THREE ASCII fields separated by whitespace (comments
    # allowed), then ONE whitespace byte, then the raster.
    fields, pos = [], 2
    while len(fields) < 3:
        while pos < len(data) and data[pos : pos + 1].isspace():
            pos += 1
        if data[pos : pos + 1] == b"#":
            while data[pos : pos + 1] not in (b"\n", b""):
                pos += 1
            continue
        start = pos
        while pos < len(data) and not data[pos : pos + 1].isspace():
            pos += 1
        fields.append(data[start:pos])
    pos += 1  # the single whitespace after maxval
    w, h, maxval = int(fields[0]), int(fields[1]), int(fields[2])
    if len(data) - pos < w * h * 3:
        fail(f"{path}: truncated raster ({len(data) - pos} B < {w * h * 3})")
    px = np.frombuffer(data, np.uint8, w * h * 3, pos).reshape(h, w, 3)
    return w, h, maxval, px


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "/tmp/screen-gpu.ppm"
    if not os.path.exists(path) or os.path.getsize(path) == 0:
        fail(f"{path} missing or empty (the screendump never landed — the device never showed the resource)")
    w, h, maxval, px = read_ppm(path)
    if (w, h) != (SIZE, SIZE):
        fail(f"the dump is {w}x{h}, expected the resource's {SIZE}x{SIZE} on scanout 0")
    want = expected()
    diff = np.abs(px.astype(np.int16) - want)
    bad = int(np.count_nonzero(np.any(diff > TOL, axis=2)))
    first = tuple(int(v) for v in np.argwhere(np.any(diff > TOL, axis=2))[0]) if bad else None
    colors = {name: int(np.count_nonzero(np.all(px == c, axis=2))) for name, c in zip(("red", "green", "blue", "white"), PALETTE)}
    print(
        f"[GPUD] HOST: screendump {path}: {w}x{h} maxval {maxval}; cells "
        + ", ".join(f"{n}={c}" for n, c in colors.items())
        + f" (expected {SIZE * SIZE // 4} each); mismatched pixels {bad}/{w * h}"
        + (f" (first at {first})" if bad else "")
    )
    if bad:
        fail(f"{bad} pixels differ from the domain's image — the scanout is not what the domain transferred")
    if any(c != SIZE * SIZE // 4 for c in colors.values()):
        fail("the four colors are not in equal 8x8-cell proportions")
    print(f"[GPUD] HOST: PASS — every pixel of the scanout is the domain's own image ({w}x{h}, 4 colors, 8x8 cells)")


if __name__ == "__main__":
    main()
