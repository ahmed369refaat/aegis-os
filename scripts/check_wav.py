#!/usr/bin/env python3
"""P3-2 (ADR-0040): the host half of the audio proof.

QEMU's `wav` audiodev wrote what the duplex codec's output voice
received — and the codec received exactly what its 1-ms timer PULLED
through the ich9 controller's DMA out of the ring-3 domain's own two
sample pages (the broker mapping). The domain filled those pages
with a KNOWN pattern, so the file the host heard can be compared
with it byte for byte:

  page 0 (4096 B): 32 periods of 16 frames +8000 then 16 frames -8000
                   on both channels — a 1.5 kHz square wave;
  page 1 (4096 B): 64 periods of 8 + 8 frames — a 3 kHz square wave.

The BDL has exactly those two entries (LVI = 1), so the stream is
the 8192-byte cycle [page 0, page 1] repeated while RUN is set, and
it STARTS at the cycle's first byte (the codec resets its ring and
its position at the 0 -> 1 RUN edge). The file is therefore a PREFIX
of the infinite cycle: the tail may be short (the voice is disabled
within one poll of the fourth LPIB wrap and the audio core drops what
its mix buffer still holds), but every frame it does hold must be
the expected one — a mismatch anywhere means the data path (the DMA,
the codec format, the mixer gain, the resampler) altered the samples.

The RIFF sizes are patched when QEMU closes the voice (at exit), so a
size of 0 with a larger file is reported and the file size is used.
"""
import os
import struct
import sys

import numpy as np

RATE = 48000
CYCLE_FRAMES = 2048  # 8192 bytes / (2 ch × 2 B)
# The domain stops the stream within one LPIB poll of the eighth wrap
# (8 cycles moved through the DMA); the host's voice drops the tail its
# mix buffer still holds when the stream stops (measured on the first
# live boot: 4 wraps moved, 3.29 cycles heard), so FOUR full cycles
# heard is the floor the proof requires — half of what the DMA moved —
# and the real count is printed, never rounded up.
MIN_CYCLES = 4


def expected_cycle():
    hi, lo = np.full(32, 8000, np.int16), np.full(32, -8000, np.int16)
    page0 = np.tile(np.concatenate([hi, lo]), 32)  # 2048 samples
    hi1, lo1 = np.full(16, 8000, np.int16), np.full(16, -8000, np.int16)
    page1 = np.tile(np.concatenate([hi1, lo1]), 64)  # 2048 samples
    return np.concatenate([page0, page1])  # 4096 samples = 2048 frames


def fail(msg):
    print(f"[HDAD] HOST: WAV CHECK FAIL: {msg}")
    sys.exit(1)


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "target/hda-proof.wav"
    if not os.path.exists(path) or os.path.getsize(path) == 0:
        fail(f"{path} missing or empty (the wav audiodev never wrote — the codec never pulled)")
    data = open(path, "rb").read()
    if len(data) < 44 or data[:4] != b"RIFF" or data[8:12] != b"WAVE":
        fail(f"{path} is not a RIFF/WAVE file")
    fmt, ch, rate, _, _, bits = struct.unpack_from("<HHIIHH", data, 20)
    riff_size, data_size = struct.unpack_from("<I", data, 4)[0], struct.unpack_from("<I", data, 40)[0]
    if data[8:16] != b"WAVEfmt " or data[36:40] != b"data":
        fail("unexpected chunk layout (the wav driver writes the canonical 44-byte header)")
    if (fmt, ch, rate, bits) != (1, 2, RATE, 16):
        fail(f"format {fmt} ch {ch} {rate} Hz {bits}-bit, expected PCM 2 ch 48000 Hz 16-bit")
    note = ""
    if data_size == 0 or data_size > len(data) - 44:
        # QEMU was killed by the lane's budget before wav_fini_out ran:
        # the header still says zero, the bytes are all there.
        note = " (RIFF sizes not patched — QEMU was killed before the voice closed; the file size is used)"
        data_size = len(data) - 44
    pcm = np.frombuffer(data, np.int16, data_size // 2, 44)
    frames = len(pcm) // 2
    if frames == 0:
        fail("zero PCM frames")
    pcm = pcm[: frames * 2].reshape(frames, 2)
    stereo_ok = int(np.count_nonzero(pcm[:, 0] != pcm[:, 1]))

    want = np.tile(expected_cycle(), frames // CYCLE_FRAMES + 1)[: frames * 2].reshape(frames, 2)
    bad = np.count_nonzero(np.any(pcm != want, axis=1))
    full, rest = divmod(frames, CYCLE_FRAMES)
    first_bad = int(np.argmax(np.any(pcm != want, axis=1))) if bad else -1
    lo, hi = int(pcm.min()), int(pcm.max())
    print(
        f"[HDAD] HOST: wav {path}: {frames} frames ({frames * 1000 // RATE} ms) = "
        f"{full} full cycles + {rest} frames; mismatched frames {bad}/{frames}"
        + (f" (first at frame {first_bad})" if bad else "")
        + f"; L!=R frames {stereo_ok}; samples range {lo}..{hi}"
        + f"; riff_size {riff_size} data_size {struct.unpack_from('<I', data, 40)[0]}{note}"
    )
    if bad:
        fail(f"{bad} frames differ from the domain's pattern — the samples were altered on the way to the host")
    if stereo_ok:
        fail("the two channels differ (the pattern is identical on both)")
    if full < MIN_CYCLES:
        fail(f"only {full} full cycles heard, the proof requires >= {MIN_CYCLES}")
    print(f"[HDAD] HOST: PASS — every frame is the domain's own pattern, {full} full cycles heard")


if __name__ == "__main__":
    main()
