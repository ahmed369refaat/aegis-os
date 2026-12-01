#!/usr/bin/env python3
# R5: the aa64 virtio-blk truth disk generator. 64 KiB raw image;
# sector 0 = the 15-char magic + NUL, then the position byte for the
# rest of the 512. The kernel's virtio slice must read those exact
# bytes back — a planted success is impossible.
import sys

path = sys.argv[1] if len(sys.argv) > 1 else 'target/aa64-blk.img'
sec = bytearray(512)
magic = b'AEGIS-AA64-BLK0\x00'
assert len(magic) == 16, len(magic)
sec[:16] = magic
for i in range(16, 512):
    sec[i] = i & 0xFF
with open(path, 'wb') as img:
    img.write(bytes(sec))
    img.write(bytes(65536 - 512))
print(f'aa64-blk image: {path} (65536 bytes, truth pattern in sector 0)')
