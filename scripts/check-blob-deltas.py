#!/usr/bin/env python3
"""check-blob-deltas.py — pin the blob's hand-measured code deltas.

ADR-0030's round-X hunt artifact: ring3-preempt's mode 3 registers its
signal handler via `pop rsi; sub rsi, DELTA` — a hand-pinned constant,
because this toolchain's global_asm pre-parser rejects rip-relative
forms. sig_handler now lives IMMEDIATELY before mode 3 (the round-Y
relocation), so the delta spans only mode 3's own prologue — but the
pin must still hold at every build: any silent code change between the
handler and next_instr shifts the landing, and the kernel then delivers
SIGUSR1 into arbitrary code (round X: a debug loop in mode 7 moved the
handler +0xC, the stale delta delivered into the hex helper, and the
victim died writing through rdi=0xA — the "reproduction on demand" that
was actually an artifact).

This script disassembles the built flat blob and asserts the landing
address (next_instr - DELTA) is exactly the flag-writer
`mov $0x51515151,%rax; mov %rax,0x403060` — the handler's first bytes.
boot.sh runs it after the blob rebuild; a mismatch fails the build.
"""
import subprocess
import sys

BLOB = "kernel-x86_64/blob/ring3-preempt.bin"
# Handler 1 (mode 3, the victim): sig_handler sits DELTA bytes before
# next_instr.
DELTA = 0x1F  # sig_handler sits this many bytes BEFORE next_instr
# `mov $0x51515151,%rax` then `mov %rax,0x403060` (objdump-verified)
EXPECTED = bytes.fromhex("48 c7 c0 51 51 51 51 48 89 04 25 60 30 40 00")
# Handler 2 (mode 14, the flag forger — ADR-0051): forge_handler sits
# DELTA14 bytes before next_instr14. First bytes: `mov 0x28(%rsp),%rax`
# (the frame's saved-rflags word, objdump-verified).
DELTA14 = 0x2D
EXPECTED14 = bytes.fromhex("48 8b 44 24 28")

# ── The E2-3 marshal pin (ADR-0053's named hardening) ──
# ring3-init's mode-2 path marshal. The E2-3 bug was a swapped
# operand pair: movsb copies RSI -> RDI, but the code had rdi = the
# record's path (source) and rsi = the exec area (dest) — the copy
# ran BACKWARDS, zeroed the record's path, and execve'd an empty
# string (ENOENT). The fix pins the direction; THIS pin keeps it
# pinned: the blob must carry the four instructions in exactly this
# order, and any rebuild that reverses the pair (or reorders the
# marshal) fails the build. Bytes (objdump-verified):
#   49 8d 73 02          lea 0x2(%r11),%rsi   SOURCE: record path
#   48 c7 c7 00 36 40 00 mov $0x403600,%rdi   DEST: exec area
#   48 c7 c1 80 00 00 00 mov $0x80,%rcx       128 bytes
#   f3 a4                rep movsb            RSI -> RDI
INIT_BLOB = "kernel-x86_64/blob/ring3-init.bin"
MARSHAL = bytes.fromhex(
    "49 8d 73 02"            # lea 0x2(%r11),%rsi
    "48 c7 c7 00 36 40 00"   # mov $0x403600,%rdi
    "48 c7 c1 80 00 00 00"   # mov $0x80,%rcx
    "f3 a4"                   # rep movsb
)
# The exact BUGGED encoding (rdi/rsi swapped) — checked ABSENT so a
# regression to the old operand order cannot pass as "bytes moved".
MARSHAL_BUGGED = bytes.fromhex(
    "49 8d 7b 02"            # lea 0x2(%r11),%rdi   (the bug: dst=record)
    "48 c7 c6 00 36 40 00"   # mov $0x403600,%rsi   (the bug: src=exec)
    "48 c7 c1 80 00 00 00"   # mov $0x80,%rcx
    "f3 a4"                   # rep movsb
)


def check_init_marshal() -> bool:
    with open(INIT_BLOB, "rb") as f:
        blob = f.read()
    if MARSHAL not in blob:
        at = blob.find(MARSHAL_BUGGED)
        if at >= 0:
            print(f"CHECK-BLOB-DELTA FAIL: ring3-init mode-2 marshal at "
                  f"file offset 0x{at:x} has the RDI/RSI pair SWAPPED — "
                  f"the E2-3 bug is back (movsb copies RSI -> RDI; the "
                  f"record's path must be the SOURCE, the exec area "
                  f"0x403600 the DEST). See ADR-0053.")
        else:
            print(f"CHECK-BLOB-DELTA FAIL: ring3-init mode-2 marshal "
                  f"bytes not found — the marshal was restructured "
                  f"(update the MARSHAL pin in check-blob-deltas.py to "
                  f"the new encoding, keeping the RSI->RDI direction).")
        return False
    at = blob.find(MARSHAL)
    print(f"CHECK-BLOB-DELTA OK: ring3-init mode-2 marshal at file "
          f"offset 0x{at:x} — rsi = the record's path (SOURCE), rdi = "
          f"0x403600 (DEST), rep movsb direction pinned (ADR-0053)")
    return True



def main() -> int:
    dis = subprocess.run(
        ["objdump", "-D", "-b", "binary", "-m", "i386:x86-64",
         "--adjust-vma=0x400000", BLOB],
        capture_output=True, text=True, check=True).stdout
    pops = [int(l.split(":")[0].strip(), 16) for l in dis.splitlines()
            if l.strip().endswith("pop    %rsi")]
    if len(pops) != 2:
        print(f"CHECK-BLOB-DELTA FAIL: expected exactly two `pop %rsi` "
              f"(next_instr + next_instr14), found {len(pops)}")
        return 1
    # Flat blob at CODE_BASE=0x400000: the byte offset IS addr - base.
    # (objdump -s prints nothing for a flat binary — read the file.)
    with open(BLOB, "rb") as f:
        blob = f.read()
    ok = True
    for name, addr, delta, expected in (
        ("sig_handler (mode 3)", pops[0], DELTA, EXPECTED),
        ("forge_handler (mode 14, ADR-0031)", pops[1], DELTA14, EXPECTED14),
    ):
        landing = addr - delta
        off = landing - 0x400000
        got = blob[off:off + len(expected)]
        if got.startswith(expected):
            print(f"CHECK-BLOB-DELTA OK: {name} landing 0x{landing:x} "
                  f"= the pinned bytes (delta 0x{delta:x} pinned)")
        else:
            print(f"CHECK-BLOB-DELTA FAIL: {name} landing 0x{landing:x} "
                  f"holds {got.hex()}, expected {expected.hex()} — the "
                  f"hand-pinned delta in examples/ring3-preempt/src/lib.rs "
                  f"is stale (re-measure the handler's offset and update "
                  f"the delta here and in the blob)")
            ok = False
    if not check_init_marshal():
        ok = False
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
