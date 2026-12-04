#!/usr/bin/env python3
"""check-keepalive-stamps.py — F1 (the follow-up round): the stamped
heartbeat's own proof. The product lane greps the [KA] lines exist;
THIS script reads them as DATA and asserts the three properties that
separate ONE live process from a respawn churn:

  1. the beat counter advances (b= 01,02,03.. strictly increasing
     mod 256),
  2. the ms stamp is strictly monotonic (a live process's clock never
     goes back),
  3. the inter-beat gap is >= 290 ms (the 300 ms nanosleep holding —
     a respawn loop without the sleep would beat far faster, and a
     park/resume regression would show it immediately).

Exit 0 = the stamp is honest; any violation names the line pair.
"""
import re
import sys

def main() -> int:
    path = sys.argv[1] if len(sys.argv) > 1 else "target/lane-logs/product.log"
    try:
        with open(path, "r", errors="replace") as f:
            lines = f.readlines()
    except OSError as e:
        print(f"KA-STAMP: FAIL cannot read {path}: {e}")
        return 1
    beats = []
    for i, line in enumerate(lines):
        m = re.match(r"^\[KA\] b=([0-9a-fA-F]{2}) ms=([0-9a-fA-F]{8})\n$", line)
        if m:
            beats.append((i + 1, int(m.group(1), 16), int(m.group(2), 16)))
    if len(beats) < 5:
        print(f"KA-STAMP: FAIL only {len(beats)} stamped beats (<5) — is the stamped image running?")
        return 1
    ok = True
    # 1. the counter advances
    for (ln, b, _), (ln2, b2, _) in zip(beats, beats[1:]):
        if b2 != ((b + 1) & 0xFF):
            print(f"KA-STAMP: FAIL beat counter jumped: line {ln} b={b:02x} -> line {ln2} b={b2:02x}")
            ok = False
            break
    # 2/3. monotone ms and the gap
    gaps = []
    for (ln, _, ms), (ln2, _, ms2) in zip(beats, beats[1:]):
        if ms2 <= ms:
            print(f"KA-STAMP: FAIL ms not monotonic: line {ln} ms={ms:08x} -> line {ln2} ms={ms2:08x}")
            ok = False
            break
        gaps.append(ms2 - ms)
    if ok and gaps:
        lo, hi = min(gaps), max(gaps)
        if lo < 290:
            print(f"KA-STAMP: FAIL inter-beat gap too fast: min {lo} ms < 290 (the 300 ms sleep is not holding)")
            ok = False
        else:
            print(f"KA-STAMP: PASS {len(beats)} beats, counter advances, ms monotone, gap {lo}..{hi} ms (300 ms sleep holding)")
    return 0 if ok else 1

if __name__ == "__main__":
    sys.exit(main())
