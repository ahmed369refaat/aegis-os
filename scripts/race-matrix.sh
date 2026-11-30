#!/bin/bash
# E0-1b: the COW/init race matrix — force specific pool slides and
# boot the full verify lane on each, looking for the ADR-0038 map's
# FAILs. Usage: scripts/race-matrix.sh <slide_hex> ... (one per boot)
set -u
cd /home/z/my-project/aegis-os
export RUSTUP_HOME=/home/z/.rustup CARGO_HOME=/home/z/.cargo
export PATH="/home/z/.cargo/bin:/home/z/my-project/tools:$PATH"
export LD_LIBRARY_PATH=/home/z/my-project/tools/qemu-root/usr/lib/x86_64-linux-gnu

for SLIDE in "$@"; do
    # patch the draw to a FIXED value that yields this slide:
    # slid_pool_base(draw) with room R: pages = (draw % (R/4096+1))
    # so draw = slide_bytes (mod arithmetic gives exactly slide when
    # slide/4096 <= R/4096). We patch slide_draw = SLIDE directly.
    python3 - "$SLIDE" <<'PYEOF'
import sys
pages = int(sys.argv[1], 0)   # slide in PAGES (0 = no slide); draw=pages
p = 'kernel-x86_64/src/kmain.rs'
s = open(p).read()
s = s.replace('let slide_draw = rng::BOOT_POOL.next_u64();',
              f'let slide_draw = {pages}u64; // RACE-MATRIX forced slide', 1)
open(p, 'w').write(s)
PYEOF
    # remove cap for the full-range test
    python3 - <<'PYEOF'
p = 'kernel-x86_64/src/frames.rs'
s = open(p).read()
s = s.replace('    const SLIDE_CAP_BYTES: u64 = 8 * 1024 * 1024;',
              '    const SLIDE_CAP_BYTES: u64 = 512 * 1024 * 1024; // RACE-MATRIX full range', 1)
open(p, 'w').write(s)
PYEOF
    timeout 200 ./boot.sh --verify > "/tmp/race-${SLIDE}.out" 2>&1
    RC=$?
    V=$(grep -a "BOOT VERIFY" "/tmp/race-${SLIDE}.out" | head -1)
    SLID=$(grep -a "frame pool slid" "/tmp/race-${SLIDE}.out" | grep -oE "0x[0-9a-f]+ -> 0x[0-9a-f]+" | tail -1)
    ERR=$(grep -ac "KERNEL BUG\|ERROR: " "/tmp/race-${SLIDE}.out")
    echo "slide=${SLIDE} rc=${RC} ${V} | ${SLID} | errlines=${ERR}"
done
