#!/bin/bash
# P2-5 (ADR-0038): the KASLR gate — TWO boots, the slides MUST differ.
# One boot proves the slide mechanics (the entropy markers, the slid
# base, the canary — boot.sh's VERIFY set already fails a boot without
# them); only TWO boots prove the property KASLR exists for: the
# address is not knowable before the machine boots. A 1-in-~24k draw
# collision retries the pair ONCE (documented, not hidden); a second
# collision fails loudly.
set -uo pipefail
source /home/z/my-project/tools/env.sh
cd /home/z/my-project/aegis-os
mkdir -p target/kaslr-logs

slide_of() { # log -> slid base hex (no 0x)
  grep -a -oP '\[KASLR\] frame pool slid: 0x[0-9a-f]+ -> 0x\K[0-9a-f]+' "$1" | head -1
}

run_pair() {
  local tag="$1"
  local a b
  for i in 1 2; do
    pkill -9 -f qemu-system-x86 2>/dev/null; sleep 1
    if ! timeout 400 ./boot.sh --verify > "target/kaslr-logs/$tag-$i.log" 2>&1; then
      echo "KASLR: FAIL — boot $i of pair '$tag' failed (see target/kaslr-logs/$tag-$i.log)"
      return 1
    fi
    if ! grep -q "BOOT VERIFY: PASS" "target/kaslr-logs/$tag-$i.log"; then
      echo "KASLR: FAIL — boot $i of pair '$tag' did not verify"
      return 1
    fi
  done
  a=$(slide_of "target/kaslr-logs/$tag-1.log")
  b=$(slide_of "target/kaslr-logs/$tag-2.log")
  if [ -z "$a" ] || [ -z "$b" ]; then
    echo "KASLR: FAIL — a slide marker failed to parse (a=$a b=$b)"
    return 1
  fi
  if [ "$a" != "$b" ]; then
    echo "KASLR: PASS — boot 1 slid to 0x$a, boot 2 to 0x$b (different: the pool base is not knowable before boot)"
    return 0
  fi
  echo "KASLR: NOTE — pair '$tag' collided (0x$a twice); one documented retry"
  return 2
}

run_pair main
rc=$?
if [ $rc -eq 2 ]; then
  # The collision retry: one more pair, then the verdict is final.
  run_pair retry
  rc=$?
  if [ $rc -eq 0 ]; then exit 0; fi
  echo "KASLR: FAIL — the retry pair also collided or failed — the slide is not entropy-backed"
  exit 1
fi
exit $rc
