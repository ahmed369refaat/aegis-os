#!/usr/bin/env bash
# check-launch-readiness.sh — G6/D2 (the audit round): the launch
# checklist, EXECUTABLE. Every GO item maps to the lane/grep/host-test
# that proves it; this script runs each proof and prints the verdict
# table. A GO that cannot show its marker here is a NO-GO, loudly.
#
# The checklist's rule (LAUNCH-LEDGER's own): a claim without a proof
# link is a lie. This script is the link, run.
#
# Usage: bash scripts/check-launch-readiness.sh [--quick]
#   --quick  skip the QEMU lanes (host tests + file greps only) —
#            the CI-shaped smoke; the full run is the default.

set -u
cd "$(dirname "$0")/.."
QUICK=0
[ "${1:-}" = "--quick" ] && QUICK=1

pass=0; fail=0
declare -a ROWS

row() {
  # row <item> <verdict> <detail> — one printable table line.
  ROWS+=("$(printf '%-42s %-4s %s' "$1" "$2" "$3")")
  if [ "$2" = "GO" ]
  then
    pass=$((pass+1))
  else
    fail=$((fail+1))
  fi
}

host_check() {  # host_check <name> <cargo-crate>
  # A fresh clone has no fixtures (blob/pkg-fixture is a BUILD
  # product — the clean-clone contract, ADR-0073); the core's tests
  # read the signed repo fixture. Build them once, quietly, then run
  # the suite: the checklist must be green from a bare checkout.
  local name="$1" crate="$2" out fixtures
  fixtures=$(bash scripts/build-host-fixtures.sh 2>/dev/null | tail -1)
  out=$(RUST_MIN_STACK=16777216 cargo test -p "$crate" 2>&1 | grep -E "^test result" | head -1)
  if echo "$out" | grep -q "0 failed"; then
    row "$name" "GO" "$out (last line)"
  else
    row "$name" "NO-GO" "cargo test -p $crate failed: $out"
  fi
}

echo "== AegisOS launch readiness — $(date -u +%Y-%m-%dT%H:%MZ) =="
echo

# ── 1. The policy core (host) ──────────────────────────────────────
host_check "policy core: cargo test -p aegis-os" aegis-os ""

# ── 2. The kernel's own suite (host) ───────────────────────────────
host_check "kernel: cargo test -p aegis-kernel" aegis-kernel ""

# ── 3. The pkg suite + the SDK twins (host) ────────────────────────
host_check "pkg + SDK twins: -p aegis-pkg" aegis-pkg ""

# ── 4. The SDK's own suite (host) ──────────────────────────────────
host_check "SDK: cargo test -p aegis-sdk" aegis-sdk ""

# ── 5. The vendor demo still runs its path (host) ───────────────────
if (cd examples/vendor-demo && cargo run -q --offline >/dev/null 2>&1); then
  row "vendor demo: runs end to end" GO "examples/vendor-demo (G6/D1)"
else
  row "vendor demo: runs end to end" NO-GO "cd examples/vendor-demo && cargo run"
fi

# ── 6. The blobs the kernel embeds exist and are non-empty ──────────
for b in ring3-sh.bin pkg.bin keepalive.elf ring3-init.bin; do
  f="kernel-x86_64/blob/$b"
  if [ -s "$f" ]; then
    row "blob $b present" GO "$(stat -c '%s bytes' "$f")"
  else
    row "blob $b present" NO-GO "missing/empty — run scripts/build-host-fixtures.sh"
  fi
done

# ── 7. The frozen ABI doc + the ADR set exist (the paper proof) ─────
for d in docs/ABI-VERSION.md docs/adr/0061-abi-freeze-v1.md docs/LAUNCH-LEDGER.md; do
  [ -s "$d" ] && row "doc $d" GO "present" || row "doc $d" NO-GO "missing"
done

# ── 8. The QEMU lanes (the boot markers; skipped under --quick) ─────
if [ "$QUICK" = "0" ]; then
  lanes=("verify:the full driver lane" "verify-product:PID 1 + the three services"
         "verify-smp:SMP real work" "verify-shell:the console session")
  for spec in "${lanes[@]}"; do
    lane="${spec%%:*}"; label="${spec#*:}"
    log="target/lane-logs/$(echo "$lane" | tr -cd 'a-z-' | sed 's/verify-//;s/^verify$/verify/').log"
    if ./boot.sh "--$lane" >/dev/null 2>&1; then
      row "lane --$lane ($label)" GO "BOOT VERIFY: PASS"
    else
      row "lane --$lane ($label)" NO-GO "lane red — see $log"
    fi
  done
else
  echo "(--quick: the QEMU lanes skipped — run without it for the full table)"
fi

echo
printf '%s\n' "${ROWS[@]}"
echo
echo "GO: $pass   NO-GO: $fail"
[ "$fail" = "0" ] && echo "LAUNCH READINESS: PASS" || { echo "LAUNCH READINESS: FAIL"; exit 1; }
