#!/usr/bin/env bash
# R6-C (ADR-0062): the SDK hygiene check — the vendor-facing crate
# must stay panic-free on vendor input and unsafe-free entirely.
# The lane runs this next to check_unsafe.sh; a violation is a FAIL,
# not a warning: a vendor's build error must never be a panic in our
# library.
set -u
cd "$(dirname "$0")/.."
fail=0

# 1. No unsafe anywhere in the SDK (the kernel's allowlist does not
#    name sdk/ — and never will: a vendor crate with unsafe is a
#    vendor crate that can corrupt a wire by hand).
n=$(grep -rn "unsafe" sdk/src/ | wc -l)
if [ "$n" != "0" ]; then
  echo "SDK HYGIENE: FAIL — unsafe in sdk/src ($n sites)"
  fail=1
else
  echo "SDK HYGIENE: unsafe — none (0 sites)"
fi

# 2. No unwrap/expect/panic on the API surface (the tests may use
#    them on the RESULT of a correct build, the library may not —
#    the tests.rs is excluded).
# Code sites only: strip // comments first (a doc comment saying
# "this crate never panic!s" is the point, not a violation).
n=$(for f in sdk/src/lib.rs sdk/src/domain.rs sdk/src/service.rs sdk/src/package.rs; do
      sed 's|//.*||' "$f"
    done | grep -cE "unwrap\(|expect\(|panic!|unreachable!|assert" || true)
if [ "$n" != "0" ]; then
  echo "SDK HYGIENE: FAIL — panic-class macro/call in the API surface ($n sites)"
  fail=1
else
  echo "SDK HYGIENE: panic-class calls in the API surface — none"
fi

# 3. Zero dependencies (the supply-chain discipline: a vendor SDK
#    must build with no lock on our tree).
deps=$(awk '/^\[dependencies\]/{f=1;next} /^\[/{f=0} f && NF' sdk/Cargo.toml | wc -l)
if [ "$deps" != "0" ]; then
  echo "SDK HYGIENE: FAIL — a dependency in [dependencies] ($deps)"
  fail=1
else
  echo "SDK HYGIENE: dependencies — zero"
fi

[ "$fail" = "0" ] && echo "SDK HYGIENE: PASS"
exit "$fail"
