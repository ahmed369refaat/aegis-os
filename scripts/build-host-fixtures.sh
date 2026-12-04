#!/usr/bin/env bash
# P1-1 (the security round): the ONE documented command that makes a
# fresh clone `cargo test --workspace`-able without boot.sh's full
# lane — the rustc citizen + the signed repo fixture (pkg-mkrepo, boot
# step [0g]) + the /bin/pkg manager image (step [0d]) + the
# pkg-caller blob (step [0f]).
#
# DETERMINISM (found live, red→green): the repo fixture embeds the
# TRACKED payload blobs (netcatd.bin, userland-hello.elf,
# rust-hello.elf, libaegis-test.elf) — the byte-exact host tests
# compare against exactly those bytes, so this script does NOT
# regenerate the gcc payloads by default (a local gcc rebuild
# drifted from the tracked bytes and the byte-exact assert failed:
# red). FORCE=1 regenerates the gcc payloads from source and then the
# fixture; that is a maintainer action and the results are committed
# together.
#
# Run from the workspace root:  ./scripts/build-host-fixtures.sh
set -euo pipefail
cd "$(dirname "$0")/.."

echo "==> [host] building the rustc citizen (ld -n pins the congruence)"
rustc --edition 2021 --crate-type=lib --emit=obj \
    --target x86_64-unknown-none -O "examples/userland-rust-hello/src/lib.rs" \
    -o "target/rust-hello.o"
ld -n -T "examples/userland-rust-hello/image.ld" \
    -o "kernel-x86_64/blob/rust-hello.elf" "target/rust-hello.o"
strip --strip-all kernel-x86_64/blob/rust-hello.elf
python3 scripts/check-citizen.py

echo "==> [host] building the signed repo fixture (pkg-mkrepo — TEST-ONLY seeds, TRACKED payloads)"
cargo build -p aegis-pkg --bin pkg-mkrepo --features signer
target/debug/pkg-mkrepo kernel-x86_64/blob/pkg-fixture

if [ "${FORCE:-0}" = "1" ]; then
    echo "==> [host] FORCE=1: regenerating the gcc payloads from source"
    gcc -ffreestanding -nostdlib -nostartfiles -static -O2 \
        -T "examples/userland-hello/hello.ld" \
        -o "kernel-x86_64/blob/userland-hello.elf" \
        "examples/userland-hello/hello.c" 2>&1 | grep -v "build-id" || true
    strip --strip-all kernel-x86_64/blob/userland-hello.elf
    gcc -ffreestanding -nostdlib -nostartfiles -static -O2 \
        -T "examples/userland-netcat/netcat.ld" \
        -o "kernel-x86_64/blob/netcatd.bin" \
        "examples/userland-netcat/netcat.c" 2>&1 | grep -v "build-id" || true
    strip --strip-all kernel-x86_64/blob/netcatd.bin
    gcc -ffreestanding -nostdlib -nostartfiles -static -O2 -mgeneral-regs-only \
        -T "userland/libaegis/libaegis.ld" \
        -o "kernel-x86_64/blob/libaegis-test.elf" \
        "userland/libaegis/libaegis.c" "userland/libaegis/libaegis-test.c" \
        2>&1 | grep -v "build-id" || true
    strip --strip-all kernel-x86_64/blob/libaegis-test.elf
    # The payload bytes changed — the fixture must follow them.
    target/debug/pkg-mkrepo kernel-x86_64/blob/pkg-fixture
    echo "    (gcc payloads + fixture regenerated — commit them together)"
fi

echo "==> [host] building the /bin/pkg manager image + the pkg-caller blob"
# CI's clean-clone job wants the REAL image present; any maintainer who
# wants the skipped positive halves of the host tests to run does the
# same. A fresh checkout's plain `cargo test --workspace` does NOT need
# them (ADR-0073's cfg gate + SKIP marker).
cargo build -p aegis-pkg --bin pkg --profile pkg-image --target x86_64-unknown-none
python3 scripts/check-pkg-image.py target/x86_64-unknown-none/pkg-image/pkg
strip --strip-all target/x86_64-unknown-none/pkg-image/pkg -o kernel-x86_64/blob/pkg.bin
# G2/B4 (the audit round): the keepalive service image — the same
# recipe boot.sh step [0c] uses (rustc --emit=obj + `ld -n`; the
# nmagic packing keeps the kernel inside its two-2-MiB window).
rustc --edition 2021 --crate-type=lib --emit=obj \
      --target x86_64-unknown-none -O "examples/ring3-keepalive/src/lib.rs" \
      -o "target/keepalive.o"
ld -T "examples/ring3-keepalive/keepalive.ld" \
   -o "kernel-x86_64/blob/keepalive.elf" "target/keepalive.o"

rustc --edition 2021 --crate-type=lib --emit=obj \
    --target x86_64-unknown-none -O examples/ring3-pkg-caller/src/lib.rs \
    -o target/ring3-pkg-caller.o
objcopy -O binary -j .text.ring3 target/ring3-pkg-caller.o \
    kernel-x86_64/blob/ring3-pkg-caller.bin
[ -s kernel-x86_64/blob/ring3-pkg-caller.bin ] || { echo "FATAL: pkg-caller objcopy failed"; exit 1; }

echo "==> [host] fixtures ready: cargo test --workspace compiles."
