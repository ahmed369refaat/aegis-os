#!/bin/bash
# P1-4, complete: the AArch64 SECOND BOOT — the real kernel bring-up,
# not the smoke stub. One gate, five proofs, every one grepped and the
# semihosting exit REQUIRED (rc=0 — a hang fails):
#
#   1. EL2 → EL1   the virt loader's EL2 handoff, dropped via
#                  SPSR_EL2/ELR_EL2 + eret (HCR_EL2.RW=1 first — see
#                  the module doc for why trusting the reset was wrong)
#   2. MMU on      T0SZ=16, L0's single entry + L1's 1-GiB blocks
#                  (device nGnRE low GiB, normal WB identity RAM),
#                  built by RUST code, enabled by Rust asm!
#   3. translation the .data round-trip + every marker's own UART
#                  write through the device block
#   4. SVC #0x42   sync exception → the Rust handler (EC/imm
#                  verified) → eret → the round trip completes
#   5. demand map  store to an unmapped VA data-aborts; the handler
#                  reads FAR, installs the 1-GiB block (PA base
#                  0x40000000 — a 1-GiB VA→PA shift), retries; the
#                  readback through the identity map must return the
#                  stored pattern: VA≠PA, PROVEN
#
# Build path: rustc's bundled LLVM (no aarch64 binutils exist here,
# none needed) + rust-lld. The full story (and the four live-found
# bugs: the PSCI dead-ends, the RW=0 reset trap, the T0SZ level
# miscount, the unaligned-block truncation) lives in
# examples/aarch64-boot/src/lib.rs's module doc.
set -u
cd "$(dirname "$0")/.."
QEMU=/home/z/my-project/tools/qemu-system-aarch64
source /home/z/my-project/tools/env.sh 2>/dev/null || true

if [ ! -x "$QEMU" ]; then
  echo "AA64 BOOT: SKIP — no qemu-system-aarch64 in this toolchain (see tools/qemu-system-aarch64)"
  exit 0
fi

GCC_LD=/home/z/my-project/.toolchain/rustup/toolchains/1.100.0-x86_64-unknown-linux-gnu/lib/rustlib/x86_64-unknown-linux-gnu/bin/gcc-ld
rustc --edition 2021 --crate-name aa64_boot --crate-type=lib --emit=obj \
      --target aarch64-unknown-none-softfloat -O \
      "examples/aarch64-boot/src/lib.rs" -o "target/aa64-boot.o" \
      || { echo "AA64 BOOT: FAIL — assemble"; exit 1; }
"$GCC_LD/ld.lld" -T "examples/aarch64-boot/boot.ld" \
      -o "target/aa64-boot.elf" "target/aa64-boot.o" \
      || { echo "AA64 BOOT: FAIL — link"; exit 1; }

OUT=/tmp/aa64-boot.out
rm -f "$OUT"
timeout 60 "$QEMU" -M virt,virtualization=on -cpu cortex-a57 -m 1G -nographic \
      -nic none -semihosting -kernel target/aa64-boot.elf > "$OUT" 2>&1
qrc=$?
if [ $qrc -ne 0 ]; then
  echo "AA64 BOOT: FAIL — qemu rc=$qrc (expected the semihosting exit 0)"; cat "$OUT"; exit 1
fi
ok=1
grep -qF "[AA64] boot: EL2 entry, dropped to EL1 (eret)" "$OUT" \
  || { echo "AA64 BOOT: FAIL — the EL2->EL1 marker missing"; ok=0; }
grep -qF "[AA64] mmu on: T0SZ=16 1GiB blocks" "$OUT" \
  || { echo "AA64 BOOT: FAIL — the mmu-on marker missing"; ok=0; }
grep -qF "[AA64] vm round-trip: .data write/read-back ok" "$OUT" \
  || { echo "AA64 BOOT: FAIL — the vm round-trip marker missing"; ok=0; }
grep -qF "[AA64] handler: svc caught" "$OUT" \
  || { echo "AA64 BOOT: FAIL — the svc handler marker missing"; ok=0; }
grep -qF "[AA64] sync exception: svc #0x42 round trip complete" "$OUT" \
  || { echo "AA64 BOOT: FAIL — the svc round-trip marker missing"; ok=0; }
grep -qF "[AA64] handler: data abort VA=" "$OUT" \
  || { echo "AA64 BOOT: FAIL — the data-abort marker missing"; ok=0; }
grep -qF "[AA64] handler: installed the demand block" "$OUT" \
  || { echo "AA64 BOOT: FAIL — the demand-install marker missing"; ok=0; }
grep -qF "[AA64] demand map: retried store ok; readback through the identity map" "$OUT" \
  || { echo "AA64 BOOT: FAIL — the demand-map readback marker missing"; ok=0; }
grep -qF "VA!=PA proven" "$OUT" \
  || { echo "AA64 BOOT: FAIL — the VA!=PA proof missing"; ok=0; }
grep -qF "[AA64] semihosting SYS_EXIT" "$OUT" \
  || { echo "AA64 BOOT: FAIL — the exit marker missing"; ok=0; }
if grep -qF "ERROR" "$OUT"; then
  echo "AA64 BOOT: FAIL — an ERROR marker fired"; ok=0
fi
if [ $ok -eq 1 ]; then
  echo "AA64 BOOT: PASS — EL2->EL1, MMU on, translation live, svc #0x42 caught,"
  echo "AA64 BOOT: PASS — demand map: abort -> install -> retry -> VA!=PA readback, exit 0"
else
  cat "$OUT"
  exit 1
fi
