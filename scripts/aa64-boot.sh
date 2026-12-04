#!/bin/bash
# P1-4 complete + P2-3: the AArch64 SECOND BOOT — the real kernel
# bring-up, not the smoke stub. One gate, SEVEN proofs, every one
# grepped and the semihosting exit REQUIRED (rc=0 — a hang fails):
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
#   6. EL0 (P2-3)  the aarch64 ring-3 twin: eret into EL0t (AP=0b11,
#                  DAIF clear), the canary + the x0-x3 scratch
#                  witnesses across svc #0x43 (they survive ONLY via
#                  the vector's frame), a tick serviced FROM EL0, then
#                  svc #0x44 — the handler repoints ELR/SPSR so the
#                  eret lands the kernel at the continuation
#   7. timer/P2-3  the CNTP physical timer (PPI 30) through the GICv2
#                  (gic-version=2 on the command line): three ticks,
#                  each IAR-acknowledged + EOIR-ended, the origin
#                  split from SPSR_EL1.M (0 = EL0t, 5 = EL1h) — the
#                  IRQ path live at BOTH levels
#   8. SMP/P2-4    -smp 2: PSCI 0.2 CPU_ON (HVC) wakes core 1 into a
#                  trampoline (the EL2->EL1 drop, its own stack, the
#                  shared tables on its own sysregs, its own VBAR);
#                  per-core GIC banks + its own CNTP (2 ticks); the
#                  IPI round trip through GICD_SGIR (SGI 1 out, SGI 2
#                  back); the join, then core 0 exits
#
# Build path: rustc's bundled LLVM (no aarch64 binutils exist here,
# none needed) + rust-lld. The full story (and the four live-found
# bugs: the PSCI dead-ends, the RW=0 reset trap, the T0SZ level
# miscount, the unaligned-block truncation) lives in
# examples/aarch64-boot/src/lib.rs's module doc.
set -u
cd "$(dirname "$0")/.."
QEMU=${AA64_QEMU:-/home/z/my-project/tools/aarch64-qemu/usr/bin/qemu-system-aarch64}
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

# R5: the REAL DEVICE — a virtio-mmio BLOCK device with a 64-KiB raw
# image whose sector 0 carries the aa64 truth pattern (15-char magic +
# NUL, then the position byte for the rest of the 512). The kernel's
# virtio slice must read those exact bytes back — a planted success is
# impossible: the pattern is generated here, fresh, every run.
BLK_IMG=target/aa64-blk.img
python3 "$(dirname "$0")/gen_aa64_blk.py" "$BLK_IMG"
[ -s "$BLK_IMG" ] || { echo "AA64 BOOT: FAIL — the blk image generator"; exit 1; }

# R7-B (ADR-0065): the MODERN transport. The virt board's
# virtio-mmio defaults to force-legacy=true (the register file R5
# fought all session); -global virtio-mmio.force-legacy=false puts
# EVERY virtio-mmio transport on the board into the VIRTIO 1.0
# register file — the one the bring-up now speaks (qmax at 0x034,
# the split 64-bit queue addresses, QueueReady=1 at 0x038).
timeout 60 "$QEMU" -M virt,virtualization=on,gic-version=2 -cpu cortex-a57 -m 1G -smp 2 -nographic \
      -nic none -semihosting -kernel target/aa64-boot.elf \
      -global virtio-mmio.force-legacy=false \
      -drive id=aa64blk,if=none,format=raw,file="$BLK_IMG" \
      -device virtio-blk-device,drive=aa64blk > "$OUT" 2>&1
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
# P2-3: proof 6 — the EL0 round trip.
grep -qF "[AA64] timer armed: CNTP PPI 30 via the GICv2" "$OUT" \
  || { echo "AA64 BOOT: FAIL — the timer-armed marker missing"; ok=0; }
grep -qF "[AA64] EL0: entering via eret" "$OUT" \
  || { echo "AA64 BOOT: FAIL — the EL0-entry marker missing"; ok=0; }
grep -qF "[AA64] handler: svc #0x43 from EL0 served" "$OUT" \
  || { echo "AA64 BOOT: FAIL — the EL0 syscall marker missing"; ok=0; }
grep -qF "[AA64] handler: svc #0x44 - the EL0 return" "$OUT" \
  || { echo "AA64 BOOT: FAIL — the EL0-return marker missing"; ok=0; }
grep -qF "[AA64] EL0 round trip: canary read, tick witness, svc #0x43 reply + the x0-x3 witnesses verified at EL0, returned to EL1" "$OUT" \
  || { echo "AA64 BOOT: FAIL — the EL0 round-trip marker missing"; ok=0; }
# P2-3: proof 7 — the timer through the GIC, both levels.
grep -qF "[AA64] timer: ticks=0x0000000000000003" "$OUT" \
  || { echo "AA64 BOOT: FAIL — the three-tick marker missing"; ok=0; }
grep -qF "the IRQ path live at both levels" "$OUT" \
  || { echo "AA64 BOOT: FAIL — the both-levels IRQ marker missing"; ok=0; }
aa64_from_el0="$(sed -n 's/^.*from EL0: 0x\([0-9a-f]*\).*$/\1/p' "$OUT" | head -n1)"
if [ -z "$aa64_from_el0" ] || [ "$aa64_from_el0" = "0" ]; then
  echo "AA64 BOOT: FAIL — no tick was serviced FROM EL0 (witness=0 — the tick-through-user proof did not fire)"; ok=0
fi
# P2-4: proof 8 — the SMP foundation.
grep -qF "[AA64] psci: CPU_ON returned 0x0000000000000000" "$OUT" \
  || { echo "AA64 BOOT: FAIL — the PSCI CPU_ON SUCCESS marker missing"; ok=0; }
grep -qF "[AA64] core1: alive at EL1, MMU on" "$OUT" \
  || { echo "AA64 BOOT: FAIL — the core1-alive marker missing"; ok=0; }
grep -qF "[AA64] core1: SGI 1 received" "$OUT" \
  || { echo "AA64 BOOT: FAIL — the core1 IPI-receive marker missing"; ok=0; }
grep -qF "[AA64] IPI: core0 -> core1 (SGI 1) and back (SGI 2) - the round trip complete" "$OUT" \
  || { echo "AA64 BOOT: FAIL — the IPI round-trip marker missing"; ok=0; }
grep -qF "[AA64] core1 ticks: 0x0000000000000002" "$OUT" \
  || { echo "AA64 BOOT: FAIL — the core1 ticks marker missing"; ok=0; }
grep -qF "[AA64] SMP: 2 cores live" "$OUT" \
  || { echo "AA64 BOOT: FAIL — the SMP composite marker missing"; ok=0; }
# R7-B: proof 9 — the REAL DEVICE, end to end, on the MODERN
# transport. The read must return the script-generated truth
# pattern exactly (fresh every run — a planted pass impossible);
# a bring-up failure parks LOUD and the step code rides the line.
# F2/C1 (this round): the BLOCKED-2 era is OVER — the read is
# TRUTH-OK (the 1-byte inhdr fix; ADR-0065's full story). The gate
# now demands the real read; the old BLOCKED-2 acceptance is gone.
grep -qF "virtio-blk: sector 0 read TRUTH-OK" "$OUT" \
  || { echo "AA64 BOOT: FAIL — the virtio-blk sector-0 read is not TRUTH-OK (see ADR-0065)"; ok=0; }
grep -qF "backend read IOERR" "$OUT" \
  && { echo "AA64 BOOT: FAIL — the backend IOERR marker fired (see ADR-0065)"; ok=0; }
grep -qF "virtio-blk: bring-up FAILED" "$OUT" \
  && { echo "AA64 BOOT: FAIL — the virtio-blk bring-up failed LOUD (see ADR-0065)"; ok=0; }
grep -qF "[AA64] semihosting SYS_EXIT" "$OUT" \
  || { echo "AA64 BOOT: FAIL — the exit marker missing"; ok=0; }
if grep -qF "ERROR" "$OUT"; then
  echo "AA64 BOOT: FAIL — an ERROR marker fired"; ok=0
fi
if [ $ok -eq 1 ]; then
  echo "AA64 BOOT: PASS — EL2->EL1, MMU on, translation live, svc #0x42 caught,"
  echo "AA64 BOOT: PASS — demand map: abort -> install -> retry -> VA!=PA readback, exit 0"
  echo "AA64 BOOT: PASS — P2-3: the EL0 round trip (canary + x0-x3 witnesses + svc #0x43/#0x44)"
  echo "AA64 BOOT: PASS — P2-3: the timer through the GICv2 at both levels (from EL0: 0x$aa64_from_el0)"
  echo "AA64 BOOT: PASS — P2-4: the PSCI wake + the per-core MMU/GIC/timer + the IPI round trip (2 cores)"
else
  cat "$OUT"
  exit 1
fi
