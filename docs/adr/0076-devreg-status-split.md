# 0076 — SYS_DEVREG's status rides R10; the value is data again

- **Status**: Accepted (RED→GREEN; the boot lane PASS with all 8
  drivers converted)
- **Date**: 2026-12-03
- **Fixes**: PART 1 item 4 (the security round)

## Context
The reply was ONE u64: value for a read, 0 for a write, u64::MAX for
every refusal. A genuine all-ones register read ("device removed" —
real hardware's float value, QEMU's hot-unplug model) is
INDISTINGUISHABLE from a refusal: a driver polling such a register
aborts a live device or loops retrying a closed channel.

## Decision
1. `devreg_serve_status` (the core) returns `(status, value)`:
   status 0 = served, 1 = refused. The single-word `devreg_serve`
   stays as an in-crate compat view for the existing tests.
2. The SYS_DEVREG arm threads the status into the in-flight frame's
   OFF_R10 slot (`write_frame_word`) — the naked entry restores R10
   from the frame before SYSRET, so ring-3 reads ITS OWN reply's
   status from R10; RAX carries only the value.
3. All 8 ring-3 drivers (ahcid, e1kdom, gpud, hdad, nvmed,
   rogue-drv, vblk, vnetd): every `cmp rax, -1; je/jne` refusal
   check (25 sites) became `test r10, 1; jne/je` (branch polarity
   preserved). errno comparisons (`cmp rax, -EFAULT`) untouched —
   they are a different contract.

## Evidence
- RED: `a_genuine_all_ones_read_is_served_not_refused` could not
  even compile (no status view existed) — the old contract provably
  could not express the distinction.
- GREEN: 8/8 ipc_mmio tests (incl. the two new ones); kernel 380/0;
  `./boot.sh --verify` — BOOT VERIFY: PASS with the converted blobs.
