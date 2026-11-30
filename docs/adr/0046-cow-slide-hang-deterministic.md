# ADR-0046: the COW/slide hang — ROOT-CAUSED and CLOSED (E0-1b final)

- Status: **CLOSED** — the root cause was found, fixed, and the full-range slide is lane-proven
- Date: 2026-11-30
- Supersedes the "preemption race" mechanism theory of ADR-0038's finding
- Root cause: the frame-SHARE table's geometry stayed on the FIXED `POOL_BASE` while the pool itself slid

## What ADR-0038 claimed vs what this round proved

ADR-0038 shipped the slide capped at 8 MiB with the theory that a
**preemption tick racing the COW/init dispatcher determinism** broke
the workload on ~half the full-range slides (the non-monotonic
pass/fail map). E0-1b reopened it with modern tooling and the theory
did not survive:

1. **Forcing `pool_base = 32 MiB` reproduces the hang on EVERY boot**
   (deterministic — patch: `let slide_draw = 8192u64` in kmain +
   the cap widened; boots: 3/3 FAIL at 32 MiB, PASS at 0 MiB).
2. **Masking the LAPIC timer across the ENTIRE fork/CoW step does
   NOT cure it** — a tick race would vanish with the tick gone; this
   one does not.
3. **The QEMU `-d int` trace of the failing boot shows only TEN
   exceptions** — all accounted for (the deliberate selftests + the
   munmap probe). No crash, no stray #PF, no triple fault: the forker
   and its child simply NEVER EXIT.
4. **A scheduler runnable-list dump right after the storm step
   reports 0 entities** — no ghost domains leak into the cow step.
5. **`sys_fork` failure diagnostics never fire** (no ESRCH / EPERM /
   EAGAIN) — the fork itself SUCCEEDS.
6. **Dispatcher pick logging shows ZERO picks for the cow domains
   (27/28)** — the parent never reaches its post-fork yield, or the
   yield never sees the child as the fair pick.

## THE ROOT CAUSE (found this round, CLOSED)

**`FrameShares` was built once with the FIXED `POOL_BASE` (16 MiB)
while the frame pool itself slid.** The share table's `index()`
refuses any `pa` outside `[pool_base, pool_base + N*frame_size)` —
so the moment the slide pushed the pool past the OLD window's end
(slide > ~8 MiB of frames in use), every `shares.acquire(pa)` of a
slid-pool frame returned `NotHeld`, `clone_for_fork` failed with
`ShareLimit`, `sys_fork` returned **-ENOMEM**, and the parent blob
(rax < 0 → the parent path, `test rax,rax` does not distinguish a
negative errno from a child id) ran on ALONE: no child existed, the
post-fork yield found no alternative, both "exits" never arrived,
and the drain hung. The ADR-0038 "tick race" and this round's
earlier "dispatcher determinism" theories were both WRONG — the
evidence chain that nailed it:

1. `[27DIAG]` per-syscall logging: the parent did mmap → FORK →
   YIELD → EXIT — all four — and the CHILD never issued a single
   syscall (it was never created).
2. The yield logged `NO ALTERNATIVE` — `pick_next` saw only the
   parent; the child was never registered.
3. The fork's return was printed: **18446744073709551604 = -12 =
   -ENOMEM** — the typed ENOMEM from `clone_for_fork`'s
   `ShareLimit` rollback.
4. Slides below ~8 MiB kept the pool's in-use frames inside the old
   window, so `acquire` kept succeeding by ACCIDENT — which is
   exactly why the 8-MiB cap looked "stable".

## THE FIX

1. `FrameShares::set_pool_base(pool_base)` (core, typed, fail-closed
   on a misaligned base) retargets the table's geometry.
2. `context::set_share_pool_base` (kernel side, bring-up only).
3. kmain calls it RIGHT AFTER creating the slid pool — before any
   ring-3 run can share a frame; a misaligned base halts loudly.
4. The 8-MiB `SLIDE_CAP_BYTES` is LIFTED to the full direct-map
   room (512 MiB), and the bound test now pins the new cap.

## PROOF (all this round's boots)

- Forced slides 16 MiB and **32 MiB (the worst historical failure)**:
  `cow: fork shared, 2 CoW copies served, both exits clean` + the
  ADR-0031 forge proof passes + **BOOT VERIFY: PASS**.
- Matrix at 48/64/80/96 MiB: **4/4 PASS**.
- Natural random draw: `0x1000000 -> 0x5ca0000` (~77 MiB slide, far
  past the old cap) — full `--verify` PASS with the RCX/R11 storm
  intact (`iretq=8567`).
- Host: 345/345 (the slide-bound test updated to the new cap);
  clippy `-D warnings` clean.

## The lesson (for the ledger)

A KASLR feature that moves a physical region must move EVERY data
structure that encodes that region's geometry — the share table was
the one that encoded `POOL_BASE` as a constant while the pool moved.
The "works at small slides" behavior was the accident (the old
window still covered the in-use frames), and it is the same shape of
bug as ADR-0038's own finding #1: a constant that outlived its
assumption.

## Reproducing

```bash
# 1. patch kmain: let slide_draw = 8192u64;  (32 MiB slide)
# 2. patch frames.rs: SLIDE_CAP_BYTES = 512 MiB
# 3. ./boot.sh --verify   → [M3] cow: ERROR: parent_ok=0 child_ok=0 copies=0
# (scripts/race-matrix.sh automates a matrix; the slide value is in PAGES)
```

## Files

- `kernel-x86_64/src/frames.rs`: the slide-cap comment carries the
  deepened finding (what was ruled out and how).
- `scripts/race-matrix.sh`: the matrix runner (kept for the follow-up).
