# ADR-0046: the COW/slide hang — deterministic, not a tick race (E0-1b, OPEN follow-up deepened)

- Status: OPEN (deepened; the failure is now deterministic and reproducible on demand)
- Date: 2026-11-30
- Supersedes the "preemption race" mechanism theory of ADR-0038's finding
- Reproducer: `scripts/race-matrix.sh` + the forced-slide patch (below)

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

## The current best theory (unproven, named honestly)

A hard, position-dependent hang in the fork→child-first-run path —
something between `sys_fork`'s `stash_parked(child)` and the child's
first dispatch picks differently based on the physical placement of
the pool (e.g. an ordering assumption in the frame/pool indices, or
a parked-image slot computed from a physical address). It is
reproducible on demand, which makes the follow-up tractable — the
next step is bisecting the forced-slide value to the exact failing
boundary and tracing the child's first dispatch with per-step prints
inside `stash_parked`/`take_parked`.

## The engineering call (unchanged, now on better evidence)

The slide cap stays **8 MiB** — the verified-stable boundary; this
round's boots all PASS under it (including a fresh full `--verify`
with a live random slide after the revert of every diagnostic).
The full-range slide stays an OPEN follow-up that now owns a
DETERMINISTIC reproducer instead of a theory.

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
