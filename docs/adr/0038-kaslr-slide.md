# 0038 — boot entropy + the KASLR slide (capped): the pool goes live, the determinism assumption breaks

- **Status**: Accepted (P2-5)
- **Date**: 2026-11-29
- **Follows**: the P0/P1 entropy-pool slice (`kernel-x86_64/src/rng.rs` — "the
  ChaCha20 CSPRNG that reads from it (and the KASLR that depends on
  that) is the documented next slice"), ADR-0037

## Context

The P2-5 ledger row said: "no KASLR slide, no UEFI stub, Secure Boot
not claimed". The entropy pool module existed — pure, host-tested
(splitmix64 avalanche/determinism pinned by structural tests) — but
**nothing called it**: `BOOT_POOL` had zero callers, so every random
number this kernel ever produced was still a constant. A UEFI stub
and Secure Boot need firmware + a signing chain this sandbox does not
have; the KASLR slide was the honest, provable slice.

## What shipped

1. **The entropy wiring (the pool goes live).** kmain's step 2.5, before
   the frame-pool claim: RDSEED first (seed quality, may be absent),
   RDRAND ×8 with its documented bounded retry, and the TSC for
   decorrelation — all folded into `rng::BOOT_POOL`, the health
   counters printed:

   ```
   [KASLR] entropy: rdseed+rdrand+tsc sources=10 pool mixes=10 draws so far=0
   ```

   QEMU's TCG answers RDRAND from the host's RNG (ten sources mixed
   on every boot this round — the "sources" line is the diagnosable
   health feed: a boot with dead sources would say so).

2. **The slide (capped).** A pool draw picks a page-granular offset for
   the frame pool's base — the address that was the constant 16 MiB
   (0x1000000) on every boot since M1. The whole 16-MiB region — every
   frame every domain gets — moves:

   ```
   [KASLR] frame pool slid: 0x0000000001000000 -> 0x000000000137b000 (16 MiB region, page-granular, bounded by low RAM top 0x0000000007fdf000)
   [KASLR] decorrelation: 0x... != 0x... - the pool is not a constant
   [KASLR] first frame 0x000000000137b000 canary 0x4b41534c52443031 ok through the direct map
   ```

   The first frame takes a canary through the direct map and gives it
   back whole; the frame is re-scrubbed so the workload starts on
   clean pages exactly as before. The slide's math is pure and
   host-tested (bounds, alignment, variance, the no-room fallback).
   **The cap: 8 MiB (2048 page positions, 11 bits)** — see the finding.

3. **The two-boot gate.** `scripts/kaslr-gate.sh` (the 13th gate):
   boots the acceptance machine twice, both must `BOOT VERIFY: PASS`,
   and **the two slid bases must differ** — the cross-boot variance
   one boot cannot prove. A 1-in-2048 collision retries the pair once
   (documented, not hidden); two collisions fail. boot.sh's VERIFY
   set gained the KASLR markers: a boot that slides nothing fails the
   lane.

## The live finding of the round (found the hard way)

**The full-range slide broke the workload on roughly half the slides —
and the pass/fail map is not a region.** Fifteen bisect boots:

| pool base (MiB) | 16 | 28 | 29 | 30 | 31 | 32 | 35.4 | 43.7 | 48 | 72 | 85 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| verdict | PASS ×3 | PASS | PASS | FAIL ×3 | FAIL ×2 | FAIL | PASS | PASS | FAIL | FAIL | FAIL |

[35.4, 51.4) passes while [30, 46) fails — overlapping ranges with
opposite verdicts: **no physical region, no fixed structure, no
collision.** The QEMU-level fault trace (`-d int`) shows the mechanism:
the forker's COW write fault fires (the fork machinery is alive), then
a CPL=3 fault at CR2 = `pa_to_va(0)` — a null physical address
handed into user state — and the domain's exit never lands in the
completed mailbox. A different step (the init domain, `exit=96` = "the
shell fork refused, or execve refused") breaks at other slides.

**The diagnosis: a latent preemption race in the COW/init steps'
dispatcher determinism.** The COW test's own comment names it: *"the
parent yields right after the fork (deterministic — **a tick stealing
the child mid-run would race the exits**)..."*. The preempt tick's
phase relative to the fork's parent-yield/child-run sequence is a
deterministic function of the boot's instruction stream; a far slide
shifts the stream (the TLB/direct-map access patterns) enough to land
the tick in the race window on some slides and outside it on others —
hence the non-monotonic map. The zero slide (the original layout)
carries 140+ green pre-KASLR boots: the race was always there, dormant,
and KASLR's timing perturbation is what exposed it.

**The engineering call:** a security feature that makes the system
~50%-flaky is not shippable, and the race lives in the fork/exit
machinery — a fix is its own slice. The slide therefore ships
**capped to [0, 8 MiB)** — a range verified stable across this round's
boots (the three capped random-slide boots: three distinct slides,
three PASSes, and the full matrix below) — and the full-range slide
plus the dispatcher determinism fix stay an **OPEN follow-up** on the
ledger, with the pass/fail map and the fault trace as the reproducer.

## What is NOT claimed

No kernel-image self-relocation (the slide moves the frame pool, not
the kernel image — the image still loads at its fixed 2..6-MiB window);
no VA-space randomization; no ChaCha20 CSPRNG (splitmix64 is a mixer,
as the pool's doc says); no UEFI stub, no Secure Boot, no measured
boot; two draws differ but the pool is not a cryptographic primitive;
and the 8-MiB cap is an honest stability boundary, not a design goal —
the follow-up row owns the rest of the range.

## Proof

`cargo test -p aegis-kernel frames::` (the slide math: no-room
fallback, bounds + alignment + the cap, variance). `boot.sh --verify`:
the KASLR marker set greped as part of the VERIFY verdict. The
`kaslr` gate: two boots, both PASS, the slides differ. Three
consecutive capped random-slide boots: three PASSes at three distinct
slides. The full matrix: 7/7 lanes `BOOT VERIFY: PASS` with the new
greps, 13/13 gates green.
