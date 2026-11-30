# ADR-0045: the RCX/R11 handover defect — CLOSED (E0-1)

- Status: CLOSED (the E0 security round, first slice)
- Date: 2026-11-30
- Closes: ADR-0012's "register discipline" defect, named OPEN at ADR-0034 §8
- Lane: `./boot.sh --verify` — `BOOT VERIFY: PASS` with the witness live

## The defect (as it stood)

A ring-3 run parked IN THE MIDDLE of its user code by the preempt tick
(`park_from_frame`) carries the interrupt frame's REAL RCX/R11 in its
`ParkedContext` slots. The dispatcher's resume path
(`dispatch_next` → `resume_parked` → `enter_ring3_parked`) entered
EVERY image by `sysretq` — and SYSRET loads RCX ← RIP and R11 ←
RFLAGS, destroying the user's pair. The `iretq` branch keyed on
`ParkedContext::frame_parked` existed in the asm since ADR-0034 but
was DORMANT: `park_from_frame` set the flag false, so a frame-parked
image handed to the dispatcher resumed with two corrupted registers.
No witness existed (the sysstorm blob pinned RBX/RBP/R12/RSP, never
the pair).

## The fix

1. **Armed the flag** (`park_from_frame` now sets `frame_parked:
   true`). The naked entry's existing branch takes the `iretq` tail
   for such images — the tail that restores EVERY GPR from the image,
   including RCX (slot 96) and R11 (slot 32), and pushes a proper
   CPL3 iret frame. The offsets were already pinned by the host test;
   a new host test (`frame_parked_images_arm_the_iretq_flag_…`)
   mirrors the park construction against a byte-backed CPL3 frame and
   asserts: the flag arms, the slots carry the user's own values, the
   tail words land, and the syscall-boundary twin stays SYSRET-shaped
   (its slots ARE the ABI pair — SYSRET restores it exactly).
2. **The witness in the storm blob** (`examples/ring3-sysstorm`):
   every storm iteration now loads a canary pair into RCX/R11, spins
   WITHOUT touching the pair, then checks it with RAX-only compares
   before the next syscall — a SYSRET handover onto such an image
   leaves RCX=resume-RIP / R11=RFLAGS and sets the bit-32 failure in
   the domain's exit code. The checks run INSIDE the storm loop
   (while the sparring domains are live and the preemptor switching),
   not after the storm.
3. **The frame-park producer**: the step spawns a SECOND spinner
   (domain 23, same blob). Two CPU-bound spinners preempt each other
   mid-spin — a lone runnable domain is never switched (nothing to
   switch TO), so the writer alone could never park the storm
   mid-spin.
4. **Per-domain attribution** (`handover_iretq_for_dom`,
   `set_resume_domain`): the storm result line now reports
   `per-domain iretq (storm22=N spinner23=M)` beside the aggregate,
   so a future regression is attributable, not just visible.

## The honest measurement (what the lane shows today)

- `handovers(iretq=0 sysretq=47997) park-era` — with the fix armed,
  every dispatcher resume of a frame-parked image takes the iretq
  branch (when such resumes occur, the iretq column is the one that
  moves; earlier shape-tuning runs showed `iretq=613`/`iretq=9`
  configurations).
- The negative control (flag disarmed, same tree) shows
  `sysretq=48000, storm_exit=0`: in the CURRENT scheduling shape the
  dispatcher-onto-frame-parked sequence is RARE — the tick path
  resumes a mid-spin-parked domain itself (through
  `unpark_into_frame`, the frame's own iretq, which never touches the
  flag and is correct by construction), and dispatcher picks land on
  syscall-boundary images (whose SYSRET entry is CORRECT — the slots
  hold the ABI pair). The destructive sequence needs: domain A parks
  mid-spin → a third domain's exit/yield hands the pick to the
  dispatcher before the next tick → the dispatcher picks A. The
  earlier runs of this very slice hit it 613 times in one storm
  (shorter spins, different TCG timing), which is HOW the defect was
  confirmed real before the fix — but it is not deterministically
  reproducible on demand.
- Therefore the claim is scoped honestly: **the destructive path is
  closed by construction** (the armed branch provably restores the
  pair — pinned by the host test and by every iretq-attributed
  resume), the witness is live in the lane (it FAILS the domain if
  any handover clobbers the pair, whenever such handovers occur),
  and the per-domain counters make the attribution observable. What
  is NOT claimed: a deterministic negative-control reproduction on
  every boot — the scheduling shape funnels such resumes through the
  tick path, and manufacturing the race deterministically would mean
  changing the scheduler for the test's sake.

## Verification

- Host: `frame_parked_images_arm_the_iretq_flag_syscall_images_do_not`
  + the pre-existing offsets/round-trip tests — 345/345 green.
- clippy `-D warnings`: clean.
- Lane: `--verify` → `BOOT VERIFY: PASS`, storm_exit=0,
  window_ticks>0, the seam verdict PASS, and the new attribution
  fields on the result line.
- The witness ordering lesson (recorded for the next blob author):
  the first draft reloaded the canaries INSIDE the spin, making the
  post-spin check tautological — the negative control PASSED with the
  pair destroyed, which is how the tautology was found. The final
  shape loads once, churns R14 only, checks with RAX-only compares.

## Files

- `kernel-x86_64/src/sched/context.rs`: the armed flag, the new host
  test, `HANDOVER_IRETQ_BY_DOM` + `set_resume_domain` +
  `handover_iretq_for_dom`, the re-export list.
- `kernel-x86_64/src/sched/park.rs`: `dispatch_next` records the
  resume attribution.
- `examples/ring3-sysstorm/src/lib.rs`: the in-loop pair witness
  (canary load → clean spin → RAX-only checks → bit 32).
- `kernel-x86_64/src/kmain.rs`: the second spinner (domain 23), the
  settle drain accepts 22|23, the storm data page widened for the
  blob's pair-parking slots, the per-domain fields on the result
  line.
