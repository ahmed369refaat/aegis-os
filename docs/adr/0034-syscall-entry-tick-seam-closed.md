# 0034 — The syscall-entry tick seam, closed

- **Status**: Accepted (P2-1)
- **Date**: 2026-11-29
- **Revises**: ADR-0010 (the iretq verdict), ADR-0012 (register discipline at the
  parked handover), ADR-0019 (delivery windows), ADR-0030 (the corruption hunt,
  cross-referenced)

## Context

On this QEMU, `SYSCALL` enters CPL0 with IF=1. A timer tick that lands in the window between the
`syscall` instruction and the stub's `cli` builds a CPL0-origin interrupt frame *on the user stack*
(ADR-0010 found it live at `rip = syscall_entry + 2`). Until P2-1 the kernel dodged it by pausing
the periodic timer around every step that made syscalls at volume (`pause_ticks` /
`resume_ticks`), which is a workaround, not a seam: preemption was off exactly where a production
system needs it on.

## Decision

1. **IST policy as code, not convention.** `arch::ist_policy::ist_for` is the single table: every
   interrupt vector 32..=112 and 255 uses IST6 (moved out of `stubs.rs`'s private `const fn`,
   which no test could reach). A CPL0-origin tick therefore never touches the user stack — the
   frame lands on the IST6 stack.
2. **Four legal CPL0 tick shapes, nothing else.** `arch::fault_class::classify_cpl0_tick`
   classifies a tick whose frame says CPL0 as one of:
   - `StaleDrop` — a stale/empty LAPIC entry (the timer LVT masked): dropped, no switch;
   - `DeliveryKeep` — inside an ADR-0019 delivery window: kept, no switch;
   - `EntryWindowKeep` — `rip` inside the syscall entry stub's captured window
     ([LSTAR, the post-sanitize instruction]): KEPT on IST6, no switch, no user-stack write;
   - `IdleKeep` — the CPU is in the guarded idle loop (ADR-0023 D7): kept, wake pass runs.
   Anything else is `KernelBug` → the loud P1-1 forensics halt. The classifier is pure and
   host-tested.
3. **The entry window is kept, not paused.** With the frame on IST6 the window tick is just a
   timer interrupt that returns through `iretq` to the stub; nothing in the stub has been
   executed yet, so there is no half-updated user state to corrupt. Counters split the window
   into `before_swapgs` (rip == LSTAR, nothing executed) / `after_swapgs`; each kept tick prints
   its full evidence line (rip offset, frame address, `on_ist6`, the frame's cs — the STAR's
   kernel CS, the half-transitioned state — rflags, the user RSP the stub carried last).
4. **Delivery windows run with the timer unmasked.** `preempt::open_delivery` /
   `close_delivery` (called from `irq.rs`'s two delivery waits, `drvstack/irq.rs`'s spin window
   and `drvstack/tcpip.rs`'s run window) mark the window; ticks inside are `DeliveryKeep`. The
   `delivery_keeps` counter measures a window's tick traffic (the plain tick counter only
   advances on CPL3-origin ticks, which cannot land while the kernel spins inside its own
   window).
5. **Fast periodic cadence for the proof.** `lapic::set_periodic_count` /
   `lapic::periodic_count_for` (1/64 of the 500 000 fallback count = 7812 counts on this QEMU;
   TSC-deadline machines get the interval divided instead) run the proof at a fast cadence so
   the storm meets hundreds of ticks; the kernel clock divisor itself is unchanged
   (25 000 000 cycles), restored right after the storm.
6. **The workaround is gone.** `pause_ticks` / `resume_ticks` are deleted — no definition, no
   caller. The only remaining mentions are comments explaining what is no longer done.
7. **Flat-level child exits settle, then hand the CPU back through the dispatcher.** The
   preemptor can switch a flat-launched PARENT to its fork-parked CHILD before the parent ever
   blocks (the tick path rewrites the interrupt frame in place — the resume chain, and with it
   the depth bookkeeping, never changes). The child's exit then arrives at chain depth 0 with a
   LIVE parent (`Kernel::parent_can_reap`). Two failure signatures came from mishandling it:
   returning the exit raw to kmain's launch label surfaced as the step's own domain exiting
   ("[M3] init: ERROR: dom=107 exit=7", q35-noiommu), and settling it into the mailbox WITHOUT
   handing the CPU back stranded the parent parked-runnable while kmain's step drain consumed
   the child's entry out from under the parent's wait4 ("[M3] linux-abi: ERROR: dom=105
   exit=7"). `sched::park::exit_resume` (SYS_EXIT's arm) therefore settles through
   `settle_exit` — one shared code path with `dispatch_next`'s settle: the completed mailbox
   with the K23 accounting facts, `preempt::on_exit`, `wake_parent_waiter` — and then STARTS the
   nested dispatcher, which picks the parent, whose wait4 consumes the entry; the parent's own
   exit returns to the dispatcher, which unwinds to kmain with only the parent's exit left to
   drain. This is stack-safe exactly because SYS_EXIT's arm runs on the SYSCALL kernel stack,
   where `park_current_from_syscall → dispatch_next` already proves the depth discipline (the
   dispatcher's frames sit below the arm's; the parent's later syscalls reuse only the top
   region). The CPL3 fault branch calls `sched::park::fault_exit_resume` instead — the
   IST6-safe twin: settle-only, return to the launcher, NEVER a dispatcher (this path arrives
   on the IST6 stack, and IST6 cannot nest — ADR-0030: a dispatcher there would idle on the
   very stack every interrupt re-enters). A handover parked inside the exit path's own frames
   was tried on the fault path and broke lanes — the fault path stays settle-only.
8. **Frame-parked images and the RCX/R11 handover defect — CLOSED by ADR-0045 (E0-1): the `iretq` branch is ARMED (`park_from_frame` sets the flag), the storm blob witnesses the pair in-loop, and the per-domain attribution counters report on the lane.** (Historical text:) A run parked in
   the middle of user code by the tick path carries the interrupt frame's RCX/R11; the parked
   entry (`enter_ring3_parked`) is SYSRET-only, so a handover into such an image through
   `resume_parked` destroys RCX (← RIP) and R11 (← RFLAGS) — the defect ADR-0012 documented as
   "register discipline". An `iretq` branch keyed on `ParkedContext::frame_parked` (offset 160,
   size 21 × 8, pinned by the offsets host test) is in the asm but DORMANT:
   `park_from_frame` sets the flag false — the tick path's own resume (`unpark_into_frame` →
   the frame's iretq) is the proven route for frame-parked runs, and the parked handover's
   SYSRET price stays a NAMED, OPEN defect rather than a silently changed entry. Arming the
   branch needs the image's RCX/R11 slots proven to carry the user's values on every handover
   path first. The flag, the branch, the offsets test and the handover-kind counters
   (`handover_resume_counts`: sysretq vs iretq entries) stay as the seam.
9. **The dispatcher's parked case must keep looping.** `dispatch_next` continues unconditionally
   after `resume_parked` returns. An earlier refactor of this code dropped that `continue` for
   the "resumed run parked again" case, which fell through to the unwind with both runs still
   parked-runnable and surfaced in kmain as `neither the run slot nor the completed mailbox
   advanced`. Recorded here so the next refactor does not repeat it (ADR-0028's rule: an inner
   park returns to its own level's loop).

## Proof (markers, lanes, host tests)

- `[P2-1] window-keep selftest: failed=0 (11 cases: the classifier shape table, the live LSTAR +
  captured window, the IST6 policy table for the interrupt range, the delivery flag clear
  outside a window, the timer live and unmasked)` — runs at boot on the live machine state.
- `[P2-1] sysstorm: timer LIVE at 1/64 cadence (mode=periodic count=7812 counts, normal=500000,
  kernel tick interval 25000000 cycles) — no pause_ticks in this step`
- `[P2-1] sysstorm round 1: domain 22 makes 24000 yield excursions, writer 21 parked beside it`
- `[P2-1] tick in the syscall-entry window: rip=lstar+0x… (before swapgs) frame=0x… on_ist6=1
  cs=0x30 rflags=0x10202 user_rsp=0x… — KEPT (no switch, no user-stack write)` — the first few,
  printed per kept tick.
- `[P2-1] sysstorm round 1: storm_exit=0 writer_exit=0 user_state=intact (callee-saved canaries
  + 32 stack sentinels + rsp — verified by the domain itself; exit 0 only if every check
  passed)` — the `ring3-sysstorm` blob verifies its own RBX/RBP/R12 canaries, 32 stack
  sentinels and RSP, and exits 0 only if all survived.
- `[P2-1] delivery-window keep: 1 spin window(s) of … cycles under the fast cadence took 2
  timer ticks (kept, never switched on) — no halt`
- `[P2-1] sysstorm result: rounds=1 yields=24000 ticks=611…651 window_ticks=7…9
  (before_swapgs=7…9 after_swapgs=0) deferred_switches=0 stale_drops=0 handovers(iretq=0
  sysretq=365…366)` and `[P2-1] sysstorm result: preempt switches during the storm=364…365 —
  cadence restored to 25000000 cycles`
- `[VERDICT] P2-1 ENTRY-SEAM: PASS — …` and `[VERDICT] M2-W2 PREEMPTION: PASS` on the same
  boot, with `BOOT VERIFY: PASS` after them; `boot.sh`'s verify block greps every P2-1 marker
  (and fails if `window_ticks` parsed as 0 — the seam must be exercised, not just present).
- Lanes: `--verify-q35-noiommu` (twice: the flat-level child-exit race's coin flip now closed
  by §7), `--verify-q35`, and the rest of the matrix + the 12 `scripts/gates.sh` gates —
  recorded in `docs/DRIVER-STACK-CHECKLIST.md`'s "P2 — status ledger" and the session report.
- Host tests (829 across the workspace): the classifier shape table and precedence
  (`adr0034_tick_tests`), the IST policy table (`arch::ist_policy`), `periodic_count_for`
  (`p21_cadence_tests`), `parked_context_offsets_match_the_asm_table` (now pinning `ss` at
  19×8, `frame_parked` at 20×8, `size_of::<ParkedContext>() == 21 * 8`, the r11/rcx slots),
  `a_fresh_image_enters_by_sysret_a_frame_parked_image_flags_iretq`, and the whole P1 suite
  unchanged. Clippy `-D warnings` clean on both crates.

## What this ADR does not claim

- The RCX/R11 handover defect (ADR-0012) was OPEN here — §8 — and is CLOSED by ADR-0045: the
  blob now pins the pair too (in-loop, RAX-only checks), the branch is armed, and the counts
  are per-domain on the result line. (Historical:) The `ring3-sysstorm` blob pinned
  RBX/RBP/R12 canaries, 32 stack sentinels and RSP, not RCX/R11; no witness existed for the
  parked handover's register contract beyond ADR-0012's documentation.
- Ticks are kept inside the entry window; a *switch* out of it is still forbidden by design
  (the four shapes above). That is attenuation, not a limitation to lift later.
