# ADR-0030: The preemption-depth register-corruption hunt — round X's "reproduction" was an artifact; round Y pinned the real bug it exposed (RESOLVED for the delta; the original flake remains OPEN)

## Status

**SOLVED (round Z2, 2026-11-23 third session): the third shape's
mechanism IS the original flake's — an interrupt delivered in the
SYSCALL-entry window (after SYSCALL switched CPL0 but before the
stub switched RSP off the user stack) pushes its interrupt frame
ONTO THE USER STACK; the CPU's push is a supervisor write to a user
page and SMAP faults it (err=3, cr2 = the stack page's top qword,
rip = the entry's first instruction — every observed signature,
including the two-year mystery rip=swapgs). The forensics dump
caught it live (rcx/r11 = the SYSCALL ABI pair, cr2 = 0x408ff8).
The fix: IST6 for the whole interrupt family (32..=112, 255 — the
unconditional kernel-stack switch) + `cli` at exception_common's
head (IST6 cannot nest). The TTY's new UART IRQ made the window
reproducible-on-demand; the original ~1-in-5 flake was the LAPIC
timer hitting the same window. — Round X's own history: its
"reproduction on demand" was an instrument artifact — three shapes now
on record (the CoW-demo stall, the mode-13 wait4 loss, and the S5
session's CPL0-fault-in-grants) — with the tick-density lead
REFUTED, the third shape's quick-draw theories all REFUTED by
static analysis (round Z below), and the hunt's eyes merged: every
KernelBug halt now carries full #PF forensics.**

## Round Z (2026-11-23, second session): the quick-draw theories die; the eyes go in

Static analysis of the third shape's frame (`rip = syscall_entry's
swapgs`, `cs = 0x30`, `err = 3`, `cr2 = 0x408ff8`) against the
flake-era build (31e972a — the address verified by disassembly, not
assumed):

- **The swapgs-to-cli interrupt window cannot exist.** SYSCALL
  applies the FMASK (IF|TF|DF) atomically at the transition — the
  entry runs with IF=0 from its first instruction; the stub's `cli`
  is belt-and-braces, not the barrier. No tick can land inside the
  entry.
- **A parked run cannot resume at CPL0.** Every ring-3 return path
  (`enter_ring3`, `enter_ring3_parked`) uses `sysretq`, whose CS
  comes from the STAR user arithmetic (0x2b) — a corrupted
  `ParkedContext.cs` is inert. The only `iretq` is the tick path's,
  from a CPL3 frame.
- **A double-swapgs cannot write user memory.** The kernel has no
  gs-relative addressing at all: `PerCpu::get()` reads the MSR (a
  register read, immune to which side of the swap pair is active);
  SYSCALL_RSP/SYSCALL_FRAME and the stub's saves are RIP-relative.
- **The stub never writes user memory.** The full disassembly of
  `syscall_entry`: swapgs, cli, six RIP-relative saves into kernel
  .bss, the RSP switch, eleven pushes onto the kernel stack, rdtsc,
  then `call syscall_dispatch`. Nothing touches a user VA.
- **The frame cannot be stale.** `exception_common` passes RSP
  directly as the frame pointer; every word in the struct was pushed
  by the CPU or the stub for THIS event.

What survives: the fault IS a supervisor write (err=3, SMAP-shaped)
to a present user page in the grants-demo region, inside a CPL0 run,
and the printed RIP is either (a) a QEMU/TCG #PF-delivery artifact
(the frame content contradicts every reachable instruction), or (b)
something genuinely exotic the register file will name. The deciding
instrument is now merged: `pf_forensics` (arch/exceptions.rs, +1
unsafe in the count, ADR-0030-referenced) dumps all fifteen GPRs,
RFLAGS, CR2/CR3, and the four words above RFLAGS on BOTH loud-halt
KernelBug paths before halting. The GPRs name the code path, CR3
discriminates the wrong-address-space theory, the tail shows what
the CPU actually pushed. **The next natural occurrence is no longer
a one-line mystery.** A reproduction amplifier (a grants-region
syscall loop blob — a NEW example, no hand-measured deltas) is the
follow-up if a sample of pristine boots does not fire it first.

## Round Z2 (2026-11-23, third session): the window, caught live and closed

Round Z's first conclusion — "the swapgs-to-cli interrupt window cannot
exist, SYSCALL applies the FMASK atomically" — was the wrong premise.
The SFMASK MSR is never programmed on this kernel (ADR-0012's
measurement: the boot's SYSCALL MSR write leaves the mask at its reset
value), so **IF crosses the SYSCALL boundary alive**. The entry's first
three bytes (`swapgs; cli`) are therefore a REAL interrupt window, and
the TTY slice's new UART IRQ (IRQ4, fed by the shell lane's typed
session) made it reproducible **on demand**: type during the audit
phase and the interrupts rain on the entry.

The forensic capture (the `pf_forensics` round Z merged, doing exactly
the job it was built for) caught the event live:

- `rcx`/`r11` = the SYSCALL ABI pair — the CPU was mid-SYSCALL, the
  return rip/flags not yet stashed;
- `cr2 = 0x408ff8` — the user stack page's TOP QWORD, exactly where a
  push from the entry's still-user RSP lands;
- `err = 3` — a supervisor WRITE to a present user page: SMAP's
  signature, not the stub's (the stub never writes user memory, as
  round Z's disassembly correctly showed).

The mechanism, four steps, every one pinned by the capture:

1. **SYSCALL does not switch RSP.** Unlike an interrupt through an IST
   gate, the SYSCALL entry's first instructions run on the USER stack
   — RSP only moves when the stub's own load switches it, several
   instructions in.
2. **IF is alive at entry** (SFMASK unprogrammed, above) — so an
   interrupt CAN land inside those first instructions.
3. **The interrupt pushes its frame ON THE USER STACK** — the CPU
   switches CPL and CS but the push goes wherever RSP points.
4. **That push is a supervisor write to a user page — SMAP faults it**
   (err=3), with rip = the entry's first instruction: every observed
   signature, including the two-year `rip=swapgs` mystery (swapgs
   faults on the NEXT instruction's pending push effects attribution,
   and the frame's rip is the entry either way).

The fix, two parts, each load-bearing on its own:

- **IST6 for the whole interrupt family (32..=112, 255)** — the
  unconditional kernel-stack switch. Every interrupt, window or no
  window, lands on the IST6 stack; a user-stack push becomes
  structurally impossible, not merely unlikely.
- **`cli` at exception_common's head** — IST6 CANNOT NEST: an
  exception arriving inside the IST6 handler would re-enter the same
  stack and run it off its guard. The explicit mask closes that; the
  stub's own `cli` remains the belt-and-braces it always was.

The lane evidence after the fix: the shell session — the most
interrupt-dense workload this kernel has ever run (a typed line feeds
IRQ4 per character through the whole audit phase) — booted green end
to end, and the ~1-in-5 boot flake has not been observed since.

## K13 (2026-11-23, fourth session): the shell goes green — four live deaths on the way

The `--verify-shell` lane's road to green killed four bugs in one
session; each one is a lesson in refusing the first diagnosis.

1. **The capability theory dies (the EPERM re-diagnosis).** The
   session's first `mkdir /pub/shdir` answered -EPERM, and K12's
   handoff blamed a missing FsNode capability on /pub. Static anatomy
   killed the theory: `Domain::new` seeds FsNode(ROOT) on init, fork
   CLONES the capability table into the child, and exec never touches
   capabilities — the grant was there all along. The exec boundary
   intersects **the MASK** (ADR-0022 D5): `/bin/sh` was unlisted in
   the exec policy table, so the shell landed on the app default
   (no MKDIR/UNLINK/LISTDIR) and `DeniedByMask` surfaced as the same
   -EPERM a missing capability would have printed. The fix: kmain
   declares /bin/sh's real surface (the service profile's, now
   including SYS_LISTDIR) before init ever forks — plus two host
   tests, one reproducing the mask-shaped refusal, one proving the
   declared surface keeps the session's commands across the boundary.
2. **Un-NUL-terminated path slices (zpath).** The kernel reads paths
   to the NUL; the shell passed slices into its REUSED line buffer,
   so `mkdir /pub/shdir` "succeeded" — by creating
   `/pub/shdiraegis-sh` (the previous, longer line's tail), and the
   next `cp` died on ENOENT for a file the supervisor's probe could
   see PRESENT. The fix: `zpath` — a zeroed 96-byte stack copy per
   path, one per syscall argument.
3. **Directories refused to open.** The ListDir arm waits for an fd
   on a directory — and Open refused EVERY directory (EISDIR). No
   ring-3 path could produce the arm's own input shape. The fix: a
   directory opens for READ (the listing handle getdents64 consumes);
   open-for-write/truncate and read(2) on the fd keep their Unix
   EISDIR refusals, host-tested both ways.
4. **The 60s lane budget.** The shell lane carries the same kernel
   image as every other lane (the whole kmain phase suite, the ~390k
   audited syscall lines) before init ever forks — the 60s default
   killed QEMU mid-session once, the shell alive and mid-command. The
   lane joins the 600s group, and a source-fixture probe re-seeds the
   session's cp source every boot so a missing fixture can never
   masquerade as a kernel bug.

## The third shape (S5 session, 2026-11-23 — recorded, NOT a reproduction)

One occurrence in four boots of the `--verify-persist` lane (the
first run was 2/2 green; the second run's boot 2 died). Saved whole:
`boot-persist-FLAKE-cpl0fault-grants.txt` in the session bundle.

```
[M3] sync: 2 round-trips, call blocked and returned both replies, ...
[EXC] #PF vector=14 rip=0xffffffff8000063c cs=0x0030 err=0x0000000000000003 cr2=0x0000000000408ff8
[EXC] KERNEL BUG: CPL0 fault while a user run is active
```

The boot halted at that line (no verdict, no further output). Facts
that constrain any explanation:

- The fault is a SUPERVISOR WRITE (err=3, P=1 W=1 U/S=0) to a
  PRESENT USER page at `0x408ff8` — the grants demo's shared-page
  tail, an address the demo itself faults on from ring 3 as part of
  its normal flow (the green-probe log shows the same cr2 with
  err=7 at a user rip, handled).
- The printed rip is `syscall_entry`'s FIRST instruction (`swapgs`).
  swapgs cannot write memory, so either the frame was read from a
  stale/parked slot, or the run was parked-and-resumed at exactly
  that entry (the 3-byte `swapgs; cli` window is the one point where
  an IRQ can hit between the GS flip and IF=0 — a park there resumes
  at `swapgs` and flips GS a SECOND time; every later gs-relative
  access lands through the wrong base).
- It fired mid-audit-phase, BEFORE the driver stack (the S5 persist
  step had not run in that boot), in demo code untouched by the S5
  slices; the same tree booted green twice before and (see the
  session log) again after. Per this ADR's own rule: one occurrence
  on a changed tree is an OBSERVATION, not a reproduction — the next
  hunt round must sample pristine 10 ms boots with capture probes on
  the syscall-entry park window and the grants write path before
  claiming anything.

## Context

The ~1-in-5 boot flake recorded in the slice-4 changelog ("a lane
flake in the slice-3/preempt interplay") was picked up as round X's
target. Two distinct failure shapes had been observed once each at
the default 10 ms tick on pristine trees: the CoW demo failing with
`parent_ok=0 child_ok=0 copies=1` (the parent's store never
faulting — it never ran — and the child's read-back mismatching),
and round W's mode-13 wait4 failure (a child's completion entry
surfacing unconsumed in kmain's drain).

## Round X, corrected

Round X reported: "8x tick density fires the failure on every boot
(3/3), always the signal-demo victim dying inside its handler with
rdi=0xA." Round Y audited that claim against the build that actually
ran those boots and found it false:

- The failing boots (iso4-6, sig1-5) ran the **amplifier blob** —
  round X's temporary edit added a 50-iteration loop to mode 7,
  which sits between mode 3 and `sig_handler` in the flat blob. The
  handler address is registered as `next_instr + 0x947` — a
  HAND-MEASURED constant pinned against the old layout. The edit
  moved `sig_handler` by +0xC; the stale delta then delivered
  SIGUSR1 twelve bytes short — into the hex-print helper's tail.
- The victim entered at `dec %ecx` with `rdi=0xA` (the handler-entry
  signal argument), looped, and died at `mov %al,(%rdi)` with
  cr2=0xA. The dying register file confirmed it: `rsi=0x4030400` is
  the victim's `rem` pointer ROLed by the helper's `rol $0x4,%rsi`,
  and `rax=0x30` ('0') is the helper's nibble-to-ASCII mid-loop —
  the victim was executing HELPER code, not handler code.
- The "user-context struct fields in the callee-saved registers"
  (r12=0x2b the CS, r13=0x202 RFLAGS, r14=0x23 the domain id,
  r15=0x102000 a physical address) that round X read as the smoking
  gun are **launch-stub scratch leftovers** — `enter_ring3` loads
  the context fields through the callee-saved registers on its way
  to SYSRET and never zeroes them. Mode 3 (like most blobs) never
  reads a callee-saved register, so they survive untouched for the
  run's whole life. Harmless.
- The pristine tree does NOT fail at 8x density: dense1-4 (density
  knob only, pristine blob) were green 4/4, and 18 consecutive
  pristine boots at 10 ms were green. The original flake is not
  tick-density-correlated.

Every kernel capture site round X audited was individually clean on
re-read: `park_from_frame` (IRQ frame, symmetric gpr_at/set_gpr_at),
`parked_from_current_syscall` (stub slots + OFF_* frame table),
`from_user_context` (zeroed gprs), `deliver_to_parked` (correct
img mapping + rewrite), `sys_sigreturn` (probe-verified: no refusal
fired in any failing boot), `pop_catchable_signal` (reads the
registered table directly), and the syscall-entry stub's slot
discipline (one global USER_RBP/R12-15 set, written at entry, read
at park — snapshot-copied before any other excursion can overwrite).

## The real bug (round Y, FIXED)

`examples/ring3-preempt/src/lib.rs` mode 3 registers its SIGUSR1
handler as `next_instr + 0x947` because the toolchain's global_asm
pre-parser rejects rip-relative forms. `sig_handler` sat ~770 lines
LATER in the flat blob — the delta spanned every mode from 4 to 13.
Any code insertion in those modes silently moved the handler and the
stale delta delivered SIGUSR1 into arbitrary code — exactly what
round X's amplifier did by accident, and a trap for every future
round.

The fix, landed and gated:

1. **`sig_handler` relocated to sit IMMEDIATELY before mode 3's
   label.** The delta now spans only mode 3's own prologue
   (`next_instr − 0x1f`), so later-mode edits can never shift it,
   and a mode-3 edit is review-visible next to its own handler.
2. **A build pin: `scripts/check-blob-deltas.py`**, wired into
   `boot.sh` right after the blob rebuild. It objdumps the built
   blob, finds `next_instr`, and asserts the landing
   (`next_instr − 0x1f`) is exactly the flag-writer
   `mov $0x51515151,%rax; mov %rax,0x403060`. A stale delta now
   fails the BUILD instead of killing the victim at runtime.

Gates after the fix: 3/3 verify boots green with the pin running in
the build ("CHECK-BLOB-DELTA OK" in every boot log), the signal demo
green in all three, `cargo fmt --check` clean, clippy `-D warnings`
clean, host tests 425/0.

## The original flake — what actually remains

Two real failures on pristine trees, never reproduced since:

1. Round X run-1: the CoW demo failed `parent_ok=0 child_ok=0
   copies=1` — only the child's store faulted (its CoW served), the
   parent's store never ran, and both verdicts came out non-clean.
2. Round W: the mode-13 wait4 failure — a child's completion entry
   surfaced unconsumed in kmain's drain.

The tick-density lead is refuted (dense1-4 green). What varies
between boots remains: the HPET/TSC calibration, the wall-clock
position of stages (the rogue demo's 150k-strike escalation under
host load — the round-X "loaded boot hangs" were QEMU slowness, not
the bug), and host scheduling bursts. The next hunt should start
from the CoW failure's exact semantics (the parent's yield-resume
never happened) with capture probes on a pristine tree, sampling
many 10 ms boots — and must distinguish BUILD changes from BOOT
nondeterminism before claiming any reproduction (round X's central
mistake: its "3/3" was per-BUILD determinism misread as per-boot
randomness).

_Updated 2026-11-29 (ADR-0034): the syscall-entry tick seam is closed — every interrupt on IST6, the four kept CPL0 tick shapes, no pause_ticks; the flat-level child-exit race is settled and dispatched (`park::exit_resume`). The RCX/R11 loss at the parked handover stays OPEN (ADR-0034 §8).
