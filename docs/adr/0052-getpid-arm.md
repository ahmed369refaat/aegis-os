# ADR-0052: E2-1 — the getpid(2) arm, and the internal-id discipline it completes

- Status: Accepted (E2-1)
- Date: 2026-11-30
- Files: `src/syscall.rs` (SYS_GETPID 37 + the whitelist entry 39→37),
  `src/sys.rs` (`SysRequest::GetPid` + `SysValue::Pid` + the executor arm),
  `src/profile.rs` (every profile's mask AND degraded surface), `src/lib.rs`
  (the core test), `kernel-x86_64/src/syscall.rs` (the ring-3 arm +
  `sys_getpid`), `kernel-x86_64/src/sysabi.rs` (`rax_of` grows `Pid`),
  `examples/ring3-preempt/src/lib.rs` (mode 13's two probes flip),
  `kernel-x86_64/src/kmain.rs` (the marker), `userland/libaegis/*` (the
  wrapper + the acceptance step), `docs/ABI-VERSION.md`
- Lane: `--verify` — the `[M3] linux-abi:` marker now carries
  `getpid(39) -> 45` (the caller's own pid; the fork child answers its
  own, never a copy); the `[LIBC] getpid:` marker on the libaegis
  acceptance program

## Context

E1-3's residual, named in ADR-0051: "getpid waits on the Phase-5 ABI
table." The internal ABI had no pid arm; Linux nr 39 was unmapped and
answered `-ENOSYS`; libaegis documented WHY it refused to fake one
(a wrapper that lied via sched_yield's 0 would be worse than none).
But the Phase-5 "ABI table" framing was wrong: nothing about getpid
needs a table decision. It is the one syscall with zero arguments,
zero user pointers, and zero authority exercised — the answer is the
caller's own identity, which every other identity-bearing answer
(fork's child pid, wait4's reaped pid) already names.

## Decision

1. **Internal id 37** — past the 33..36 collision belt (33 devreg, 34
   stat, 35 nanosleep's legacy Linux mapping in the internal-mode
   hybrid table, 36 rename). The K22 lesson (ADR-0029's rename was
   hijacked into a masked nanosleep for exactly this reason) is now a
   placement RULE: a new internal id must claim a number no Linux nr
   the hybrid table translates. 37 is free; the doc comment on the
   const says so.
2. **The whitelist maps 39 → 37.** The collision-edge test moves 39
   from the refused list to the mapped list; uname(63) keeps its
   place on the edge (internal 63 is EXIT — that probe is forever).
3. **`SysRequest::GetPid` + `SysValue::Pid(u32)`.** The executor arm
   answers the domain's id — the invariant `alloc_pid` /
   `Domain::spawned` / `Domain::forked` / `create_domain`'s supervisor
   insert already maintain (pid == domain id, everywhere, by
   construction). No capability gate: identity is not authority.
4. **Every shipped profile's mask AND every degraded (Tighten)
   surface carries the bit.** A tightened domain can still ask who it
   is — the monitor's degradation removes capability, never identity.
   A hand-built profile without the bit is `Masked` like any other
   arm: the gate still owns the number (the core test proves both
   directions).
5. **libaegis grows the wrapper** (the same thin trampoline as its
   family — the kernel's answer IS the value; a pid is never
   negative, so the -errno identities cannot collide), and its
   acceptance program proves the positive-pid shape at ring 3.

## Consequences

- The E1-3 residual closes: the shell can identify itself, and the
  supervisor's declarative service table (the next slice) can name
  its supervisor process in reports.
- Mode 13's blob flips: getpid(39) must answer 45 (this domain's id)
  in the parent and a DIFFERENT value in the fork child (exit 260
   if the identity fork ever copies a pid — a lie wait4 relies on
  never seeing).
- The pinned PM-profile test (count/bits/csv) carries the new bit.
- Test count: lib 570 → 571 (the getpid core test); kernel 346 holds.
- NOT done here: uname(2) proper (needs a utsname contract — a real
  ABI-table decision), getppid (needs the parent's liveness story).

## Alternatives considered

- **Fake it in libaegis via another arm's answer** — rejected in
  E1-3, stays rejected: a lie about identity is worse than ENOSYS.
- **Wait for "Phase 5"** — rejected: the round's audit showed the
  blocker was framing, not substance; the arm is one commit.

## Verification

- Host: core 571 (the new `getpid_answers_the_callers_own_pid`:
  supervisor domain, fork child pid ≠ parent's, hand-built mask
  refusal, all ten profiles' full+degraded surfaces carry the bit);
  kernel 346 (the whitelist test now maps 39→37 and the edge list
  drops it).
- Lane: `--verify` — the `[M3] linux-abi:` marker with the getpid
  identity clause + `[LIBC] getpid:` marker, `BOOT VERIFY: PASS`.
