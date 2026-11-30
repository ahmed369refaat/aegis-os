# ADR-0054: E5 — the identity arms: getppid(2) and uname(2)

- Status: Accepted (E5-1 / E5-2)
- Date: 2026-11-30
- Lane: `--verify` — the `[E5] identity` marker greps in boot.sh;
  host tests 1017 → 1019.

## Context

ADR-0052 (the getpid arm) closed with a NOT-done list: "uname(2)
proper (needs a utsname contract — a real ABI-table decision),
getppid (needs the parent's liveness story)". E4-1 emptied
ADR-0053's residuals; this round empties 0052's. The blockers were
framing, not substance, again:

- The "parent's liveness story" already exists: `ProcMeta.parent`
  is maintained by fork, consumed by wait4's reaping, and
  reparented on death (a living init adopts orphans, a dead one
  leaves `parent = 0`).
- The "utsname contract" is one copy_out arm in the shape
  clock_gettime already pinned: a page-checked 390-byte window,
  filled once in the kernel, copied out through the SMAP gate.

## Decision

1. **getppid (E5-1)** — `SYS_GETPPID` (internal 38, Linux nr 110):
   the executor reads the process table's own `parent` field (one
   source of truth — the same record wait4 and the reparenting
   maintain). Zero capability gates: the answer names a RELATION
   the caller is part of, not an authority. The parentless shape
   (supervisor-created, or an orphan the dead init left behind)
   answers 0 — the honest "no parent", never a fabricated init
   pid.
2. **uname (E5-2)** — `SYS_UNAME` (internal 39, Linux nr 63): the
   Linux utsname contract, six 65-byte NUL-padded fields (390
   bytes), validated as ONE user range, filled from kernel
   constants, copied out through the SMAP window. The identity is
   honest: sysname "AegisOS", nodename "aegis" (no network yet),
   release/version "0.2.0" (the Cargo version; no git-describe in
   no_std), machine "x86_64" (the only target that boots),
   domainname "" (no NIS — Linux's own default).

**The collision split (the sharp edge):** Linux 63 is uname;
internal 63 is EXIT. E5-2 splits them BY THE WHITELIST — Linux
mode maps 63 → SYS_UNAME, the internal mode's raw 63 stays EXIT.
This is the first sub-64 nr where the two ABIs diverge by
translation instead of by refusal; the discipline is pinned in
both the translate test and the collision test.

## The in-VM proof (mode 20)

The preempt blob's mode 20: `getppid(110)` must answer 0, then
`uname(63)` must land the 390 bytes at 0x403400 with sysname
"AegisOS" and release "0.2.0" — byte-checked by the blob itself
(a hand-encoded qword compare). Failures name themselves: 271 a
fabricated ppid, 273 the uname refusal, 274 the identity bytes.

Three bugs were found live by this proof (the round's real yield —
each would have shipped silently without it):

1. **The exit-translation fall-through**: mode 20's first draft
   ended with the INTERNAL `exit(63)` — but Linux mode now maps 63
   to UNAME, so the "exit" was another uname call and the block
   fell through to the next labels (exit 260, the getpid mode's
   namer, reported the mystery). Every mode-20 exit is
   `exit_group(231)` now.
2. **The hand-encoded immediate**: the "AegisOS\0" qword was
   mistyped (`0x...69614141` = "AAiegOS"); the byte-check caught
   it exactly as designed (exit 274).
3. **The stale ENOSYS probe**: mode 13 still asserted
   `uname(63) == -ENOSYS` — true when ADR-0003 v1 was written,
   false now (exit 210). The probe flipped positive: rax == 0 and
   the buffer's first byte 'A'.

## Consequences

- libaegis grows `getppid()` and `uname(struct aegis_utsname*)`
  (the struct in the header, the 65-byte discipline documented).
- Every shipped profile carries both arms (the getpid precedent);
  the PM pin updated 11 → 13 arms, bits `0x8000_00f5_0003_000f`,
  csv `...getpid/getppid/uname/exit`; net-client's DEGRADED mask
  carries them too (a degraded client still knows itself).
- ADR-0052's NOT-done list is empty. No named code residual
  remains open in the E-round ADR chain (0049-0054); the standing
  boundary residuals are R2/R3/R4 of E0's checklist (owned, not
  hidden).

## Verification

`--verify` **BOOT VERIFY: PASS** (37 s), the `[E5] identity`
marker prints, 1019 host tests green, fmt clean, the E2-3 marshal
pin still green.
