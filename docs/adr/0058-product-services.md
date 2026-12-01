# ADR-0058: R4 — the product services: the declarative table under PID 1, running forever

- Status: Accepted (R4)
- Lane: `--verify-product` — the `[R4] product services up` marker +
  the aliveness budget-kill (rc=124); the `[SH] up`/`[SH] idle` lines
  are the shell service's own exec evidence.
- Host tests: 1023/0 (workspace).

## Context

R1's product runtime ran ONE hardcoded service (`/bin/sh`) in the
mode-3 supervisor. R4 asks for the real shape: two or more
long-running services under PID 1, declared (not hardcoded), with the
dependency order the E4-1 round built for the proof walk.

## Decision

1. **Mode 4 — the PRODUCT TABLE supervisor** (ring3-init blob): the
   ServiceTable wire image (the E4-1 format the host tests pin:
   count, then per service budget + path_len + 128-B path + 2×u16
   deps, stride 134) rides the data page. The kernel builds the
   table — `/bin/pkg` (budget floor 1) and `/bin/sh` (floor 1), the
   sh naming a FORWARD dep on pkg, settled by
   `reorder_topological()` (the DAG discipline: declared out of
   order, walked in dependency order). The blob cycles the table
   FOREVER: per service, fork → execve(the table's path) → blocking
   wait4(-1) reap → 50 ms backoff (E3-1b) → fork again; when the
   budget FLOOR is verified, advance; when the table drains, print
   the cycle marker once (a data-page counter gates it) and rewind.
   The budget is a FLOOR, not a ceiling — a product service runs
   until the machine stops. A nonzero wstatus restarts (a crashed
   service is the supervisor's job). Orphans ride the same
   wait4(-1). Failure exits 90..93 name themselves.

2. **The honest table**: both citizens are registry-certain —
   `/bin/pkg` and `/bin/sh` are compiled-in images the registry
   carries on EVERY lane. The first draft named `/bin/hello` (the
   disk slot), which only fills after the ext2 mount — a proof-walk
   step the product fork skips by design; the honest product table
   names images that exec for real on the product path (found in
   review before shipping the marker).

## Found live (the round's own register lesson)

The first mode-4 draft walked records in r11/r10 across syscalls and
died: **SYSRET loads RFLAGS into R11 on every syscall return** —
r11 does not survive syscalls in this kernel (the plain path also
restores r10 from the frame, but the parked resume paths are free to
differ). The fault was exact and provable: cr2 = 0x28c = rflags
0x206 + the 0x86 record stride. The rewrite keeps ALL loop state in
callee-saved registers only — rbx (record cursor), r12 (runs), r13
(budget floor), r14 (wstatus page), r15 (services remaining) — and
the marker gate moved to a data-page byte (0x7ff). Callee-saved
registers ride every park image (the SyscallImage contract).

## Verification

`--verify-product`: **PRODUCT BOOT: PASS (markers + aliveness)** —
the marker prints once, `[SH] up`/`[SH] idle` cycle (the shell
service's own output — real execs), no `user fault` ever, the 45 s
budget kill lands on an alive machine (rc=124). Regression:
`--verify` **PASS** (54 s — the proof image unchanged), workspace
**1023/0**, fmt clean.

## Residuals (named)

- The services are still budget-floor respawns of short-lived execs
  (the shell idles out, pkg exits); a true long-lived daemon shape
  (a service that parks on IPC rather than exiting) wants the R4
  follow-up the vendor SDK's service contract will drive.
- No explicit-shutdown path yet (unchanged from R1's boundary).
