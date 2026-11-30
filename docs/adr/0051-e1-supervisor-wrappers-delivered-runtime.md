# ADR-0051: E1 — the service supervisor, the process wrappers, and the delivered runtime

- Status: Accepted (E1-2 / E1-3 / E1-4)
- Date: 2026-11-30
- Files: `examples/ring3-init/src/lib.rs` (mode 1), `kernel-x86_64/src/kmain.rs`
  (the E1-2 step + pkg round 6), `userland/libaegis/{libaegis.h,libaegis.c,
  libaegis-test.c}`, `pkg/src/bin/pkg-mkrepo.rs`, `kernel-x86_64/src/pkgsrc.rs`,
  `scripts/mkext2.py`, `scripts/check-pkgsrc-image.py`,
  `examples/ring3-pkg-caller/src/lib.rs`, `src/vfs.rs`,
  `tests/capacity_accounting.rs`, `boot.sh`, `docs/capacity.md`
- Lane: `--verify` — the `[E1-2]`/`[LIBC] fork`/`[LIBC] readline`/`[PKG] ...
  libaegis` markers + `BOOT VERIFY: PASS`

## E1-2 — the service supervisor (the restart policy, live)

`ring3-init` grows a MODE byte: the data page's first byte. Mode 0 is
the original Phase-7 two-children proof, byte-for-byte unchanged (the
base lanes still boot it with `INIT_DATA = [0]`). Mode 1 is the
supervisor: PID 1 runs the service ("/bin/sh") THREE times — fork,
execve, BLOCKING wait4 reap, FORK AGAIN — asserting each run's
wstatus == 0 before respawning, then exit_group(0).

The restart IS the slice: an init that launches a service once is a
launcher; one that reaps AND respawns on the same pid-1 budget is a
supervisor (the shape every service manager from SysV init to systemd
lives on). Each cycle's wstatus target is a FRESH mmap after the fork
(the CoW rule mode 13 pinned — the respawn fork demotes the previous
private page to read-only in both tables; honored per cycle). Mode 1
carries its own failure exits (80..82) and its own wstatus namer
(exit 200 + wstatus>>8 — the 2xx range cannot collide with mode 0's
1xx), because the 90..99 labels belong to mode 0 and sit above the
mode-1 text: a forward reference cannot reach them (the assembler
said so, loudly, first).

kmain runs the supervisor as domain 2, Linux v1 ABI declared, under
the service profile — the same exec-policy declaration /bin/sh rides.
Exit 0 = three supervised runs, each reaped and verified; the drain
discipline (run slot OR completed mailbox, exactly one clean exit)
is the M3 step's shape.

## E1-3 — the process family joins libaegis

`fork()`/`execve()`/`wait4()`/`read()`/`readline()` land in the libc
subset as thin, honest trampolines over the internal ABI's arms
(18/19/20/0): no policy, no allocation, no errno translation — the
kernel's -errno IS the return value. `readline` is one byte at a time
from fd 0 (the READ arm blocks exactly as the shell does), '\n'
kept, EOF ends the line without one, never scans past n.

**No `getpid()`** — deliberately: the internal ABI has no pid arm
(Linux nr 39 is unmapped; ABI-VERSION's table). A wrapper that lied
about it (e.g. via sched_yield's 0) would be worse than none; the
shell identifies children by the fork/wait4 answers, which is all it
needs. The residual: a real pid arm is a Phase-5 ABI-table decision.

The acceptance program grows steps 60..65: the fork + wait4
round-trip (child exits 5; wstatus must read 5<<8; a second wait4
must answer -ECHILD — the drain discipline through the wrapper) and
readline's EOF identity (fd 0 on the acceptance domain has no
pending input; the empty line is the honest answer).

## E1-4 — the delivered runtime: `r1/libaegis@1.0.0`

The repo's FIFTH package — and the first whose payload is not a
program but the LAYER programs build on: the same stripped
acceptance ELF the E1-1 step runs at ring 3 (9,064 B; the repo
install's byte-exact check and the ring-3 run are two witnesses of
one image — what the repo delivers is exactly what already ran).

The additive path (the doc's promised two-line shape, six files):
pkg-mkrepo builds and signs it; pkgsrc grows `SLOT_COUNT 7 → 8` +
`IDX_LIBAEGIS = 7`; mkext2 writes the eighth /pkgsrc file (inode
count 26 → 27); the pkg caller gains selector 5's string
("r1/libaegis@1.0.0" at data-page +0x140) and argv table; kmain
provisions `/r1/r1.libaegis-1.0.0.akp` and runs round 6 with the
same three-sided verification (byte-exact, exec-plan parses, the
record written).

## The honest finding: the five-slot lie (and the budget it forced)

The first E1-4 boot failed in the REMOVE round — `pkg:
Io(NoSpace): write` — BEFORE the libaegis round even ran. Root
cause: the ramfs large-file spill table had FIVE slots, and the
fifth package's .akp (9,240 B) on disk made the remove round's
journal the SIXTH live large file: the honest ENOSPC fired
mid-transaction, exactly the failure mode the K22 table exists to
avoid. The sizing comment's "4 slots + one spare" was already a
stale claim with the repo carrying three .akp files over the 1-KiB
inline window.

`LARGE_FILE_SLOTS: 5 → 6` (+10 KiB of Kernel state). The capacity
accounting test then measured the pristine state at **505.3 KiB —
3 KiB under the 512-KiB budget** (the doc table's 455.2 was stale;
it predates the K23 pipe rings' EndpointTable growth), so the slot
forced the decision the test exists to force: the budget rose
**512 → 544 KiB** with the boot-stack discipline intact (the stack
is 1 MiB; state 515.3 KiB + deepest chain ~40 KiB leaves ~492 KiB
of slack — the Round-J rule's >= 200 KiB holds with margin). The
doc table now carries the measured numbers.

## Verification

- `--verify`: BOOT VERIFY: PASS, 0 greps missing —
  `[E1-2] supervisor: PID 1 ran /bin/sh 3 times`, the three `[LIBC]`
  fork/readline markers, `[PKG] install r1/libaegis@1.0.0: the
  DELIVERED RUNTIME resolved, Ed25519-verified, committed (exit 0)`,
  `[PKG] the delivered runtime: /usr/bin/libaegis == the stripped
  libaegis acceptance ELF (9064 B, byte-exact, exec-plan parses)`.
- Host: workspace 570 passed / 0 failed (core 480 + pkg 49 + the
  lane suites), kernel 346/346, capacity accounting green at the
  raised budget (measured 515.3 KiB).

## Residuals (named)

- The supervisor's restart policy is a fixed three-run budget; a
  declarative service table (dependency order, backoff) is the next
  slice, consuming the E1-3 wrappers from a C program once the
  pkg-delivered libaegis links into a real service.
- readline's EOF-vs-live shape is LANE-DEPENDENT, found live: the
  base lane's console answers EOF (the empty line), q35's carries a
  pending input (the delimiter path) — the test accepts both (the
  hard failure is the errno), and each lane prints its own marker.
  Both shapes are now proven on their real machines.
- getpid waits on the Phase-5 ABI table.
