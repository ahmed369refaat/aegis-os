# ADR-0053: E2 — the driver wire-fuzz corpus (R1 closed) and the declarative service table

- Status: Accepted (E2-2 / E2-3 / E4-1) — the hardening slice landed and the LAST named residual (the dependency DAG) is closed
- Date: 2026-11-30
- Files: `kernel-x86_64/src/drvstack/vnet.rs` (+1 corpus test),
  `kernel-x86_64/src/drvstack/gpudom.rs` (+2), `kernel-x86_64/src/drvstack/hdadom.rs`
  (+2), `src/proc.rs` (ServiceSpec/ServiceTable + 3 tests), 
  `examples/ring3-init/src/lib.rs` (mode 2), `kernel-x86_64/src/kmain.rs` (the
  E2-3 step), `boot.sh` (the marker), `docs/E0-THREAT-CHECKLIST.md` (R1 closed)
- Lane: `--verify` — the `[E2-3] table-supervisor:` marker + `BOOT VERIFY: PASS`

## Context

Two residuals, both named by earlier ADRs:

1. **E0's R1** (ADR-0047 §Residual, E0-THREAT-CHECKLIST's residual
   table): "the vnet/gpu/hda wire fuzz rides the existing virtio-ring
   tests and the domain-step probes, not a dedicated corpus; a future
   round can lift them to the ext2-style corpus pattern." The
   domain-step probes prove containment live, but the ext2-style
   corpus (thousands of seeded hostile draws, both-outcomes
   non-degeneracy asserted) is a different discipline: it pins the
   WIRE SHAPES against hostile inputs, mechanically, on every host
   test run.
2. **E1-2's follow-up** (ADR-0051 §Residual): "the supervisor's
   restart policy is a fixed three-run budget; a declarative service
   table (dependency order, backoff) is the next slice."

## Decision

### E2-2 — the wire corpus, three drivers, the ext2 discipline

The corpus tests live beside their drivers (the e1k precedent), each
seeded deterministic, each asserting the non-degenerate split (some
draws accepted, some refused — a corpus that only refuses proves
nothing about the accept path):

- **vnet** (`vnet_wire_corpus_never_panics_and_every_answer_is_bounded`,
  6000 draws over four surfaces): PUBLISH — 1500 free-running idx
  draws including the exact u16 wrap edge, the slot lands at
  `idx % qsize` holding the head verbatim, the idx advances by
  exactly one, a neighbor-page guard pins the write's footprint;
  VALIDATE — 1500 hostile (id, len) draws against qsize 256 / head 0 /
  buffer 529, typed refusal or bounded acceptance; NEGOTIATE — 1500
  feature-word pairs, the refusal names the missing required bit and
  every acceptance is the exact intersection; USED-READ — 1500
  id/len dword pairs, the two 4-byte reads answer exactly what was
  planted (field isolation).
- **gpu** (`gpudom.rs` wire_tests, 2 tests / 4000 draws): the used-ring
  read the response poll waits on (free-running idx, the entry's id
  and len hostile, the chain index `idx-1 mod qsize` stays inside the
  8-deep ring) and the completion validator over the GPU's own
  geometry (qsize 8, the 1024-byte response buffer).
- **hda** (`hdadom.rs` wire_tests, 2 tests / 4000 draws): the CORB
  verb slot and the RIRB response slot read back VERBATIM under
  hostile dwords (the ring is memory, not a parser — but the verb
  field decode cad:nid:verb is what the report names), and the
  position counters' wrap arithmetic is exact for every u32 including
  u32::MAX.

### E2-3 — the declarative service table

The table lives in the POLICY CORE (`src/proc.rs`), because it is
policy: what runs, in what order, how many restarts before the
supervisor names the failure. `ServiceSpec` (path + budget; zero
budget and empty/over-long paths are typed refusals — a malformed
entry is a table typo the supervisor must know about before it forks
anything) and `ServiceTable` (8 slots, fixed buffers, no_std): push,
order-preserving get, total_budget, and the ENCODE/DECODE pair whose
layout is the contract between the core (the writer) and the blob
(the reader) — decode refuses a truncated or tampered image typed,
including a smuggled longer path (the NUL-terminator check).

The consumer is the init blob's MODE 2 (mode 0 and mode 1 stay
byte-for-byte unchanged — the base lanes boot them): PID 1 walks the
kernel-planted table — per service, fork → the exec child marshals
the record's path and execve's IT (not a hardcoded string) → the
parent mmaps a fresh wstatus target (the CoW rule, per run) →
blocking wait4 reaps → wstatus 0 verified → respawn to the budget →
the next service. Declaration order IS the dependency order at this
scale (a later service sees an earlier one's files; a real DAG needs
the VFS watcher that does not exist yet — the named residual).
Failure exits 83..86 (malformed table / fork / mmap / wait errno) and
the wstatus namer 210 + index*10 + (wstatus>>8) keep mode 2's
failures distinct from mode 0's 1xx and mode 1's 2xx.

The kmain step plants a two-service table — `/bin/sh` budget 2,
`/bin/exec-target` budget 1 — under domain 3 (fresh id; the init step
consumed 1, the E1-2 supervisor 2), Linux ABI, service profile, and
the `--verify` grep demands the marker.

## Consequences

- R1 closes: every driver surface in E0-THREAT-CHECKLIST's scope now
  has the corpus discipline (ext2/fat32/ELF/NVMe/AHCI/dhcp/MBR/GPT/
  e1k from E0-2, vnet/gpu/hda from this round).
- The supervisor's policy is data, not code: the E1-2 blob's
  hardcoded three-run budget becomes the table's budget field; a
  different service set is a different data page, not a new blob.
- Test counts: core +3 (the table tests) and kernel +5 (the corpora)
  over the E2-1 baseline.
- NOT done (at E2 close): restart backoff and the dependency DAG
  (needs the VFS watcher). The backoff landed in the E3-1 hardening
  slice below; the DAG is the remaining residual.

## Alternatives considered

- **Leave R1 as "covered by the domain-step probes"** — rejected: the
  E0 checklist itself called the corpus a hardening nicety, and this
  round's budget allowed it; the probes prove containment ONCE per
  lane boot, the corpus runs on every host test.
- **Put the table in the blob's assembly** — rejected: policy belongs
  in the policy core where it is host-testable and typed; the blob
  gets a DECODER, pinned against the core's ENCODER by the round-trip
  test.
- **A systemd-style unit format** — rejected for this slice: the
  budget field is the honest scope; anything richer needs the watcher
  and timer stories first.

## Verification

- Host: core 574 (3 new table tests), kernel 351 (5 new corpus
  tests); the full suite green.
- Lane: `--verify` — `[E2-3] table-supervisor: PID 1 walked the
  declarative service table` + `BOOT VERIFY: PASS`.

## The marshal bug (E2-3) — CLOSED, the root cause

The first service's execve answered `-ENOENT` (the child exited
50+|2|; the supervisor named 262). The root cause was one swapped
operand pair in the mode-2 path marshal:

```asm
lea rdi, [r11 + 2]   /* intended: the record's path bytes  */
mov rsi, 0x00403600  /* intended: the exec path area       */
rep movsb            /* copies RSI -> RDI, the OTHER way   */
```

`movsb` copies **RSI to RDI**. With the pair swapped it copied 128
zero bytes FROM the (still empty) exec area 0x403600 OVER the
record's path field — destroying "/bin/sh" in the shared page — and
left 0x403600 all zeros. The child then execve'd a zero-length
path: ENOENT, exactly as observed. (The intermediate diagnostics
were honest but misleading: the CoW argv faults WERE serviced; the
earlier "marshal dst overlaps the table image" theory was wrong —
0x403600 was already clear of the 261-byte image, and the address
move was a no-op for the bug.)

The fix is the operand pair in the documented direction:

```asm
lea rsi, [r11 + 2]   /* SOURCE: the record's path bytes */
mov rdi, 0x00403600  /* DEST: the exec path area        */
mov rcx, 128
rep movsb
```

The lesson, recorded here because it generalizes: the E1-2/mode-1
blob built its path with PLAIN STORES (no direction to get wrong);
the moment mode-2 introduced a block COPY in assembly, the operand
order became a silent failure — the copy "succeeded" (no fault, no
refusal) in the wrong direction. A marshal in asm wants either
plain stores or a comment naming the DIRECTION on every `rep movs*`,
which this code now carries.

## The E3-1 hardening slice (this revision)

Two of the three named residuals closed, one slice:

1. **The marshal pin (E3-1a)** — `check-blob-deltas.py` grew a third
   arm: the built `ring3-init.bin` must contain the marshal's exact
   bytes (`lea 0x2(%r11),%rsi; mov $0x403600,%rdi; mov $0x80,%rcx;
   rep movsb`), and the exact BUGGED encoding (the RDI/RSI pair
   swapped) is asserted ABSENT — any rebuild that reverses the
   operand order again fails the BUILD, before a boot is possible.
   This is the ADR-0030 precedent (the sig-handler delta pin)
   applied to the marshal: hand-checked assembly invariants belong
   in the build lane, not in review memory.
2. **The restart backoff (E3-1b)** — the mode-2 walker now sleeps
   50 ms between a service's runs (`nanosleep(2)` nr 35, req at
   data+0x700, rem at +0x710 — never examined; a refused sleep is
   not fatal: pacing is policy, not correctness). The sleep sits
   after run i iff another run of the SAME service follows — never
   after a service's last run, never between services. The table
   format is untouched: the budget field still bounds the walk, and
   the number of sleeps is Σ(budget−1) per service — pinned by the
   new host test `service_table_backoff_count_is_gaps_not_runs`
   (the E2-3 lane's exact table: 3 runs, 1 sleep).
3. **The dependency DAG (E4-1, the next slice)** — closed WITHOUT
   the watcher: the realization is that the watcher was only needed
   for EVENT-driven readiness (a service signals "I am up"). The
   DAG as DECLARED ordering — "run B after A completes its budget"
   — needs only the reorder the core can already compute. See the
   E4-1 section below.

Verified: `[E2-3]` marker prints with the backoff named, no
nanosleep refusals in the boot log, `--verify` **BOOT VERIFY: PASS**
(37 s), 1011 host tests green, fmt clean.

After the fix, re-verified end to end: the E2-3 marker prints (2
services, every run reaped wstatus 0), the E1-2 lane still green,
the guard selftest still terminal, `--verify` **BOOT VERIFY: PASS**
(37 s), 1010 host tests green, fmt clean.

## The E4-1 slice: the dependency DAG — the LAST residual closes

The residual said the DAG "needs the VFS watcher" — that was true
only for the event-driven form (a service signals readiness). The
DECLARED form — run B after A's budget completes — needs nothing
the core lacks, and it is the form an init system's `After=` uses.
Landed:

1. **The core** (`src/proc.rs`): `ServiceSpec.deps: [u16; 2]`
   (MAX_DEPS=2, sentinel 0xFFFF), `with_deps` (range-checked at
   construction), `settle_deps` (forward refs + cycle check), and
   `reorder_topological` — Kahn's algorithm with a
   declaration-order scan (no_std, fixed buffers). Ties break by
   declaration, so a dep-free table reorders to ITSELF: the E2-3
   walk order is preserved byte-for-byte. Cycles and self-deps are
   the new typed `ProcError::ServiceCycle`.
2. **The wire**: each record grows 4 bytes — deps as two
   little-endian u16s after the path, stride 130 → 134. The
   dependency-free image is unchanged in meaning (the sentinel
   rides every field). `decode` refuses a tampered dep that names
   an index beyond the table.
3. **The split, kept**: the BLOB ignores the dep fields entirely.
   The kernel reorders the table BEFORE the encode, so the walk
   order IS the dependency order by construction — policy in the
   core, mechanism in the blob. The blob's only change is the
   stride constant.
4. **The lane**: the kmain step now declares the table
   deliberately OUT of order (the target first, naming a FORWARD
   dep on the shell at index 1), reorders, asserts the shell leads,
   and walks the SAME E2-3 walker. The `[E4-1] table-dag` marker
   greps in boot.sh.

Host tests (6 new): the reorder of an out-of-order pair, 2-cycles
and self-deps and a 3-cycle refused, the dep-free identity (the
E2-3 lane's exact table), the diamond with declaration-stable
ties, construction/settle refusals (out-of-range, forward-never-
filled, too-many-deps), and the wire round-trip with the sentinel
and the tampered-dep refusal.

Verified: `[E2-3]` and `[E4-1]` markers both print, `--verify`
**BOOT VERIFY: PASS** (37 s), 1017 host tests green, fmt clean.

With this, every residual named by this ADR is closed: the corpus
(E2-2), the marshal pin and the backoff (E3-1), the DAG (E4-1).
The natural next round is elsewhere (the round-E checklist), not
here — the service-table story is done.
