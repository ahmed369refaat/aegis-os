# ADR-0053: E2 — the driver wire-fuzz corpus (R1 closed) and the declarative service table

- Status: Accepted (E2-2) / Partial (E2-3 — the in-VM walk has an open execve-ENOET bug; the core, the corpora, and the blob code are in)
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
- NOT done: restart backoff (a timer-driven retry needs the
  nanosleep integration in the supervisor loop — the next slice can
  add it without touching the table format, the budget field already
  bounds it), and the dependency DAG (needs the VFS watcher).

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
- Lane: `--verify` — `BOOT VERIFY: PASS` (the E2-3 in-VM step is
  REVERTED from kmain this round — see the open bug below).

## The open bug (E2-3, named honestly)

The mode-2 walk fails in the VM: the FIRST service's execve answers
`-ENOENT` (the child exits 50+2, the supervisor names it 262). The
debug lane (serial captured; `scripts/e2-debug-boot.sh` reproduces)
shows: the parent marshals the record's path to data+0x600 (past the
261-byte table image), forks; the child's argv stores CoW-fault and
are serviced; then `execve(0x403600)` refuses ENOENT. The layout was
checked twice by hand (count@data+1 after the mode byte; record i at
+1+i*130 within the encode slice; path at record+2; blob reads the
same). Suspects not yet ruled out: the marshal's `rep movsb` operand
state across the fork boundary, or a second marshal for service 1
clobbering the child's view. NEXT STEP: hexdump the data page at the
execve refusal (one serial print in the blob at label 72), or host-
test the marshal against `ServiceTable::decode` output. The kmain
step + boot.sh marker are saved in `/tmp/e2-3-kmain-block.rs` and
this ADR; re-land them when the bug closes. Everything ELSE in this
ADR (the corpora, the core table, the blob's mode-2 code path) is
in and green on the host.
