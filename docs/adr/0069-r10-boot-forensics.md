# ADR-0069: R10 — the shell-lane boot forensics: the COW-Copy OOM at the E1-2 window (OPEN)

- Status: Accepted (the R10 round's honest OPEN — the fix is scoped,
  the repro is deterministic, two candidate remedies are named below)

## The finding (five instrumented boots)

The R10 shell lane (`--verify-shell`) halts at the M3 init's E1-2
step: `#PF rip=0x40015d` (the init blob's execve-argv store
`mov [0x403000], rax`), `err=0x7`, and the COW decision inputs
(host-instrumented, later removed): `refs=2 present=1 writable=0
user=1 region_writable=1` → `CowDecision::Copy` → **the pool had no
frame for the copy** (`alloc_for` OOM → `return false` → the domain
dies; before R10 this arm killed SILENTLY — it now prints
`[COW ] OOM: the pool has no frame for the copy — the domain dies`).

Root-cause chain: the R10 images grew (the shell's cage 3→6 pages;
the vendor layer's fixtures) while the pool stayed 4096 frames; at
the E1-2 fork+exec window the walk's live domains + the
package-manager images (2080 frames each) leave the pool with no
headroom for the COW copy of init's argv page.

## The fix that worked, and why it is not shipped as-is

Raising `KERNEL_POOL_FRAMES` 4096→8192 cured the init crash
DETERMINISTICALLY (the boot advanced past the M3 walk to the storm
verdict in the instrumented run) — but the enlarged statics grew the
kernel's `.bss`/stack frame enough to expose a SECOND, pre-existing
bug: `driver_stack_step` faulted writing a read-only page inside the
kernel image's mapping (`__stack_guard`-adjacent, `err=2`) — the
kernel-image page builder mishandles a boundary the grown image
crosses. That mapper bug is the REAL blocker for the pool growth.

## The candidate remedies (next session)

1. **Fix the kernel-image page mapper's boundary math** (the .bss
   end crossing under a grown image), then ship the pool 8192 —
   the honest full fix.
2. **Free the E1-2 window's headroom** without growing the pool:
   audit the exec-scratch owner's frames at the fork window (the
   retag path) for early release.

## What IS shipped green in R10

- 355 kernel host tests, 493 core, 23 linux_like (5 new
  chdir/getcwd), 8 sdk twin — all green.
- The flattened vendor /etc walk (ADR-0068) — boots clean, reads
  the 186 vendor bytes, prints the marker.
- The 34-command shell image builds clean in the widened cage.
