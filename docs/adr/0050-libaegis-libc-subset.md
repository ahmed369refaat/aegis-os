# ADR-0050: E1-1 — libaegis, the libc subset

- Status: Accepted (E1-1 first slice)
- Date: 2026-11-30
- Files: `userland/libaegis/{libaegis.h,libaegis.c,libaegis-test.c,libaegis.ld}`
- Lane: `--verify` — the `[LIBC]` markers + `BOOT VERIFY: PASS`

## What it is

The first HOSTED libc subset this userland has had: everything the
productized shells/services need that freestanding code has been
re-implementing inline (the README's roadmap item 3, scoped to the
subset the shipped blobs actually use):

- **malloc/free** — first-fit free list over page-granular arenas
  taken from the kernel's mmap. Two classes: SMALL (<= 504 B
  payload; 4-KiB arenas carved into fixed 512-B blocks, O(1)
  alloc/free, zero intra-block fragmentation, the header doubles as
  the free-list link) and LARGE (one dedicated mmap rounded to
  pages; free munmaps wholesale). Fail-closed: arena growth that the
  kernel refuses answers NULL — never a panic, never a wait.
- **stdio subset** — `puts`/`putu32`/`put_hex` over WRITE(1) with
  fixed-width formatters (no printf machinery: the exec cage is one
  page of text; the subset must stay small enough to ride it).
- **string/memory** — strlen/memset/memcpy (integer-only: this ring 3
  carries no FPU/SSE state, which is also why the build uses
  `-mgeneral-regs-only`).

## The ABI choice (documented, deliberate)

libaegis speaks the SPAWNED-DOMAIN internal ABI (the v0.4 hybrid
numbers: read=0/write=1/open=2/mmap=4/.../exit=63) — the ABI the
netcat client and the shell already speak, and the one
`spawn_user_elf` launches under. The Linux-v1 renumbering stays
Phase 5's ABI-VERSION table (ADR-0003's note); a `linux_to_core`
wrapper is a thin future layer, not a fork.

## The acceptance program (the proof, not a claim)

`libaegis-test.c` runs at ring 3 under the CANONICAL exec contract
(domain 40, service profile) and proves every layer:

1. the SMALL class: 16 live pointers of mixed sizes — distinctness
   asserted, contents checksummed, half freed, eight re-allocs, the
   live halves' checksums re-verified (a carving or use-after-free
   bug corrupts a neighbor and fails step 53);
2. the LARGE class: an 8-KiB block (two arenas) — written at a
   stride, checksummed, memset across the page boundary, the sum
   MUST change (step 55), freed;
3. the string family on a live buffer (steps 56-57);
4. the formatters: `putu32(48879)=48879`,
   `put_hex(0xdeadbeefcafe)=deadbeefcafe` — the lane greps the exact
   byte sequences;
5. WRITE(1) itself — every `[LIBC]` line.

Exit 0 = every layer verified; steps 50-59 name the broken layer.
The step drains via the run slot or the completed mailbox (the
dispatch shape the M3 steps established) and halts loudly on any
nonzero exit — never a silent lie.

## Verification

- `--verify`: all six `[LIBC]` markers + `[LIBC] libaegis: exit 0` +
  BOOT VERIFY: PASS.
- Host: kernel 346/346, core 480/480, pkg 49/49 (unchanged — the
  image is data to the kernel, the proof runs on the machine).

## Residuals (named)

- `fork()`/`execve()` wrappers and a `readline` on fd 0 are the next
  slice (the shell and pkg consume them next round).
- The v1-Linux wrapper layer waits on Phase 5's ABI-VERSION table.
