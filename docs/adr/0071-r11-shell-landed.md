# ADR-0071: R11 — the shell lands: the five-layer boot-forensics fix chain

- Status: Accepted (every layer found live, instrumented, fixed, re-booted)

## The chain (each refusal named by instrumentation, then fixed)

1. **The 1 MiB kernel stack overflowed** — err=2 writes to the ABSENT
   guard page (cr2 guard+0x58/+0x1058, `driver_stack_step` prologue).
   Fix: `linker.ld` stack 1024K → 2048K (image still inside the two
   2 MiB stub leaves; the ASSERT stays 0x600000).
2. **The COW-Copy OOM at the E1-2 window** (ADR-0069's OPEN): pool
   4096 → 8192 frames restored the headroom; init passes.
3. **MemError::GuardGap refused the shell's own segments**: text
   [0x400000,0x406000) touching data at 0x406000 violates the lib's
   guard-gap policy BETWEEN one image's regions. Fix: `sh.ld` data →
   0x407000 (one-page gap).
4. **Cage + quota refusals**: /bin/sh moved from CANONICAL (3-page
   cage) to a new `SHELL` ExecLayout (128-page cage, 16-page stack at
   0x600000) + `shell_entry` in the registry.
5. **STAT's wire ABI**: newfstatat(262) is (dirfd, path, buf, flags);
   the arm passed (a1, a2) = (dirfd, path) → EFAULT on every shell
   stat. Fix: branch on the RAW nr — 262 reorders to (a2, a3), the
   internal 34 keeps (a1, a2) (the pkg image's raw ABI).
6. **`false` killed the shell**: cmd_bool returned `which` — false
   became a "failed command" → exit(97) mid-session. Fix: both true
   and false are command SUCCESSES (the word's job is the status).
7. **The session's own bug**: `rmdir /pub/shdir` with moved.txt still
   inside → ENOTEMPTY was CORRECT; the session now removes moved.txt.
8. **The vendor /etc mounts on every lane** (not just product): the
   shell session's final `cat /etc/os-release` needs it.

## The proof

The shell session runs the 34-command script: 30+ markers printed
through `mv`/`rm`/`rmdir`/`ls`/`cd`/`pwd`, ending at the vendor cat.
