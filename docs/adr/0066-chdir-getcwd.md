# ADR-0066: R10-A — chdir(2)/getcwd(2): the working-directory pair joins the v1 whitelist

- Status: Accepted (R10-A — mapped and implemented in one commit, the
  slice-4 discipline; the arms land with the core executors AND the
  shell commands that speak them)

## The numbers

| Linux nr | internal op | notes |
|----|----|----|
| 80 | SYS_CHDIR (40) | the working directory moves; x-bit walk IS the gate |
| 79 | SYS_GETCWD (41) | the path rebuilt root-ward, chroot-clamped |

Internal 40/41 sit PAST the sub-64 collision belt (33..39), and no
legacy hybrid translation touches either — an internal-ABI domain's
call reaches the arm it names (the K22 rename lesson's discipline).
**Additions-inside-v1** (ADR-0061's freeze rule): new numbers join,
no frozen number or shape moves.

## The semantics

- chdir: resolve with the caller's own root/cwd/creds (the same x-bit
  walk every relative path rides); NotADirectory refuses a file; the
  cwd move is POSITION, not authority — no capability change either
  way. In the service profile AND its degraded set (the
  getpid/uname posture: a tightened domain may still know where it
  is and move within what its execute bits allow).
- getcwd: the VFS's own `path_from_root` walk (parent chain → the
  path, expressed RELATIVE TO the chroot root; '/' at the root —
  the honest confined answer, never a host-truth escape). Fixed
  24-hop budget: a corrupt parent cycle fails closed as `NotFound`,
  never a spin; a too-small buffer answers `NameTooLong`, never a
  truncated lie.

Lane proof: the shell lane's `cd`/`pwd` greps (chdir 80 + the
getcwd round-trip witness), and five host tests in
tests/linux_like.rs (round-trip, ENOTDIR refusal + unchanged cwd,
the chroot-clamped path, the NameTooLong refusal, the profile-surface
pinned).
