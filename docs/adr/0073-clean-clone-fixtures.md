# 0073 — a clean clone runs the host tests: generated fixtures, the cfg-gated /bin/pkg image, and a checkout-carried stack default

- **Status**: Accepted (the red→green evidence is in the commit message and CI)
- **Date**: 2026-12-03
- **Fixes**: the clean-clone defect found in the security round (PART 1, item 1)

## Context

A fresh checkout could not run `cargo test`:

1. `kernel-x86_64/src/exec_registry.rs` did
   `include_bytes!("../blob/pkg.bin")` unconditionally, but `blob/pkg.bin`
   is gitignored and only boot.sh's step [0d] builds it — `cargo test
   -p aegis-kernel` failed to COMPILE, not to run.
2. `tests/pkg_lane_cli.rs` / `pkg_lane_provision.rs` embed
   `blob/pkg-fixture/*` (the signed repo fixture), gitignored, built only
   by boot.sh step [0g] — `cargo test` at the workspace root failed to
   compile.
3. The Kernel structure on the host test thread overflowed the default
   2 MiB stack (`adr0026_sync_ipc`, `either_contract`) unless the runner
   remembered to export `RUST_MIN_STACK` by hand.

## Decision

1. **`scripts/build-host-fixtures.sh` — the ONE documented command.** It
   runs the host-side recipes boot.sh uses (gcc userland hello + netcat +
   libaegis, the rustc citizen, the signed repo fixture via `pkg-mkrepo`
   --features signer, and optionally the /bin/pkg manager image + the
   pkg-caller blob for the CI job). One command, no hidden steps; boot.sh
   keeps its own copies (same recipes, same steps) for the boot lanes.

2. **The /bin/pkg include is cfg-gated.** `EXEC_PKG_ELF` is the REAL
   image only in `#[cfg(not(test))]` builds; host-test builds get a LOUD
   16-byte TEST-ONLY stub whose ELF plan fails the cage/plan gates by
   construction. The registry footprint test skips the stub entry
   (documented in the test: the real-image proof belongs to the boot lane
   that carries the bytes); the `spawn_user_elf` host test proves the
   stub's refusal is clean (no identity, no frames) and skips its
   positive half with a printed SKIP marker when the real image is
   absent, running it in full when `scripts/build-host-fixtures.sh`'s
   optional tail built the real `blob/pkg.bin`.

3. **`.cargo/config.toml` carries `[env] RUST_MIN_STACK = "16777216"`.**
   The checkout itself now pins the 16 MiB test-thread stack the Kernel's
   host tests need; contributors and CI no longer depend on remembering
   an environment variable (CI's env block stays as defense in depth).

4. **CI's clean-clone job runs the script.** The root test job's inline
   fixture steps were replaced by the one documented command (plus the
   pkg-image build its lane asserts).

## What this does NOT change

No security decision moves: the kernel's bare-metal build still fails
loudly at compile time if boot.sh step [0d] was skipped (the include
stays in the `not(test)` arm — there is no silent fallback to a stub in
any deployed image); the fixture seeds stay TEST-ONLY pinned (`[0x11]`
root, `[0x22]` repo — never production trust roots); no lane markers
change.

## Evidence (red → green, observed this round)

- RED on the clean tree: `cargo test -p aegis-kernel` → `error: couldn't
  read kernel-x86_64/src/../blob/pkg.bin`; `cargo test` at the root →
  same for `pkg-fixture/trust`; `either_contract` stack overflow
  (SIGABRT) — all captured before the fix.
- RED (determinism, found live while building the fix): a fixture built
  AFTER a local gcc rebuild of `netcatd.bin` embeds the local compiler's
  bytes, and the byte-exact host test compares against the TRACKED
  blob → `the installed netcat must be the stripped socket client,
  byte-exact` failed. The script therefore builds the fixture from the
  TRACKED payloads and never regenerates gcc payloads unless FORCE=1
  (which regenerates the fixture too, and is committed as a pair).
- GREEN after the script + cfg gate + config pin: `cargo test
  --workspace` → 1076 passed, 0 failed on a clean tree with the fixtures
  built by the one command; with the real pkg.bin present the skipped
  positive halves run (1/1 in the targeted rerun).
