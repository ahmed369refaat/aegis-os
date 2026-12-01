//! AegisOS vendor SDK (R6-C, ADR-0062) — the minimal three-surface
//! builder library a third-party vendor compiles against.
//!
//! WHAT THIS IS: the frozen-surface wrappers (ADR-0061 froze the
//! contract; this crate is the ergonomic, panic-free path to it):
//!
//! 1. **Domain** — pick a profile from the catalog (the kernel's
//!    ten classes, named and described HERE so a vendor never greps
//!    kernel source), read its budget/quota/sensitivity numbers, and
//!    write the domain's exe path into the spawn slot.
//! 2. **Service** — build the supervisor's service table exactly as
//!    the E4-1 wire wants it: `ServiceSpec::builder("/bin/sh", 2)`
//!    with optional deps, `Table::build().settle()` which validates
//!    and topologically reorders, then `encode()` emits the exact
//!    data-page bytes PID 1 walks (count u8; per service budget u8,
//!    path_len u8, path NUL-padded to 128, deps LE u16 × 2).
//! 3. **Package** — build the `.akp` MANIFEST half (the AKP wire's
//!    first chunk: the `[AKP1]` header the repo fixtures carry):
//!    name `repo/name` (validated two-part), SemVer (no build
//!    metadata — a supply-chain hazard refused at parse time),
//!    maintainer/description, the file list (path+perm+size+sha256),
//!    deps/conflicts/provides/replaces, then `serialize()` to the
//!    exact canonical bytes the package manager's parser reads back.
//!
//! WHAT THIS IS NOT: this SDK never links the kernel, never runs on
//! target, and never mints a signature. Signing is OUT-OF-BAND by
//! policy (the `signer` feature on `aegis-pkg` is dev-only; repo
//! keys are provisioned by the operator, not the vendor). A vendor
//! builds a table/manifest image HERE and hands the bytes to the
//! integrator; the kernel's own parser remains the single reader
//! that decides what is real.
//!
//! SAFETY POSTURE: `#![no_std]`, zero dependencies, **no panics on
//! vendor input** — every fallible entry returns `Result` and every
//! `unwrap`/`expect` on parsed input is forbidden (checked by
//! `scripts/check-sdk-hygiene.sh` on the CI lane). The library only
//! `panic!`s on INTERNAL invariant breakage, which a correct build
//! cannot reach (and the crate is compiled with `panic=abort`
//! anyway — same discipline as the kernel).
//!
//! HONESTY NOTE (the wire's OWN docs): the two wire formats here
//! are PINNED by tests inside the kernel crate (proc.rs host tests
//! for E4-1, manifest.rs tests for AKP). If the kernel's wire
//! changes, the kernel tests fail first — this SDK follows, it
//! never leads.

#![no_std]

pub mod domain;
pub mod service;
pub mod package;

#[cfg(test)]
mod tests;
