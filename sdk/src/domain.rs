//! The domain surface: the profile catalog (the menu a vendor picks
//! from) and the `DomainSpec` that names a domain's profile + exe.
//!
//! WHY A CATALOG: the kernel's `profile.rs` defines ten domain
//! classes with fixed syscall masks, quotas, rights and monitor
//! sensitivity. A vendor writing a service never chooses a syscall
//! mask directly — the POLICY CORE owns the numbers (ADR-0061's
//! freeze holds them). The vendor picks a CLASS; the numbers ride
//! with it. This module is the documented menu: the same ten names,
//! the same numbers, printed here so a vendor never reads kernel
//! source to know what `service` may do.
//!
//! The numbers below are PINNED to `src/profile.rs` at the R6-C
//! commit by the twin-check (`check-persist-twin.py` discipline):
//! a kernel-side change without this SDK following it fails the
//! doc lane, not a boot three weeks later.

use core::result::Result as CoreResult;

/// One profile class row: the vendor-facing summary of the kernel's
/// `DomainProfile` (name, quota, sensitivity, what it can do in one
/// line). The syscall BITMASKS stay kernel-side — a vendor never
/// needs them, and printing them here would only invite drift.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ProfileCard {
    /// The profile name (spawns reference it by this exact string).
    pub name: &'static str,
    /// Memory quota in 4 KiB pages (the kernel enforces at spawn).
    pub quota_pages: usize,
    /// Monitor sensitivity 0..=100 (higher = tighter thresholds).
    pub sensitivity: u8,
    /// Max live+zombie children (fork/spawn limit).
    pub max_children: u16,
    /// What this class is FOR (one line, vendor-plain).
    pub blurb: &'static str,
}

/// The catalog: the kernel's ten domain classes, vendor-documented.
/// Order matches `src/profile.rs`'s constructor order so the twin
/// check can diff them line-by-line.
pub const CATALOG: &[ProfileCard] = &[
    ProfileCard {
        name: "service",
        quota_pages: 256,
        sensitivity: 40,
        max_children: 8,
        blurb: "General ring-3 service: file I/O, full IPC, pipes, \
                wait/exit. The default for supervised binaries.",
    },
    ProfileCard {
        name: "parser",
        quota_pages: 64,
        sensitivity: 70,
        max_children: 2,
        blurb: "Untrusted file parser (image/font/document decoder): \
                read + map only, no IPC, no children of note. \
                The hostile-input class.",
    },
    ProfileCard {
        name: "driver",
        quota_pages: 64,
        sensitivity: 85,
        max_children: 0,
        blurb: "Device driver domain: the whole surface is its OWN \
                device-register channel plus exit. No file I/O, \
                no IPC, no ioctl.",
    },
    ProfileCard {
        name: "plugin",
        quota_pages: 128,
        sensitivity: 60,
        max_children: 2,
        blurb: "Confined plugin: a subset of service's surface for \
                loadable extension code the host does not trust \
                fully.",
    },
    ProfileCard {
        name: "netd",
        quota_pages: 256,
        sensitivity: 50,
        max_children: 4,
        blurb: "Network daemon: the brokered socket family (bind/\
                listen/accept/connect/send/recv) plus IPC and files.",
    },
    ProfileCard {
        name: "tcpip",
        quota_pages: 512,
        sensitivity: 45,
        max_children: 4,
        blurb: "The TCP/IP stack domain: the privileged net core \
                (segments, the stack's own sockets, devreg) — one \
                per machine, spawned by the boot, not by vendors.",
    },
    ProfileCard {
        name: "net-client",
        quota_pages: 128,
        sensitivity: 30,
        max_children: 4,
        blurb: "An application that USES the network: brokered \
                sockets only (no bind to privileged ports, no \
                devreg), plus files and IPC.",
    },
    ProfileCard {
        name: "pkg",
        quota_pages: 384,
        sensitivity: 35,
        max_children: 4,
        blurb: "The package manager: file I/O, the install \
                transaction's WAL, IPC to the supervisor — the \
                class `/bin/pkg` runs in.",
    },
    ProfileCard {
        name: "pkg-caller",
        quota_pages: 128,
        sensitivity: 40,
        max_children: 4,
        blurb: "A client that ASKS the package manager to do work \
                (IPC-heavy, small quota): the class the pkg-caller \
                example runs in.",
    },
    ProfileCard {
        name: "app",
        quota_pages: 192,
        sensitivity: 30,
        max_children: 4,
        blurb: "An end-user application: files, pipes, IPC, \
                sockets as a net-client. The user-facing class.",
    },
];

/// Look up a catalog card by profile name. `Err` carries the catalog
/// (the legal names) so the caller can print the menu — a typo in a
/// domain spec is a BUILD error at the vendor, never a runtime
/// surprise at boot.
pub fn profile_named(name: &str) -> CoreResult<ProfileCard, &'static [ProfileCard]> {
    CATALOG
        .iter()
        .find(|c| c.name == name)
        .copied()
        .ok_or(CATALOG)
}

/// A vendor's domain declaration: the profile class (by name) + the
/// exe path (the exec-registry slot the binary will ride) + the
/// domain's ABI dialect for the supervisor's table.
///
/// The SPEC is documentation + validation only — the kernel's
/// `spawn_user_blob` call site (kmain) turns these into a real
/// domain at boot; the SDK never pretends to spawn one itself.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DomainSpec {
    /// The profile name (must be in [`CATALOG`]).
    pub profile: &'static str,
    /// The exec-registry path (e.g. "/bin/vendor-thing"). Registry
    /// slots are provisioned by the integrator; the SDK validates
    /// shape only: non-empty, NUL-free, ≤ 127 bytes (the registry
    /// and the service wire share the 128-byte bound).
    pub exe: &'static str,
}

/// The typed refusal for a malformed domain spec. Fail-closed: a
/// bad spec is a build error, never a skipped domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DomainSpecError {
    /// The profile name is not in the catalog (the legal names are
    /// in the error, so the failure message is self-documenting).
    UnknownProfile,
    /// Empty exe path.
    EmptyExe,
    /// Path exceeds the 127-byte registry bound.
    ExeTooLong,
    /// Path carries a NUL (wire-corrupting byte).
    ExeHasNul,
}

impl DomainSpec {
    /// Validate the spec (profile known + exe well-formed).
    pub fn validate(&self) -> CoreResult<ProfileCard, DomainSpecError> {
        let card = profile_named(self.profile).map_err(|_| DomainSpecError::UnknownProfile)?;
        if self.exe.is_empty() {
            return Err(DomainSpecError::EmptyExe);
        }
        if self.exe.len() >= 128 {
            return Err(DomainSpecError::ExeTooLong);
        }
        if self.exe.as_bytes().contains(&0) {
            // A &str cannot contain a NUL in Rust, but the check
            // stays: a future c-string refactor cannot silently
            // corrupt the wire.
            return Err(DomainSpecError::ExeHasNul);
        }
        Ok(card)
    }
}
