//! The SDK's own unit tests: each surface round-trips and every
//! refusal is typed (fail-closed on vendor mistakes).

use crate::domain::{profile_named, DomainSpec};
use crate::package::{Builder, Dep, FileSpec, ManifestError, SemVer};
use crate::service::{Service, ServiceError, Table};

// ── domain ──────────────────────────────────────────────────────────

#[test]
fn catalog_has_the_ten_kernel_profiles() {
    // The catalog names exactly the ten classes the kernel's
    // profile.rs defines — a new kernel profile lands with its SDK
    // card or this count goes red (the twin discipline).
    assert_eq!(crate::domain::CATALOG.len(), 10);
    for name in [
        "service",
        "parser",
        "driver",
        "plugin",
        "netd",
        "tcpip",
        "net-client",
        "pkg",
        "pkg-caller",
        "app",
    ] {
        assert!(profile_named(name).is_ok(), "missing {name}");
    }
    assert!(profile_named("superuser").is_err());
}

#[test]
fn domain_spec_validates_shape() {
    let card = DomainSpec {
        profile: "service",
        exe: "/bin/vendor-thing",
    }
    .validate()
    .expect("valid spec");
    assert_eq!(card.quota_pages, 256);
    assert!(DomainSpec {
        profile: "nope",
        exe: "/bin/x"
    }
    .validate()
    .is_err());
    assert!(DomainSpec {
        profile: "service",
        exe: ""
    }
    .validate()
    .is_err());
}

// ── service ─────────────────────────────────────────────────────────

#[test]
fn service_table_settles_and_encodes_the_e4_1_wire() {
    // Declared OUT of order (sh depends on pkg, pkg after it) — the
    // settle must reorder exactly as the kernel's
    // reorder_topological does (declaration-stable Kahn).
    let mut t = Table::new();
    t.push(Service::with_deps("/bin/pkg", 1, &[1]).expect("pkg spec"))
        .expect("push pkg");
    t.push(Service::new("/bin/sh", 2).expect("sh spec"))
        .expect("push sh");
    let settled = t.settle().expect("a DAG");
    assert_eq!(settled.len(), 2);
    let mut out = [0u8; 1 + 8 * crate::service::RECORD_BYTES];
    let n = settled.encode(&mut out).expect("encodes");
    assert_eq!(n, 1 + 2 * crate::service::RECORD_BYTES);
    assert_eq!(out[0], 2);
    // First record: sh (dep-free after the reorder) — budget 2,
    // path "/bin/sh" NUL-padded.
    assert_eq!(out[1], 2);
    assert_eq!(out[2], 7);
    assert_eq!(&out[3..10], b"/bin/sh");
    assert_eq!(out[3 + 127], 0);
    // The deps sentinel (0xFFFF) survives on the wire: record 0's
    // deps sit at 1 + 0*RECORD + (2 + 128) = 131..133.
    assert_eq!(out[131..133], [0xFF, 0xFF]);
    // Record 1 is pkg: budget 1, path "/bin/pkg", and its dep
    // points at index 0 (sh, after the reorder) — the E4-1 wire's
    // whole point.
    assert_eq!(out[1 + crate::service::RECORD_BYTES], 1);
    assert_eq!(
        &out[3 + crate::service::RECORD_BYTES..11 + crate::service::RECORD_BYTES],
        b"/bin/pkg"
    );
    // pkg's dep on the wire is declaration index 1 (sh) — the
    // kernel's encode writes the DECLARED indices; the blob's
    // walker sees the settled order and the declared dep alike
    // (the twin pins the kernel's exact behavior).
    assert_eq!(
        out[131 + crate::service::RECORD_BYTES..133 + crate::service::RECORD_BYTES],
        [0x01, 0x00]
    );
}

#[test]
fn service_refusals_are_typed() {
    assert_eq!(
        Service::new("/bin/x", 0).unwrap_err(),
        ServiceError::ZeroBudget
    );
    assert_eq!(Service::new("", 1).unwrap_err(), ServiceError::BadPathLen);
    // A cycle: two services each depending on the other.
    let mut t = Table::new();
    t.push(Service::with_deps("/bin/a", 1, &[1]).expect("a"))
        .expect("push");
    t.push(Service::with_deps("/bin/b", 1, &[0]).expect("b"))
        .expect("push");
    assert_eq!(t.settle().unwrap_err(), ServiceError::Cycle);
    // A dangling dep: index 2 in a two-service table.
    let mut t = Table::new();
    t.push(Service::with_deps("/bin/a", 1, &[2]).expect("a"))
        .expect("push");
    t.push(Service::new("/bin/b", 1).expect("b")).expect("push");
    assert_eq!(t.settle().unwrap_err(), ServiceError::DanglingDep);
}

// ── package ─────────────────────────────────────────────────────────

#[test]
fn manifest_serializes_the_canonical_amft_wire() {
    let b = Builder::new("acme/widget", SemVer::release(1, 2, 3))
        .expect("name ok")
        .maintainer("ACME vendor team")
        .expect("maintainer ok")
        .description("The widget package")
        .expect("description ok")
        .dep(Dep {
            name: "acme/lib",
            min: SemVer::release(2, 0, 0),
        })
        .expect("dep ok")
        .file(FileSpec {
            path: "/usr/bin/widget",
            perm: 0o755,
            size: 8670,
            sha256: [0xAB; 32],
        })
        .expect("file ok");
    let mut out = [0u8; crate::package::MAX_MANIFEST];
    let n = b.serialize(&mut out).expect("serializes");
    assert_eq!(&out[..4], b"AMFT");
    assert_eq!(u16::from_le_bytes([out[4], out[5]]), 1);
    assert_eq!(out[6], 11); // "acme/widget".len()
    assert_eq!(&out[7..18], b"acme/widget");
    // version u32s at 18..30
    assert_eq!(u32::from_le_bytes([out[18], out[19], out[20], out[21]]), 1);
    assert_eq!(n > 30, true); // the rest of the manifest follows
                              // The exact length is checked by the kernel-side twin test
                              // (tests/pkg_lane_cli.rs) against the real parser — here we pin
                              // the head shape only.
}

#[test]
fn manifest_refusals_are_typed() {
    assert_eq!(
        Builder::new("widget", SemVer::release(1, 0, 0)).unwrap_err(),
        ManifestError::BadName
    );
    assert_eq!(
        Builder::new("acme/widget/sub", SemVer::release(1, 0, 0)).unwrap_err(),
        ManifestError::BadName
    );
    assert_eq!(
        Builder::new("A/widget", SemVer::release(1, 0, 0)).unwrap_err(),
        ManifestError::BadName
    );
    // setuid bit refused: a vendor cannot plant a privileged bit.
    let b = Builder::new("acme/widget", SemVer::release(1, 0, 0)).expect("ok");
    assert_eq!(
        b.file(FileSpec {
            path: "/usr/bin/w",
            perm: 0o4755,
            size: 1,
            sha256: [0; 32],
        })
        .unwrap_err(),
        ManifestError::BadPerm
    );
    // relative path refused
    let b = Builder::new("acme/widget", SemVer::release(1, 0, 0)).expect("ok");
    assert_eq!(
        b.file(FileSpec {
            path: "usr/bin/w",
            perm: 0o755,
            size: 1,
            sha256: [0; 32],
        })
        .unwrap_err(),
        ManifestError::BadFilePath
    );
    // description not printable
    let b = Builder::new("acme/widget", SemVer::release(1, 0, 0)).expect("ok");
    assert!(b.description("naïve text").is_err());
}
