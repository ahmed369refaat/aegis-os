//! R6-C / ADR-0062: the SDK twin test — the vendor-side manifest
//! builder must serialize bytes the REAL parser accepts, and the
//! SDK's E4-1 service encoder must emit bytes the kernel's own
//! `ServiceTable::decode` reads back as the same table.
//!
//! THE POINT: ADR-0061 froze the ABI; this test is the freeze's
//! teeth. If either side drifts (kernel parser or SDK writer), this
//! test goes red BEFORE any vendor builds a package on a broken
//! wire. The SDK follows the kernel, never leads it.

use aegis_pkg::manifest::{Manifest, SemVer};
use aegis_sdk::package::{Builder, Dep, FileSpec, SemVer as SdkSemVer};
use aegis_sdk::service::{Service, Table as SdkTable};
use aegis_os::proc::{ServiceTable, MAX_DEPS as K_MAX_DEPS, SERVICE_PATH_MAX};

/// The SDK manifest serializes to bytes the real parser round-trips.
#[test]
fn sdk_manifest_parses_through_the_real_parser() {
    let b = Builder::new("acme/widget", SdkSemVer::release(1, 2, 3))
        .expect("name ok")
        .maintainer("ACME vendor team")
        .expect("maintainer ok")
        .description("The widget package")
        .expect("description ok")
        .dep(Dep {
            name: "acme/lib",
            min: SdkSemVer::release(2, 0, 0),
        })
        .expect("dep ok")
        .conflicts("other/anti-widget")
        .expect("conflict ok")
        .provides("acme/widget-core")
        .expect("provide ok")
        .replaces("acme/legacy-widget")
        .expect("replace ok")
        .file(FileSpec {
            path: "/usr/bin/widget",
            perm: 0o755,
            size: 8670,
            sha256: [0xAB; 32],
        })
        .expect("file ok");

    let mut out = [0u8; 4096];
    let n = b.serialize(&mut out).expect("the SDK serializes");

    // THE TWIN: the REAL parser (the kernel-side single reader that
    // decides what is real) accepts the bytes and reads the exact
    // manifest back.
    let m: Manifest = Manifest::parse(&out[..n]).expect("the REAL parser accepts SDK bytes");
    assert_eq!(m.name(), b"acme/widget");
    assert_eq!(
        m.version,
        SemVer::release(1, 2, 3)
    );
    assert_eq!(m.maintainer(), b"ACME vendor team");
    assert_eq!(m.description(), b"The widget package");
    assert_eq!(m.deps_len, 1);
    assert_eq!(m.deps[0].name(), b"acme/lib");
    assert_eq!(m.deps[0].req.lo, SemVer::release(2, 0, 0));
    assert_eq!(m.conflicts_len, 1);
    assert_eq!(m.conflicts[0].name(), b"other/anti-widget");
    assert_eq!(m.provides_len, 1);
    assert_eq!(m.provides[0].name(), b"acme/widget-core");
    assert_eq!(m.replaces_len, 1);
    assert_eq!(m.replaces[0].name(), b"acme/legacy-widget");
    assert_eq!(m.files_len, 1);
    let f = &m.files[0];
    assert_eq!(f.path.as_bytes(), b"/usr/bin/widget");
    assert_eq!(f.perm, 0o755);
    assert_eq!(f.size, 8670);
    assert_eq!(f.sha256, [0xAB; 32]);
    assert_eq!(m.flags, 0);
}

/// The SDK service encoder emits bytes the kernel's own
/// `ServiceTable::decode` reads back as the same table (the E4-1
/// wire's one-writer-one-reader contract, now three writers).
#[test]
fn sdk_service_wire_decodes_through_the_kernel_decoder() {
    // Declared out of order (pkg with a FORWARD dep on sh) — the
    // SDK settles; the decode must read the settled order.
    let mut t = SdkTable::new();
    t.push(
        Service::with_deps("/bin/pkg", 1, &[1])
            .expect("pkg spec"),
    )
    .expect("push pkg");
    t.push(Service::new("/bin/sh", 2).expect("sh spec"))
        .expect("push sh");
    let settled = t.settle().expect("a DAG");
    let mut out = [0u8; 1 + 8 * (2 + SERVICE_PATH_MAX + 2 * K_MAX_DEPS)];
    let n = settled.encode(&mut out).expect("the SDK encodes");

    // THE TWIN: the kernel's decoder reads the SDK's bytes back.
    let k = ServiceTable::decode(&out[..n]).expect("the KERNEL decoder accepts SDK bytes");
    assert_eq!(k.len(), 2);
    assert_eq!(k.get(0).expect("slot 0").path_str(), "/bin/sh");
    assert_eq!(k.get(0).expect("slot 0").budget, 2);
    assert_eq!(k.get(1).expect("slot 1").path_str(), "/bin/pkg");
    assert_eq!(k.get(1).expect("slot 1").budget, 1);
    // The dep survives as the DECLARED index (1 = sh's declaration
    // slot — the wire carries declaration indices; the settle only
    // reorders the records).
    let deps = k.get(1).expect("slot 1").deps;
    let named: Vec<u16> = deps.iter().copied().filter(|&d| d != u16::MAX).collect();
    assert_eq!(named, vec![1]);
}
