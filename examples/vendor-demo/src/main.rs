//! The vendor's path, end to end (G6/D1, the audit round): ONE
//! runnable example that walks every SDK surface the way a real
//! third-party integrator would — no kernel boot required, host-side.
//!
//! The path, in the README's own order:
//!   1. DOMAIN    — pick a profile from the 10-class catalog and
//!                  validate the exe path (what the domain runs AS).
//!   2. SERVICE   — declare a PID 1 supervisor table (two services,
//!                  a forward dep), settle() the DAG, encode() the
//!                  E4-1 wire the kernel writes into PID 1's data
//!                  page (the mode-4 supervisor's own bytes).
//!   3. PACKAGE   — build a manifest (namespaced name, SemVer,
//!                  maintainer/description, one file with its
//!                  SHA-256), serialize() the canonical AMFT bytes.
//!   4. VERIFY    — the manifest bytes go through the REAL kernel
//!                  parser (pkg/tests/sdk_twin.rs's discipline: the
//!                  twin is the teeth) and the E4-1 wire through the
//!                  kernel's own ServiceTable decoder. Both proofs
//!                  run as this crate's tests; the binary prints the
//!                  map for the operator.
//!
//! Signing stays out-of-band by policy (the SDK links no signer):
//! the integrator hands these bytes to pkg-mkrepo, whose signed .akp
//! the kernel's parser remains the single reader of. This example
//! therefore STOPS at exactly the boundary the README draws.
fn main() {
    println!("vendor-demo: the AegisOS vendor path, end to end (host build)");
    println!();
    // ── 1. DOMAIN ──────────────────────────────────────────────
    // A net-facing service rides the netd profile (10 classes,
    // pinned to src/profile.rs by the twin discipline).
    let card = match aegis_sdk::domain::profile_named("netd") {
        Ok(c) => c,
        Err(catalog) => {
            eprintln!("vendor-demo: 'netd' is not in the catalog:");
            for c in catalog {
                eprintln!("  - {} ({})", c.name, c.blurb);
            }
            std::process::exit(1);
        }
    };
    println!(
        "1. DOMAIN  : profile={} quota_pages={}",
        card.name, card.quota_pages
    );

    // ── 2. SERVICE ────────────────────────────────────────────
    use aegis_sdk::service::{Service, Table};
    let mut table = Table::new();
    table
        .push(Service::new("/bin/keepalive", 1).expect("spec"))
        .expect("push");
    table
        .push(Service::with_deps("/bin/sh", 1, &[0]).expect("sh spec with dep"))
        .expect("push");
    let settled = table.settle().expect("the DAG settles");
    let mut wire = [0u8; 512];
    let n = settled.encode(&mut wire).expect("the E4-1 wire encodes");
    println!(
        "2. SERVICE: {} services settled; E4-1 wire = {} bytes",
        settled.len(),
        n
    );

    // ── 3. PACKAGE ────────────────────────────────────────────
    use aegis_sdk::package::{Builder, FileSpec, SemVer};
    // The vendor computes the digest with their own toolchain (the
    // SDK links no hash); this example uses the workspace's own
    // sha256 to keep the demo self-contained.
    let payload: &[u8] = b"#!/aegis/keepalive\n# the net-facing heartbeat service\n";
    // The vendor computes the digest with their own toolchain (the
    // SDK links no hash by policy); this demo uses the workspace's
    // own sha256 crate exactly the way pkg-mkrepo does.
    // sha2 (the digest crate the workspace's own crypto uses):
    // 32 raw bytes, no hex round-trip, no tokio/async pull.
    use sha2::{Digest, Sha256};
    let mut sha = [0u8; 32];
    sha.copy_from_slice(&Sha256::digest(payload));
    let manifest = Builder::new("acme/keepalive", SemVer::release(1, 0, 0))
        .expect("manifest")
        .maintainer("vendor@example.invalid")
        .expect("maintainer")
        .description("the net-facing heartbeat service under PID 1")
        .expect("description")
        .file(FileSpec {
            path: "/bin/keepalive",
            perm: 0o755,
            size: payload.len() as u64,
            sha256: sha,
        })
        .expect("file");
    let mut amft = [0u8; 4096];
    let n = manifest.serialize(&mut amft).expect("the AMFT wire");
    println!(
        "3. PACKAGE: acme/keepalive 1.0.0, 1 file, AMFT = {} bytes",
        n
    );
    println!();
    println!("next (out-of-band, by policy): pkg-mkrepo signs the .akp; the");
    println!("kernel's parser stays the single reader that decides what is real.");
}
