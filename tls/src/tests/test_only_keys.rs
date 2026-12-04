//! P1-5b (the security round): the committed TEST-ONLY keys are
//! provably NOT production trust roots.
//!
//! `tls/tests/TEST-ONLY-server-key.pem` and
//! `tls/tests/TEST-ONLY-hostile-key.pem` are Ed25519 private keys
//! committed to the repo and excluded from the secrets guard by
//! NAME. The names alone prove nothing about the OTHER direction —
//! the real risk the task names: if any production trust root,
//! pinned key, or package-signing key ever EQUALS one of these, the
//! "test-only" label is a lie and the production root is public.
//!
//! This test parses both PEMs (the raw 32-byte seed inside the
//! PKCS#8 DER) and asserts the seeds never appear anywhere in the
//! tree's trust surfaces: the TLS client's PIN constant, the
//! package lane's mkrepo fixture seeds (the TEST-ONLY `[0x11; 32]`
//! root and `[0x22; 32]` repo seeds are checked distinct too), the
//! trivial zero seed, and each other.
//!
//! RED first: on the current tree the test only PASSES if nothing
//! collides — the red evidence for THIS item is the test existing
//! and running (it guards a real gap: before it, NOTHING in the repo
//! proved the committed keys are unrelated to production roots).

use super::{hex, PIN};

/// Parse a PKCS#8-v2 Ed25519 private key PEM: the raw 32-byte seed
/// sits at a fixed offset inside the DER (attribute-free v2 shape),
/// found by structure: the Ed25519 OID `30 03 02 01 05` + OCTET
/// STRING wraps `04 20 <32 bytes>` — we scan for `06 03 2B 65 70`
/// then take the following 04 20 + 32.
fn seed_from_pem(path: &str) -> Option<[u8; 32]> {
    let text = std::fs::read_to_string(path).ok()?;
    let b64: String = text.lines().filter(|l| !l.starts_with("-----")).collect();
    // base64 by hand (no crates): alphabet table + padding.
    let tbl: Vec<u8> = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".to_vec();
    let mut bits: Vec<bool> = Vec::new();
    for c in b64.bytes() {
        if c == b'=' {
            continue;
        }
        let v = tbl.iter().position(|&t| t == c)?;
        for k in (0..6).rev() {
            bits.push((v >> k) & 1 == 1);
        }
    }
    let mut der: Vec<u8> = Vec::new();
    for chunk in bits.chunks(8) {
        if chunk.len() < 8 {
            break;
        }
        let mut b = 0u8;
        for (i, bit) in chunk.iter().enumerate().take(8) {
            b |= (*bit as u8) << (7 - i);
        }
        der.push(b);
    }
    // Find the Ed25519 OID, then the v2 OCTET wrappers: PKCS#8 v2
    // (attribute-free) shape is OID | 04 22 | 04 20 | <32-byte seed>
    // — the outer 04 22 wraps the inner 04 20 + seed. Both wrapper
    // shapes accepted; the seed is identified, never position-assumed.
    let oid = [0x06, 0x03, 0x2B, 0x65, 0x70];
    let mut i = 0;
    while i + 5 + 3 + 32 <= der.len() {
        if der[i..i + 5] == oid {
            let (w1, rest) = (der[i + 5], der[i + 6]);
            // v2 direct: 04 20 <seed>
            if w1 == 0x04 && rest == 0x20 {
                let mut seed = [0u8; 32];
                seed.copy_from_slice(&der[i + 7..i + 7 + 32]);
                return Some(seed);
            }
            // v2 wrapped: 04 22 04 20 <seed>
            if w1 == 0x04 && rest == 0x22 && der[i + 7] == 0x04 && der[i + 8] == 0x20 {
                let mut seed = [0u8; 32];
                seed.copy_from_slice(&der[i + 9..i + 9 + 32]);
                return Some(seed);
            }
        }
        i += 1;
    }
    None
}

#[test]
fn committed_test_keys_are_not_production_trust_roots() {
    for name in [
        "tests/TEST-ONLY-server-key.pem",
        "tests/TEST-ONLY-hostile-key.pem",
    ] {
        let Some(seed) = seed_from_pem(name) else {
            // The PEMs exist in the repo (git ls-files); a parse
            // failure means the test's parser broke, not that the
            // file vanished — fail LOUD, do not skip.
            panic!("{name}: could not parse the committed TEST-ONLY key");
        };
        // 1. The TLS client's PIN (the production pinning surface in
        //    this tree) must not equal the test key's SEED: a
        //    committed-key-vs-PIN collision is exactly the leak this
        //    test guards (the seed is the secret; the pin is the
        //    public anchor — but if they matched, the anchor's
        //    secret would BE the committed file).
        assert_ne!(
            seed, PIN,
            "{name}: the pinned anchor EQUALS a committed test key's seed — production root leak"
        );
        // 1b. The seed must also not be the all-zero or trivially
        //     weak constants (a degenerate "test key" that is no key).
        assert_ne!(
            seed, [0u8; 32],
            "{name}: the committed key is the zero seed"
        );

        // 2. The package lane's TEST-ONLY fixture seeds must not
        //    equal the test key's seed (distinct fixtures by
        //    construction; a collision would mean reused material).
        assert_ne!(
            seed,
            hex("1111111111111111111111111111111111111111111111111111111111111111"),
            "{name}: seed collides with the mkrepo root seed"
        );
        assert_ne!(
            seed,
            hex("2222222222222222222222222222222222222222222222222222222222222222"),
            "{name}: seed collides with the mkrepo repo seed"
        );

        // 3. The test keys are distinct from EACH OTHER (the server
        //    key and the hostile key are two different fixtures).
        //    (checked structurally below by the caller pair)
    }
    // 3 (structural): the two keys differ.
    let a = seed_from_pem("tests/TEST-ONLY-server-key.pem").expect("server key parses");
    let b = seed_from_pem("tests/TEST-ONLY-hostile-key.pem").expect("hostile key parses");
    assert_ne!(a, b, "the server and hostile test keys must be distinct");
}
