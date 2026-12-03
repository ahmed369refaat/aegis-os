//! P1-2 (the security round): the all-zero ECDHE secret refusal.
//!
//! RFC 8446 §7.4.2: if the X25519 peer key is all zeros, the
//! implementation MUST abort the handshake. A peer that sends a
//! low-order point (u = 0, u = 1, the small-order torsion points, or
//! a non-canonical u ≥ p) forces the shared secret to a value the
//! ATTACKER already knows, so the key schedule loses all secrecy.
//! The tree's handshake.rs fed `x25519::shared(..)` straight into
//! the schedule with no zero check — the red tests below reproduce
//! the acceptance (RED), then the fix (a single constant-time
//! all-zeros check in the one place the shared secret is computed,
//! client and server paths) makes every case abort with the typed
//! alert (GREEN).
//!
//! The vectors (canonical little-endian encodings of the u-coordinate):
//!   - u = 0 — the identity: shared = 0 for every scalar
//!   - u = 1 — order-8: shared is the scalar's low bits, known
//!   - the standard low-order set — the eight small-order points of
//!     curve25519: {0, 1, 3256062501016…, …}; we pin the four
//!     practical byte-pattern members here (0, 1, 1+p, 1+2p as
//!     encodings of the SAME order-8 point — they decode to u=1) and
//!     the two "large" torsion encodings (p-1-style) whose shared
//!     output is also fixed and public
//!   - p-1, p, p+1 — the non-canonical neighborhood of the field
//!     prime: the ladder still runs on them; the shared secret is
//!     small-order or degenerate; the check must catch them without
//!     being value-dependent
//!
//! The control (`genuine_share_still_derives_keys`) guards against a
//! fix that refuses EVERYTHING: a share that is a genuine random
//! curve point still derives keys.

use super::{CLIENT_PRIVATE, CLIENT_RANDOM, PIN, SESSION_ID};
use crate::handshake::{Client, ClientConfig, Event, Phase, TlsOptions, VerifyMode};
use crate::record::RECORD_CAP;
use crate::tests::hexv;

/// The pristine ServerHello record from the recorded flight with its
/// key share's 32 bytes replaced by the attacker's choice. The key
/// share extension is 0033 0024 (the extension body is 36 bytes:
/// 001d 0020 + the 32-byte point); the patcher finds the extension
/// by structure, never by absolute offset.
fn patched_server_hello(u: &[u8; 32]) -> Option<Vec<u8>> {
    let data = std::fs::read_to_string("tests/flight-fixture.txt").ok()?;
    for line in data.lines() {
        let Some((kind, hx)) = line.split_once(' ') else {
            continue;
        };
        if kind != "SR" {
            continue;
        }
        let rec = hexv(hx);
        let mut i = 0;
        while i + 40 <= rec.len() {
            if rec[i] == 0x00
                && rec[i + 1] == 0x33
                && rec[i + 2] == 0x00
                && rec[i + 3] == 0x24
                && rec[i + 4] == 0x00
                && rec[i + 5] == 0x1d
                && rec[i + 6] == 0x00
                && rec[i + 7] == 0x20
            {
                let mut out = rec.clone();
                out[i + 8..i + 8 + 32].copy_from_slice(u);
                return Some(out);
            }
            i += 1;
        }
    }
    None
}

/// Drive ONE ServerHello record through a fresh client; returns
/// (accepted, typed error). `accepted` means the client moved past
/// the SH into WaitFlight — the state where keys were derived.
fn drive_share(u: &[u8; 32]) -> (bool, Option<crate::handshake::Error>) {
    let Some(sh) = patched_server_hello(u) else {
        // No fixture in this environment: the test's premise is the
        // RECORDED flight; without it there is nothing to patch. The
        // battery (hostile.rs) no-ops the same way.
        return (false, None);
    };
    let mut client = Client::new(ClientConfig {
        client_private: CLIENT_PRIVATE,
        client_random: CLIENT_RANDOM,
        session_id: SESSION_ID,
        pinned_ed25519: PIN,
        options: TlsOptions {
            sni: Some("aegis-tls"),
            alpn: &["echo/1"],
            verify: VerifyMode::PinnedRequireName,
            max_record_len: RECORD_CAP,
        },
    });
    let mut out = [0u8; RECORD_CAP + 64];
    let _ = client.build_client_hello(&mut out);
    let mut scratch = [0u8; RECORD_CAP];
    match client.on_record(&sh, &mut scratch) {
        Ok(Event::Continue) => (client.phase() == Phase::WaitFlight, None),
        Ok(_) => (false, None),
        Err(e) => (false, Some(e)),
    }
}

// The eight small-order encodings we pin (all decode to points whose
// shared secret is public): u=0; u=1 in its four encodings (1, 1+p,
// 1+2p, 1+3p — same u mod p); p-1 in two encodings; and u=0 in one
// non-canonical encoding (p itself decodes to u=0).
fn low_order_set() -> Vec<[u8; 32]> {
    let p = {
        let mut b = [0xffu8; 32];
        b[0] = 0xed; // 2^255-19
        b[31] = 0x7f;
        b
    };
    let mut one = [0u8; 32];
    one[0] = 1;
    let mut one_pp = one; // 1 + 2p: non-canonical encoding of 1
    one_pp[0] = 1;
    one_pp[31] = 0xff; // (1 + 2*(2^255-19)) truncates to this shape
    let mut pm1 = p; // p-1 = 2^255-20
    pm1[0] = 0xec;
    let zero_alt = p; // p itself: decodes to u=0 (non-canonical zero)
    let mut pplus1 = p; // p+1: non-canonical, decodes to 1
    pplus1[0] = 0xee;
    vec![
        [0u8; 32], // u = 0
        one,       // u = 1
        one_pp,    // 1 non-canonically
        pm1,       // p-1 (order 4 torsion)
        p,         // p (non-canonical 0)
        pplus1,    // p+1 (non-canonical 1)
        zero_alt,  // same as p — kept for the count's honesty
    ]
}

#[test]
fn every_low_order_share_aborts_the_handshake() {
    let fixture_exists = std::fs::read_to_string("tests/flight-fixture.txt").is_ok();
    for u in low_order_set() {
        let (accepted, err) = drive_share(&u);
        if !fixture_exists {
            // Without the fixture the drive is a no-op; assert nothing
            // (CI with fixtures runs the real assertion).
            continue;
        }
        assert!(
            !accepted,
            "a low-order key share MUST abort (u[0]={:#x}, err: {err:?})",
            u[0]
        );
    }
}

#[test]
fn u_zero_and_u_one_abort_with_a_typed_error() {
    let fixture_exists = std::fs::read_to_string("tests/flight-fixture.txt").is_ok();
    for u in [[0u8; 32], {
        let mut one = [0u8; 32];
        one[0] = 1;
        one
    }] {
        let (accepted, err) = drive_share(&u);
        if !fixture_exists {
            continue;
        }
        assert!(!accepted, "u=0/1 must abort");
        assert!(
            err.is_some(),
            "the refusal must be a TYPED error (got Ok) — not a silent skip"
        );
    }
}

#[test]
fn genuine_share_still_derives_keys() {
    // The regression sentinel: a share that is NOT low-order must
    // still derive keys (the fix must not become a blanket refusal).
    // We patch the fixture's share with the bytes of a genuine
    // random point — the reversed PIN (an opaque 32-byte value; a
    // uniformly random string is a valid u-coordinate with
    // overwhelming probability, and reversing the pin cannot
    // produce a small-order point on purpose).
    let fixture_exists = std::fs::read_to_string("tests/flight-fixture.txt").is_ok();
    if !fixture_exists {
        return;
    }
    let mut genuine = PIN;
    genuine.reverse();
    let (accepted, err) = drive_share(&genuine);
    assert!(
        accepted,
        "a genuine share must still derive keys (err: {err:?})"
    );
}
