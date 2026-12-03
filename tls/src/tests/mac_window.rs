//! P1-3 (the security round): the MAC window covers REAL TLS records.
//!
//! `MAC_WINDOW = 2084` capped the Poly1305 MAC data buffer: any
//! seal/open with aad+ct beyond ~2 KiB fails with `Err(())`. RFC
//! 8446 allows records up to 2^14 = 16384 content bytes; a peer
//! sending a legitimate 16 KiB record (allowed on the wire, and real
//! servers do fragment near it) would make THIS stack's open() fail
//! — not interoperate. The red test below proves the failure at
//! 4 KiB (already above the old cap), then the raised window (2048
//! → 16404 + aad + lengths, TLS's own ceiling) makes it green. The
//! choice (raise vs. refuse with an alert) is ADR-0075: raising
//! keeps interop; the cost is a larger static buffer in the no-alloc
//! crate — measured, bounded, one buffer, reused.

use crate::aead;

#[test]
fn mac_window_covers_a_4k_record() {
    // A 4096-byte plaintext with a 5-byte AAD: a REAL-shape record
    // (inside TLS's 2^14 allowance, beyond the old 2084 cap).
    let key = [7u8; 32];
    let nonce = [9u8; 12];
    let aad = [1u8; 5];
    let pt = [3u8; 4096];
    let mut sealed = [0u8; 4096 + 16];
    let n = aead::seal(&key, &nonce, &pt, &aad, &mut sealed)
        .expect("a 4 KiB record must seal (the window must cover TLS-legal sizes)");
    assert_eq!(n, 4096 + 16);
    let mut back = [0u8; 4096];
    let m = aead::open(&key, &nonce, &sealed, &aad, &mut back).expect("a 4 KiB record must open");
    assert_eq!(m, 4096);
    assert_eq!(back[..], pt[..]);
}

#[test]
fn mac_window_covers_the_full_tls_ceiling() {
    // 2^14 = 16384 content bytes — RFC 8446's own record ceiling;
    // plus the outer overhead the MAC data carries (content-type
    // byte + tag arrive in the ct slice here; the AAD is the
    // 5-byte record header).
    let key = [11u8; 32];
    let nonce = [13u8; 12];
    let aad = [5u8; 5];
    let pt = [2u8; 16384];
    let mut sealed = [0u8; 16384 + 16];
    aead::seal(&key, &nonce, &pt, &aad, &mut sealed).expect("the TLS ceiling record must seal");
    let mut back = [0u8; 16384];
    let m = aead::open(&key, &nonce, &sealed, &aad, &mut back)
        .expect("the TLS ceiling record must open");
    assert_eq!(m, 16384);
}

#[test]
fn mac_window_still_refuses_beyond_the_ceiling() {
    // The window is RAISED, not removed: one byte past the TLS
    // ceiling + overhead still refuses (typed Err, never a panic —
    // the stack's whole discipline).
    let key = [17u8; 32];
    let nonce = [19u8; 12];
    let aad = [1u8; 5];
    let pt = [2u8; 16385];
    let mut sealed = [0u8; 16385 + 16];
    assert!(aead::seal(&key, &nonce, &pt, &aad, &mut sealed).is_err());
}

#[test]
fn a_tampered_tag_on_a_large_record_still_refuses() {
    // The raised window did not weaken the tag check: flip one tag
    // byte on a full-ceiling record and the open must fail.
    let key = [23u8; 32];
    let nonce = [29u8; 12];
    let aad = [1u8; 5];
    let pt = [5u8; 16384];
    let mut sealed = [0u8; 16384 + 16];
    let n = aead::seal(&key, &nonce, &pt, &aad, &mut sealed).expect("seals");
    sealed[n - 1] ^= 0x80;
    let mut back = [0u8; 16384];
    assert!(aead::open(&key, &nonce, &sealed, &aad, &mut back).is_err());
}
