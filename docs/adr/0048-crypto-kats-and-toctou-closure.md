# ADR-0048: E0-3 — the crypto KAT map and the TOCTOU test closure

- Status: Accepted (E0-3 closure round)
- Date: 2026-11-30

## The KAT / known-answer map (audited — all green, all this round)

### TLS 1.3 (`tls/`)
- x25519: RFC 7748 §6.1 Alice/Bob pairs, §5.2 one-iteration vector,
  the clamp shape, randomized independent pairs.
- ChaCha20: RFC 8439 §2.4.2 block test.
- Poly1305: RFC 8439 §2.5.2.
- AEAD: RFC 8439 §2.8.2 (the sunscreen vector) + randomized pairs.
- HKDF: RFC 5869 test cases 1-3 (extract+expand), refusal of absurd
  lengths.
- The 300-case AEAD fuzz corpus (recorded flight) and the full
  hostile battery: every-byte mutation sweeps, every truncation,
  header lies and garbage, structural downgrade refusal, trust-flag
  refusal by name, flight replay refusal, storm-then-real-flight.
- The recorded OpenSSL flight replays end-to-end (client with the
  recorded ServerHello..Finished).

### pkg (`pkg/`)
- Ed25519: RFC 8032 vector 1 (+ tamper rejection).
- SHA-256 / SHA-512: FIPS vectors. CRC-32: the known vector.
- Constant-time: `ct_eq` fold-xor (no secret-dependent branch), used
  by every digest/signature comparison including the new test below.

## The gap this round closed: the TOCTOU valve had no test

`reverify_staged` (pkg/src/transaction.rs) is the THREAT_MODEL §5
mitigation: after a staged file is written, it is RE-OPENED through a
fresh fd and re-hashed before any rename — a racing writer between
the write and the verify is detected and the transaction aborts. The
design was documented; the DIRECT test did not exist (the battery
covered tampered PACKAGES at the signature layer, not the staged-file
race at the filesystem layer).

`reverify_staged_refuses_a_racing_writer_and_passes_the_honest_one`
(pkg/src/tests/mod.rs, mod dbtx) proves both directions on the real
valve over the in-memory Fs: the honest staged file passes the
fresh-open re-hash, and a racing writer that flips ONE byte between
the staging write and the re-open is refused with the typed
`HashMismatch` ("staged file changed between write and verify") —
never a panic, never a silent pass. The valve moved from private to
`pub(crate)` for the test (pure I/O: open, read, hash, compare — no
new capability surface).

## Verification

- pkg: 49/49 host tests (was 48; +1 the TOCTOU test).
- TLS: its full suite green (the hostile battery + the KATs above).
- The signed-install lanes (`--verify`, `--verify-q35`) carry the
  end-to-end proof: Ed25519-verified installs, upgrades, removes.
