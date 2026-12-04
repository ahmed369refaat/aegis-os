# TEST-ONLY keys — never production material

Every file in this directory is a **test fixture key**, committed
because the host tests (and the `#[ignore]`d flight-recorder lane)
need deterministic PEM material:

- `TEST-ONLY-server-key.pem` — the recorded OpenSSL echo server's Ed25519 key
  (the flight fixture's server). TEST-ONLY.
- `TEST-ONLY-hostile-key.pem` — the wrong key of the hostile-peer lane (a
  server that will NEVER match the client's pin). TEST-ONLY.
- `server-cert.pem` / `hostile-cert.pem` / `wrongname-cert.pem` —
  the certificates the two keys and a third name-mismatch case sign.
  TEST-ONLY.

**What these are NOT**: a production trust root, a pinned anchor, a
package-signing key, or any deployed secret. The proof is
mechanical, not nominal — `tls/src/tests/test_only_keys.rs` parses
both committed keys and asserts their seeds are distinct from the
tree's production trust surfaces (the TLS client's pin constant, the
package lane's mkrepo fixture seeds) and from each other. If anyone
ever rotates production material onto one of these values, that test
fails the build.

The committed-key exception in `scripts/check-no-binaries.sh`'s
secret guard is **by name, for these files only** — any new PEM key
must go through the same treatment (test + this README or it fails
review).
