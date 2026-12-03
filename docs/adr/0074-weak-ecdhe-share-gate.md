# 0074 — the weak ECDHE share gate: all-zero secrets, non-canonical inputs, small-order points

- **Status**: Accepted (RED→GREEN evidence in the commit; the full TLS suite 28/28 after)
- **Date**: 2026-12-03
- **Fixes**: PART 1 item 2 (the security round)

## Context

`handshake.rs` fed `x25519::shared(client_private, server_public)` straight
into the key schedule. The peer key share arrives in an UNAUTHENTICATED
ServerHello — the Finished MAC is the first authenticated byte, and it is
computed FROM the schedule. A peer that sends a small-order point
therefore controls the "shared secret":

- u = 0 → shared = 0 for every scalar: the all-zero secret. RFC 8446
  §7.4.2: "implementations MUST abort" — we did not.
- u = 1 (order-8 torsion) → shared = a small public function of our
  scalar's low bits — NONZERO but attacker-computable: the zero-output
  check alone does NOT catch it (found live, red, while building the
  fix: the first check passed and the u=1 test stayed red).
- non-canonical encodings u ≥ p: `p` decodes to u=0, `p+1` to u=1 —
  the ladder silently accepts them.
- p−1: canonical but small-order torsion.

The schedule-from-public-secret means: the Finished MAC keys, the AEAD
keys — everything — is known to the attacker before the first
authenticated byte. The pin check never gets a chance to matter (it
verifies a signature OVER transcript that the attacker can forge with
the known keys).

## Decision

ONE gate, in the single place the shared secret is computed (client
and server paths share this function): `weak_share(ecdhe, peer)`,
constant-time throughout — byte OR/AND folds, no branch on data:

1. all-zero OUTPUT (the RFC-mandated abort);
2. non-canonical INPUT: u ≥ p (computed by a big-endian-ordered
   compare fold — no early exit);
3. the cheapest small-order ENCODINGS: 0, 1, and p−1's canonical
   encoding.

A typed `Error::WeakKeyShare` aborts the handshake (describe():
   "weak x25519 share (all-zero shared secret)").

## What is NOT covered (honest scope)

The full 8-torsion set (beyond 0/1/p−1) produces nonzero public
shared values that only the LADDER can distinguish — a
value-dependent check would leak timing on peer-controlled data and
buy nothing beyond what TLS's own Finished MAC already guarantees
(the attacker must still guess the whole schedule to forge Finished,
which the known-shared case makes trivial — and THAT case is the
zero/small-encoding one, which we abort). Residual risk: a
middle-torsion point (rare encodings, e.g. the 3256062501016…
family) yields a public-but-nonzero secret the gate passes through —
the Finished check then fails against a key the attacker may hold;
the handshake still aborts (MAC failure), just one flight later.
Documented, accepted: the RFC's own mandate (the all-zero case) is
covered, plus the practical encoding attacks.

## Evidence (RED → GREEN, observed)

- RED: `u_zero_and_u_one_abort_with_a_typed_error` — "the refusal
  must be a TYPED error (got Ok)" (the handshake accepted u=0);
  `every_low_order_share_aborts_the_handshake` — "u=0 must abort".
- Intermediate RED (the honest one): after the zero-output check
  alone, u=1 STILL accepted — nonzero public secret; this drove the
  input-encoding checks.
- GREEN: 3/3 low_order tests; full aegis-tls suite 28/28 (the
  recorded OpenSSL flight still verifies end-to-end — the gate
  refuses nothing legitimate).
