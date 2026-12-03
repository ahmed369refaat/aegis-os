# 0075 — the MAC window covers RFC 8446's own record ceiling

- **Status**: Accepted (RED→GREEN: the 4 KiB / 16 KiB tests failed at
  MAC_WINDOW=2084, pass at 16416; full suite 32/32)
- **Date**: 2026-12-03
- **Fixes**: PART 1 item 3 (first half; the forbid/deny half rides the
  same commit)

## Context

`aead::MAC_WINDOW = 2084` capped the static Poly1305 MAC-data buffer
(aad + ciphertext + padding + lengths). Anything above ~2 KiB failed
seal/open with `Err(())`. RFC 8446 allows records up to 2^14 = 16384
content bytes, and real peers fragment close to the ceiling: a
legitimate 16 KiB record made this stack REFUSE instead of
interoperate. The task offered two shapes: raise the bound or make
the refusal explicit (an alert + a documented ABI cap). Raising it is
the only one that inter-operates at all, and the cost is one static
buffer — this is a no-alloc crate built for exactly that discipline.

## Decision

1. **`MAC_WINDOW = 16416`** — the exact worst case for a ceiling
   record: 16384 ct (16-aligned, pad 0) + 5-byte AAD padded to 16 +
   the 16-byte length encoding. One static buffer, reused by every
   seal/open (no allocation, no growth, no per-call cost).
2. **The bound stays a hard, typed refusal**: one content byte past
   the ceiling (16385) is still `Err(())` — the
   `beyond_the_ceiling` test pins it. The window was RAISED, not
   removed.
3. **The tag check is unchanged and still constant-time** — the
   tampered-tag test at full ceiling (flip one tag byte → open fails)
   pins that raising the window weakened nothing.
4. **RECORD_CAP (2048) — the RECORD LAYER's own cap — is untouched.**
   It bounds this CLIENT's receive buffers, negotiated
   `max_record_len`, and the kernel netsock paths; a peer is within
   its rights to send larger records, and if we ever meet one on a
   live lane the AEAD layer now has room for it. (If the record layer
   should also grow its cap, that is a separate decision with its
   own memory accounting — not taken here, not silently.)

## forbid/deny hygiene (the same item's second half)

- `aegis-tls` is and was unsafe-free — now `#![forbid(unsafe_code)]`
  at the crate root: the claim became a compile-time gate.
- `src/netstack` is a module of `aegis-os`, whose root is already
  `#![forbid(unsafe_code)]` — verified, nothing to add.
- The crates where unsafe EXISTS (`tcpip/src/lib.rs` volatile config/
  report shims, `pkg/src/main.rs`) now carry
  `#![deny(clippy::undocumented_unsafe_blocks)]`: a future unsafe
  block without SAFETY text fails the build, not review.

## Evidence (RED → GREEN, observed)

- RED at 2084: `mac_window_covers_a_4k_record` — "a 4 KiB record must
  seal"; `mac_window_covers_the_full_tls_ceiling` — same at 16 KiB.
- GREEN at 16416: 4/4 mac_window tests; full aegis-tls suite
  32/32 (the recorded flight still verifies end-to-end).
