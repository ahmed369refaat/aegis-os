# AegisOS vendor SDK (`sdk/`, R6-C)

The minimal builder library a third-party vendor compiles against:
**three surfaces, zero dependencies, no_std, no panics on vendor
input.** The ABI it writes against is **frozen v1** (ADR-0061) — a
vendor binary built against this SDK keeps working on every v1
image; that is the freeze's whole point.

```text
Domain   — pick a profile from the 10-class catalog (numbers pinned
           to src/profile.rs by the twin discipline), validate the
           exe path.
Service  — declare PID 1's supervisor table (path + budget + deps),
           settle() topologically reorders (declaration-stable
           Kahn), encode() emits the exact E4-1 data-page bytes.
Package  — build the .akp manifest (namespaced name, SemVer, files
           with sha256, deps/conflicts/provides/replaces), then
           serialize() the canonical AMFT bytes.
```

## The runnable example (G6/D1)

`examples/vendor-demo/` — the whole path in one host-runnable
binary (`cargo run` inside that directory; NOT a workspace member,
exactly how a third-party vendor would build):

```text
1. DOMAIN   profile=netd (from the 10-class catalog)  quota_pages=256
2. SERVICE  2 services settled → the E4-1 wire (269 B)
3. PACKAGE  acme/keepalive 1.0.0, 1 file, AMFT = 169 B
```

Its exact manifest and service-table bytes are pinned by two twin
tests (`pkg/tests/sdk_twin.rs`: `vendor_demo_manifest_parses…` and
`vendor_demo_service_wire_round_trips…`) — the kernel's own parser
reads the demo's bytes back, so the example can never drift from the
wire it claims to speak.

## Build it

```bash
cargo build -p aegis-sdk        # builds alone — no lock on our tree
cargo test  -p aegis-sdk        # 6 unit tests
cargo test  -p aegis-pkg --test sdk_twin   # the twin: the REAL
                                           # parser reads the SDK's
                                           # bytes back, byte-exact
bash scripts/check-sdk-hygiene.sh         # no unsafe, no panics,
                                           # zero deps — lane-checked
```

## The vendor's path (the honest shape)

1. Write the manifest and the service table **with this SDK**.
2. Compute each file's SHA-256 with your own toolchain (the SDK
   deliberately links no hash — the kernel re-verifies anyway).
3. Hand the serialized bytes to the integrator. **Signing is
   out-of-band by policy**: repo keys are provisioned by the
   operator, never by the vendor (the `signer` feature on
   `aegis-pkg` is dev-only).
4. The integrator's `pkg-mkrepo` builds the signed `.akp` and the
   repo index; the kernel's parser remains the **single reader that
   decides what is real** — the SDK follows the kernel, never leads
   it (the twin test is the teeth).

## Where the numbers come from

Every constant here (`SERVICE_PATH_MAX=128`, `MAX_SERVICES=8`,
`MAX_DEPS=2`, `MAX_MANIFEST=4096`, …) mirrors the kernel-side
limit it documents; `pkg/tests/sdk_twin.rs` round-trips both wires
through the kernel's own parser/decoder, so a drift on either side
fails CI before any vendor sees a broken wire.
