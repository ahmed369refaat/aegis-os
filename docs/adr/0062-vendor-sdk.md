# ADR-0062: R6-C — the minimal vendor SDK (domain + service + package)

- Status: Accepted (R6 — the work order's SDK item, "minimal vendor
  SDK (domain + service + package)")
- Crate: `sdk/` (`aegis-sdk`, workspace member), doc: `sdk/README.md`
- Lane checks: `cargo test -p aegis-sdk` (6), `cargo test -p
  aegis-pkg --test sdk_twin` (2 — the twin), `scripts/check-sdk-hygiene.sh`

## The three surfaces (what a vendor touches, nothing more)

1. **Domain** (`sdk/src/domain.rs`): the profile CATALOG — the ten
   kernel classes (`service`…`app`) with their quota/sensitivity/
   children numbers and a plain-language blurb each, plus
   `DomainSpec::validate` (profile known + exe well-formed). The
   syscall MASKS stay kernel-side on purpose: a vendor picks a
   class, never a mask — the policy core owns the numbers, exactly
   as ADR-0061's freeze holds.
2. **Service** (`sdk/src/service.rs`): the E4-1 supervisor-table
   wire. `Service::with_deps` → `Table::settle` (typed refusal on a
   dangling dep or a CYCLE; declaration-stable Kahn reorder, the
   kernel algorithm's twin) → `SettledTable::encode` — the exact
   data-page bytes PID 1's mode-4 blob walks (count u8; per record
   budget u8, path_len u8, path NUL-padded to 128, deps LE u16 × 2,
   the 0xFFFF sentinel).
3. **Package** (`sdk/src/package.rs`): the `.akp` MANIFEST half of
   the AKP1 wire — `Builder::new(name, semver)` with the
   two-part-namespace + lowercase-alnum rules, files with
   path/perm/size/sha256 (setuid bits REFUSED — a vendor cannot
   plant a privileged bit), deps/conflicts/provides/replaces,
   `serialize()` to the canonical AMFT bytes. Build metadata is
   inexpressible (SemVer supply-chain rule). Signing stays
   out-of-band: the operator provisions repo keys, the vendor never
   sees one.

## The discipline this crate carries

- **no_std, zero dependencies** — a vendor builds it with no lock
  on our tree (`[dependencies]` is empty; the hygiene check counts
  it).
- **No panics on vendor input** — every fallible entry returns
  `Result` with a typed error naming the vendor's mistake
  (ZeroBudget, BadPathLen, TableFull, DanglingDep, Cycle,
  BadName, BadPerm, …). `scripts/check-sdk-hygiene.sh` enforces:
  no unsafe, no panic-class calls on the API surface, zero deps —
  and runs on the lane next to `check_unsafe.sh`.
- **The twin is the teeth** (`pkg/tests/sdk_twin.rs`): the SDK's
  manifest bytes go through the REAL `Manifest::parse` and read
  back field-exact; the SDK's service bytes go through the kernel's
  own `ServiceTable::decode` and read back as the same table. If
  either side drifts, CI goes red BEFORE a vendor builds on a
  broken wire. The SDK follows the kernel, never leads it.

## Found-live this round (the environment's own lesson)

The pkg suite's `tests::dbtx::audit_detects_tampering` overflows
the DEFAULT host thread stack in this sandbox — on the CLEAN tree
(git-stash verified: without R6-C's changes it fails the same
way). The lane's tests run green with `RUST_MIN_STACK=16777216`
(49+11+2 passing). Recorded here so the next session does not
mistake it for a regression: it is the sandbox's default stack,
not the tree. The SDK's own tests (6) and the twin (2) are
unaffected either way.

## Deliberately NOT in the SDK

- No spawn API (the kernel's `spawn_user_blob` call site is the
  integrator's; a vendor never spawns).
- No hash, no signature (see above — out-of-band by policy).
- No syscall numbers (ADR-0061 froze them; the SDK never restates
  the table, it writes the two WIRES the frozen ABI carries).
