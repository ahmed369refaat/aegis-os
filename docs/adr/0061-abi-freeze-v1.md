# ADR-0061: R6-B — the v1 ABI freeze (the launch contract)

- Status: Accepted (R6 — freezes what v1 vendors compile against)
- Doc-facing half: `docs/ABI-VERSION.md` → "v1 freeze (ADR-0061,
  round R6-B)". This ADR records the decision; that section is the
  contract text.

## What is frozen

The v1 surface, as documented in `docs/ABI-VERSION.md` at the R6-B
commit:

- the **v1 Linux-compatible entry** (ADR-0003): the per-domain
  `Abi::Linux` flag, the whitelist translation table (its
  nr → internal-op membership at this commit, including K21/K22's
  newfstatat 262 and the O_EXCL-honoring O_* set), and every
  convention it carries — pipe's rax/rdx split, mmap's
  exactly-`MAP_PRIVATE|MAP_ANONYMOUS` rule, exit_group's alias,
  the `-ENOSYS` refuse for unmapped nrs;
- the **v0.4 internal surface** (`Abi::Internal`, the round-J blob
  dialect, the default) — the internal ids stay the policy space
  the freeze protects: profiles and masks speak them.

## The freeze rules (short form)

1. Frozen = numbers and shapes: a vendor binary built against this
   table keeps booting on every v1 image.
2. Additions inside v1 are the ONLY allowed change (a new nr joining
   the whitelist; a new honored flag bit) — each a normal PR with a
   doc note. Removal / renumbering / shape change = major bump to v2.
3. Enforcement is the existing review checklist + the host-pinned
   `src/sysabi.rs` table (diff a whitelisted entry's number and the
   review fails under rule 2 by this ADR's line).
4. v2 (not opened in v1) extends the per-domain ABI flag enum — the
   v1 entry is the precedent — and never mutates v1's table.

## Why freeze now (round R6, the launch round)

The vendor SDK (R6-C) lands this round: `sdk/` speaks this table. A
SDK handed to a vendor is a promise; the freeze makes the promise
checkable (the doc's table is the contract, the kernel's `sysabi.rs`
is its implementation, both under review). Freezing before the SDK
ships — not after the first vendor binary lands — is the only order
that makes the SDK's first user safe.
