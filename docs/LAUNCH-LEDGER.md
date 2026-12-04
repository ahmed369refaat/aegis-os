# AegisOS v1 — the launch ledger (R6-D)

The work order's final item: the whole system, one page, every
line carrying its own proof link. **DONE** = proven by a green lane
or a host test in the tree at the R6 commit; **OPEN** = designed,
not yet demanded by the work order (the honest future's menu, not
today's promise); **BLOCKED** = the environment cannot host it and
the record says exactly why and what the next step is.

The standing rule (the mission's own): a claim without a proof
link is a lie. The proof links here name FILES + GREP MARKERS, not
feelings — every marker is asserted by the lane scripts, so a red
line in the tree fails a lane before it fails a customer.

## The audit round's status (2026-12-04, `20f47fc`)

The PHASE 0 audit re-verified every DONE row above against the tree
(proof by proof) and closed the one OPEN product gap: **B4 — a third
long-lived service under PID 1** — `/bin/keepalive`, a real ELF64
under the canonical cage whose `[KA]` heartbeat the product lane
greps (`examples/ring3-keepalive/`, host test
`the_real_keepalive_image_loads_and_fits_the_canonical_cage`).
The audit's own named residuals, honest and linked:

- **The keepalive beat counter resets per supervisor cycle** — CLOSED
  the follow-up round (F1): the line is STAMPED (`[KA] b=NN
  ms=XXXXXXXX` — the beat counter and the monotonic ms via
  clock_gettime nr 228), and the lane now reads the lines AS DATA
  (`scripts/check-keepalive-stamps.py`: counter advances, ms
  monotone, gap >= 290 ms). The live proof at the round's commit:
  187 beats, counter 01..bb, gap 302-318 ms — ONE process parking in
  nanosleep and resuming, not a respawn churn (the 300 ms sleep is
  holding per-beat). The stamp's own found-live lesson: nr 263 is
  the stat family (263 died honestly as an unmapped nr on the first
  build); and tv_sec's low half is ts+0, not ts+4.
- **D1/D2 (vendor path)**: CLOSED the same round —
  `examples/vendor-demo/` walks the whole SDK path host-runnable
  (domain + service table + package manifest; its exact bytes pinned
  by the two `vendor_demo_*` twin tests), and
  `scripts/check-launch-readiness.sh` is the executable GO/NO-GO
  checklist: 16/16 GO at the round's commit (host suites + blobs +
  docs + the four QEMU lanes).
- **C1 — CLOSED the follow-up round (F2/C1)**: the BLOCKED-2 verdict
  was retired by building a stock (non-`+ds`) QEMU 10.0.13 from
  source and probing the request path inside virtio-blk.c — the
  IOERR was the GUEST's own 1-byte inhdr bug (`desc[2].len=4` for a
  1-byte struct), not the environment. The read is TRUTH-OK on both
  QEMU builds; the environment was always innocent.

## DONE — the launch image's proven surface

| What | The proof |
|----|----|
| The policy core (masks, capabilities, attenuation-only, W^X, monitor) | `cargo test` — 1023/0 at R4; `scripts/check_unsafe.sh` (unsafe allowlist, ratcheted) |
| The v1 ABI (Linux-compatible entry, the whitelist, per-domain `Abi` flag) | host tests + `docs/ABI-VERSION.md`; FROZEN by ADR-0061 (R6-B) |
| The supervisor services (mode-4 table: `/bin/pkg` + `/bin/sh` + `/bin/keepalive` — the net-facing heartbeat — the DAG, the forever-restart loop) | `boot.sh --verify-product` — the `[R4]` three-service marker, `[SH] up`, the `[KA] heartbeat` lines (187 in the 45 s window; G2/B4, the audit round `20f47fc`) |
| The package manager end to end (signed repo, solve, install, the K22 CLI lane) | `cargo test -p aegis-pkg` (49+11+2, `RUST_MIN_STACK=16777216` — see ADR-0062's environment note); `scripts/check-pkg-image.py` |
| The vendor SDK (domain + service + package; the frozen ABI's ergonomic half) | `cargo test -p aegis-sdk` (6); `pkg/tests/sdk_twin.rs` — the REAL parser reads the SDK's bytes back, byte-exact |
| SMP (PSCI wake, per-core MMU/GIC/timer, IPI round trip) — both lanes | `boot.sh --verify-smp` (x86, 2 cores); `scripts/aa64-boot.sh` (aarch64, the eight `[AA64]` proofs) |
| The interrupt chain (broker-owned vectors, IOAPIC, MSI-X, VT-d IRTE remapping) | `boot.sh --verify-q35-ir`; the q35/no-IOMMU lanes (`--verify-q35`, `--verify-q35-noiommu`) |
| The driver stack (AHCI/ext2 + GPT/ESP, virtio-blk/net/rng, e1000e, NVMe, HD-audio, PS2) | `boot.sh --verify` (the full QEMU lane, 54 s at R4); `--verify-e1000e`, `--verify-ps2`, `--verify-audio` |
| The GPU domain + the WAV/audio path | `--verify-gpu`, `--verify-audio` (the screen + wav checks: `scripts/check_gpu.py`, `check_wav.py`, `check_screen.py`) |
| The shell session (the interactive ring-3 session over the ext2 root) | `boot.sh --verify-shell` (session transcript: `scripts/shell-session.txt`) |
| Persistence (the RW disk image across boots, the ext2 mutations) | `boot.sh --verify-persist` (`scripts/mkext2-rw.py`) |
| The bare-metal boot path (SeaBIOS/GRUB → El Torito → multiboot → the kernel, no `-kernel`) | `boot.sh --verify-iso` — **BOOT VERIFY: PASS** (green again: R1's `MB_FLAGS 0x7` bit was the multiboot-1 *video-mode* request, which killed GRUB's load under `-display none`; cleared to `0x3` — see ADR-0060's found-live); **BIOS/ISO-only for v1 by ADR-0060 (R6-A)** |
| The aarch64 twin's core (the boot, the EL0 round trip, the GIC timer at both levels, SMP) | `scripts/aa64-boot.sh` — GREEN at R6 on the eight proven proofs |
| The network stack (brokered sockets, rate-limited, tcpip domain; netcat over the LAN lane) | `boot.sh --verify` net sections + `scripts/check-tcpip-image.py`; the tls lane's vectors (`gen_tls_vectors.py`) |

## OPEN — designed, deliberately not in the v1 image

(Each entry is the NEXT session's entry point, with its ADR — none
of these is a promise the v1 image silently fails to keep; the
image does not ship them at all.)

- **UEFI boot** — the v2 item (ADR-0060): the kernel-side entry
  contract is frozen open for it; v1 boots BIOS/ISO only.
- **v2 ABI** (ADR-0061 §v2): extends the per-domain flag enum,
  never mutates v1's frozen table.
- The roadmap's own "later if wanted" items (the ESP mount is DONE
  — round I closed it; the remaining menu lives in
  `docs/ROADMAP.md`'s OPEN section).

## BLOCKED — the environment cannot host it; the record is the fix

| What | Why blocked | The exact next step (recorded in the ADR) |
|----|----|----|
| The aarch64 virtio-blk read (R5→R7-B→F2/C1) | **DONE (F2/C1, this round)**: the full sector-0 TRUTH-OK read — the bug was OURS (the inhdr descriptor carried len=4; `virtio_blk_inhdr` is ONE byte), found by building stock QEMU 10.0.13 from source and probing virtio-blk.c's five IOERR sites (`515 % 512 != 0` -> `sect_range_ok` false, on EVERY backend ever tried). Fix: `desc[2].len=1` + used-len 513. Verified on BOTH the stock build and the Debian +ds binary (ADR-0065's closing update has the full trail). The lane gate now REQUIRES TRUTH-OK; the IOERR marker itself fails |
| The NVIDIA GPU driver (R3-B) | the donated consumer card is absent from this sandbox; the claim/containment discipline is live, the workload is not | ADR-0057: the honest BLOCKED — hardware the environment simply does not hold |

## The launch image (what a v1 user actually boots)

`boot.sh --iso` → `target/aegis.iso`: GRUB i386-pc-eltorito, the
ELF32 multiboot stub + the 64-bit kernel + the ext2 root with
`/bin/pkg` + `/bin/sh` + the `/pkgsrc` repo fixtures. Verified
green by `--verify-iso` on the lean q35 with the DEFAULT qemu64 CPU
— exactly the old-hardware population ADR-0043 exists for, on
BIOS, per ADR-0060.

## The one-sentence state

Everything the work order asked the six rounds for is on `main`
with its proof; the two BLOCKED lines carry their reasons and
their next steps inside the tree; the freeze (ADR-0061) and the
SDK that speaks it (ADR-0062) close the launch story: **v1 is
launch-shaped.**
