# Architecture Decision Records

Every decision that shapes the kernel's architecture gets an ADR: one
file, one decision, written **before** the code lands. If a PR changes
an architectural decision without a matching ADR (new or superseding),
it does not merge.

## Process

1. Copy `TEMPLATE.md` to `NNNN-short-title.md` (NNNN = next free number).
2. Status starts at `Proposed`; it becomes `Accepted` when the
   implementing PR(s) merge, or `Rejected`/`Superseded by NNNN` later.
3. ADRs are never edited after acceptance except to add a superseding
   link — corrections happen in a new ADR.
4. PRs that grow the unsafe allowlist or raise the unsafe-count baseline
   **must** reference the ADR that justifies it.

## Index

| ADR | Title | Status |
|---|---|---|
| [0001](0001-two-stage-elf32-boot.md) | Two-stage ELF32 boot stub | Accepted (retroactive, M1) |
| [0002](0002-higher-half-kernel-layout.md) | Higher-half kernel + direct map | Accepted (PR-1.2) |
| [0003](0003-linux-compatible-syscall-abi.md) | Linux-compatible syscall ABI | Proposed (Stage 5) |
| [0004](0004-capability-endpoint-ipc.md) | Capability-endpoint IPC | Accepted (async half landed, M2-W1) |
| [0005](0005-exception-machinery.md) | Exception machinery + arch/ allowlist | Accepted (PR-1.1) |
| [0006](0006-kernel-image-wx-ist-stacks.md) | Kernel image W^X + IST stacks in .bss | Accepted (F15/F16) |
| [0007](0007-user-copy-faults-and-live-monitor.md) | User-copy faults + live monitor feeds | Accepted (N1/N2) |
| [0008](0008-smep-smap.md) | SMEP/SMAP | Accepted (N4) |
| [0009](0009-load-bearing-capabilities.md) | Load-bearing capabilities on resource syscalls | Accepted (F/F18) |
| [0010](0010-ring3-reliability-four-root-causes.md) | Ring-3 reliability: four root causes | Accepted (M2-W2) |
| [0011](0011-multi-architecture-hal-bsp.md) | Multi-architecture HAL/BSP strategy | Accepted (design; restructure = Phase 2 of GAP-ANALYSIS-v2) |
| [0012](0012-timer-preemption.md) | Timer preemption: LAPIC tick, parked runs, frame-rewrite switch | Accepted (machinery landed; boot demo feature-gated pending open issues) |
| [0013](0013-iommu-vtd-dma-isolation.md) | IOMMU/VT-d: kernel-brokered DMA isolation for driver domains | Accepted (Phases 0–2 + enforcement live on the q35 lane; ADR-0014/0015 hardening) |
| [0014](0014-context-entry-tt-multilevel.md) | Context-entry TT=0b10: second-level translation is load-bearing | Accepted (the pass-through bug fixed in 3f7ca26) |
| [0015](0015-map-run-atomicity-poison-quarantine.md) | map_run atomicity, poison quarantine, domain-scoped cookies | Accepted (F1–F3 in d7a1ca9; the one-close() unification is ADR-0016/F10) |
| [0016](0016-driver-stack-modules-mmio-bus-driver-session.md) | Driver-stack modules, MmioBus windows, one-close() DriverSession | Accepted (review round 4, Phase 4) |
| [0017](0017-ring3-driver-domains.md) | Ring-3 driver domains: drivers as monitored, brokered clients | Accepted (first slice — IpcMmio + device core — host-proven; ring-3 transport next) |
| [0018](0018-one-iommu-domain-per-device.md) | One IOMMU domain per device: kernel-allocated ids, scoped sessions, sized table budget | Accepted (review round 5, Phase A) |
| [0019](0019-interrupt-broker-msix-irte.md) | The interrupt chain: broker-owned vectors, IOAPIC, MSI/MSI-X, VT-d IRTE, the delivery window, and the platform slice (FADT power, TSC calibration, entropy, GPT) | Accepted (review round 6 — host-proven + lane markers; the IR lane ships this round, proven in CI) |
| [0020](0020-multi-bus-pci-ecam.md) | Multi-bus PCI: the ECAM config seam + the recursive bridge walk, lifting the bus-0-only refusal | Accepted (review round 6) |
| [0021](0021-ring3-syscall-surface.md) | The ring-3 syscall surface: the marshaling seam and the gate/execute split | Accepted (round J — the file family live, the eighth boot run) |
| [0034](0034-syscall-entry-tick-seam-closed.md) | The syscall-entry tick seam, closed: every interrupt on IST6, the four kept CPL0 tick shapes, delivery windows unmasked, flat-level child exits settled and dispatched — no pause_ticks | Accepted (P2-1) |
| [0035](0035-nvme-driver-domain.md) | NVMe as a ring-3 driver domain: the ring-0 half shrinks to the claim + the BAR0 core window + the broker mapping + the teardown; reset/admin-qpair/CreateIoCq+Sq/read at CPL=3, byte-identical to the ring-0 path; every queue base page-aligned (two live findings) | Accepted (P2-2) |
| [0036](0036-aarch64-el0-and-timer.md) | aarch64 depth past boot: the EL0 round trip on a user alias block (the dual-mapping split) + the CNTP timer through the GICv2 at both levels; five live findings (the SP bank, the AP encoding, the linker ×3, the GIC offsets, GICC_CTLR's gates) | Accepted (P2-3) |
| [0037](0037-smp-foundation.md) | the SMP foundation on aarch64: PSCI CPU_ON (the SMC conduit — the P1-4 dead-end explained), the per-core state (the banked GIC, the own CNTP), the IPI round trip through GICD_SGIR, the LDXR/STXR console lock; three live findings | Accepted (P2-4) |
| [0038](0038-kaslr-slide.md) | the KASLR slice: the entropy pool goes live (RDRAND/RDSEED/TSC), the frame-pool slide (capped at 8 MiB) + the two-boot `kaslr` gate; THE live finding: the full-range slide exposed the COW/init dispatcher-determinism race (the non-monotonic pass/fail map + the pa_to_va(0) fault trace) | Accepted (P2-5) |
| [0039](0039-ahci-driver-domain.md) | AHCI as a ring-3 driver domain: the whole port in ONE domain page (command list, FIS receive, data, command table on their spec'd alignments), the spec-ordered stop of the ring-0 proof's port, IDENTIFY + READ DMA EXT at CPL=3, four disk witnesses byte-identical to the ring-0 path's; the kernel's own FS reads still ride the ring-0 exchange (a block server is the follow-up) | Accepted (P3-1) |
| [0040](0040-hda-driver-domain.md) | Intel HD Audio as a ring-3 driver domain — the FIRST audio driver, written at ring 3 from the start (no ring-0 past): the controller reset, the codec walk over CORB/RIRB, the DAC bound to stream 4 and the output DMA engine all at CPL=3 through ONE devreg window over BAR0; three witnesses (the codec's read-backs, LPIB's eight wraps, the WAV the host heard checked frame by frame); findings: the 1-byte register read that lies, the two verb-id widths, the unity gain, the host hears a prefix | Accepted (P3-2) |
| [0041](0041-virtio-gpu-driver-domain.md) | virtio-gpu as a ring-3 driver domain — CLOSED (P3-3): the four modern windows, the negotiation, the control queue and all seven commands (INFO/CREATE/ATTACH/SET_SCANOUT/TRANSFER/FLUSH/DETACH) answered live; the host's screendump of the device is the domain's own 64x64 four-color image, 0/4096 pixels differ; QEMU has no i915/amdgpu/nouveau model | Accepted |
| [0042](0042-wifi-and-x86-smp-verdict.md) | the honest verdict on two audit gaps: Wi-Fi — QEMU emulates no 802.11 device, so no driver can be proved on the lane (nothing is claimed); x86 SMP — BSP only, the single-CPU shapes named in the type system, the aarch64 P2-4 bring-up (ADR-0037) is the model and the INIT-SIPI-SIPI / trampoline / per-CPU design is written, not coded | Accepted (verdict) |
| [0043](0043-bare-metal-boot.md) | the bare-metal boot path: a bootable GRUB ISO (El Torito, i386-pc-eltorito with an embedded early config), the ramdisk root as a multiboot module (the same ext2 image the AHCI lanes use, served from RAM), and the CPUID gates the default CPU exposed — RDRAND/RDSEED executed without a feature check and #UD'd on the first real-hardware-path boot | Accepted (P4-1) |
| [0044](0044-x86-smp-bringup.md) | x86 SMP bring-up: the INIT-SIPI-SIPI sequence through the LAPIC ICR, the 16→32→64-bit trampoline at 0x8000 with its OWN page tables and in-page GDT copy, the AP's alive-block proof from Rust, the AP parked; EIGHT live architectural findings (the GDTR poke32, the +2 MiB base, the missing segment reloads, PAE-before-CR3, the forbidden CD|NW CR0, the reversed imm32, the section overlap, EFER.NXE) plus the self-IPI starvation and the TCG hlt finding — the `-smp 2` lane green end to end | Accepted (P4-2) |
| [0045](0045-rcx-r11-handover-closed.md) | the RCX/R11 handover defect — CLOSED (E0-1): the dormant iretq branch ARMED (park_from_frame flags its images), the storm blob witnesses the pair in-loop with RAX-only checks, a second spinner (domain 23) produces mutual mid-spin preemption, per-domain iretq attribution on the lane; the honest finding — the destructive dispatcher-onto-frame-parked sequence is real (613 hits in one shape) but not deterministically reproducible, so the closure is by construction + witness + attribution, with the tautological-first-draft lesson recorded | Accepted (E0-1) |
| [0046](0046-cow-slide-hang-deterministic.md) | the COW/slide hang — ROOT-CAUSED and CLOSED (E0-1b final): FrameShares kept the FIXED POOL_BASE while the pool slid — every acquire above the old window returned NotHeld, fork failed ENOMEM (printed: -12), the parent ran alone (no child ever created) and the drain hung; small slides passed by ACCIDENT. Fix: set_pool_base (typed, fail-closed) retargeted at bring-up; the 8-MiB cap LIFTED to the full direct-map room. Proof: 16/32 (worst historical)/48/64/80/96 MiB forced slides ALL PASS + a natural ~77 MiB slide full --verify PASS; 345/345; clippy clean | Accepted (E0-1b final) |
| [0047](0047-driver-wire-fuzz-and-dma-lanes.md) | E0-2 driver-surface closure — the wire-fuzz gap map (ext2/fat32/elf corpora already 2000-600k mutations; nvme lying-device 1000; the GAPS closed this round: MBR/GPT corpus fuzz 3000 seeded corruptions — typed refusals or bounded geometry, never a panic; e1k descriptor wire fuzz 5000 hostile shapes — field isolation pinned by a neighbor-page guard) + the rogue-containment map (vblk/vnet/e1k have dedicated rogue-domain lanes; nvme/ahci/hda/gpu carry the counted-refusal probes in their own domain steps) + both DMA lanes re-proven (q35: PPF=yes + slpte P=0 after unmap; q35-noiommu: dmar absent, dma-drivers=0 fail-closed) | Accepted (E0-2) |
| [0048](0048-crypto-kats-and-toctou-closure.md) | E0-3 crypto/supply-chain closure — the KAT map (TLS: x25519 RFC 7748 ×3 + ChaCha20/Poly1305/AEAD RFC 8439 ×3 + HKDF RFC 5869 cases 1-3 + randomized pairs + a 300-case fuzz corpus + the full hostile battery: byte-mutation sweeps, truncations, header lies, downgrade, replay, storm; pkg: Ed25519 RFC 8032 + SHA-256/512 FIPS + CRC32 + constant-time compare) and the TOCTOU GAP CLOSED: reverify_staged (the fresh-open re-hash between staging and rename, THREAT_MODEL §5) had its design documented but NO direct test — now both directions proven on the real valve (the honest file passes, a racing writer's single flipped byte refuses with the typed HashMismatch) | Accepted (E0-3) |
| [0049](0049-e0-round-closure.md) | the E0 round closure — the threat checklist as the single source of truth (every E0 item CLOSED with its lane/proof, the four named residuals owned: the vnet/gpu/hda corpus nicety, the sysstorm witness's non-deterministic reproduction, the aarch64 policy-core port, the zero-known-is-a-release-state claim), the memory-safety sweep re-proven live on every lane (W^X/NX/SMEP/SMAP selftests, CoW reclaim, quota fill/refuse, the lifted full-range KASLR), and the no-regression gate: all eight lanes PASS this round (--verify, q35, q35-noiommu, q35-ir, smp, persist, shell, aa64-boot) | Accepted (E0-5) |
