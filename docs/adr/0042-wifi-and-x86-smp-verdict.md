# 0042 — Wi-Fi and x86 SMP: what this tree can and cannot prove

- **Status**: Accepted (a verdict, not an implementation)
- **Date**: 2026-11-29
- **Follows**: ADR-0037 (aarch64 P2-4: the per-CPU bring-up that IS
  in the tree), ADR-0014 (real hardware or an honest skip)

## Wi-Fi: there is nothing to drive on the lane

QEMU (10.0.13, the lane's build) emulates NO wireless NIC: the
device model list (`qemu-system-x86_64 -device help`) carries no
802.11 device — no Intel iwlwifi (ax200/7260), no Realtek rtw88, no
Atheros ath9k, no USB Wi-Fi dongle. A driver written against a model
that does not exist cannot be booted, cannot be proved by a single
marker, and would be exactly the "green on paper, dead on hardware"
shape this tree refuses. The honest verdict for gap [4]: **no Wi-Fi
support, and none can be verified here**; the first real slice needs
either real hardware passed through (the IOMMU domain shape of
ADR-0017 already fits a PCIe Wi-Fi NIC) or a model QEMU gains later.
Nothing is claimed.

## x86 SMP: BSP only, stated plainly

Gap [5] is correct: the x86_64 kernel boots and runs on the BSP only.
The scheduler, the frame pool, the driver steps and the `k` / `pool`
borrows all take the "single-CPU shapes" the audit named; the
`&mut` borrow of the kernel state in every `*_step` is the proof in
the type system that nothing runs concurrently on a second CPU. The
aarch64 side DOES bring up its APs (ADR-0037, P2-4: the per-CPU
state, the release-based hand-off, the secondary stacks) — the model
to mirror, not a claim the x86 side inherits.

The x86 bring-up that would close the gap (designed, NOT written):
an INIT-SIPI-SIPI sequence from the BSP through the local APIC to
every AP the MADT lists; a trampoline page below 1 MiB (16-bit real
mode -> 32-bit -> long mode on the BSP's page tables, the AP lands in
`aps_entry`); per-CPU state (GS base, TSS, kernel stack, the local
APIC's spurious-interrupt vector); the run queue made per-CPU or
locked; the `k` / `pool` borrows turned into something a second CPU
can share (the frame pool behind a spin lock, the kernel struct
split). That is a P4 slice of its own: each step needs its own live
marker (`[SMP] AP n up at CPL 0`, `[SMP] AP n ran a timer tick`,
`[SMP] AP n torn down`) and the matrix re-proved with `-smp 2`.
Until then every README sentence about the scheduler says "BSP".
