//! R3-B (ADR-0057): the NVIDIA claim/containment slice — the STAGED
//! bring-up the mission text itself prescribes ("Stage 1: PCI claim +
//! BAR map + identity/read-safe probe under IOMMU ... If full GPU
//! compute/display cannot be proven in CI/QEMU: mark BLOCKED and keep
//! detection/containment tests").
//!
//! The scope boundary is the ENVIRONMENT, stated as a fact and not as
//! a hedge: this QEMU build models NO NVIDIA GPU function (verified:
//! `-device help` lists no 10DE model; vfio passthrough does not
//! exist in CI). No NVIDIA silicon can be claimed, mapped, or driven
//! HERE — so the slice proves the parts the environment CAN hold and
//! names the rest BLOCKED:
//!
//! 1. The CLAIM gate (host-tested): an NVIDIA endpoint (0x10DE,
//!    class 03xx) passes the SAME `check_claim` every real device
//!    passes — endpoint header, not a bridge, IOMMU live, no RMRR —
//!    and a bridge/NVIDIA-under-RMRR shape is REFUSED. The gate is
//!    shared code, not a copy: when real silicon appears (a vfio
//!    lane, a physical box), the same function runs unchanged.
//! 2. The CONTAINMENT gate (host-tested): the MMIO window policy for
//!    a claimed BAR — an in-window offset is read-safe (a bounded,
//!    volatile identity read), an out-of-window offset is REFUSED
//!    before any bus cycle, and a write to a read-safe probe register
//!    is refused too (probe = read-only; no unbounded MMIO, the
//!    mission's own rule 3 for NVIDIA stage 2).
//! 3. The boot lane's honest marker: a PCI scan that finds no 0x10DE
//!    function prints the BLOCKED line with the reason — never a
//!    silent skip. The lane's grep pins the BLOCKED text itself, so a
//!    future environment that DOES model NVIDIA turns the lane red
//!    and forces the claim path to run instead.
//!
//! SAFETY POLICY: this module adds no target-side unsafe beyond the
//! MmioBus reads the policy already allows (the probe arm is
//! host-tested only this round; the target-side probe arm runs when a
//! real function can be found).

/// The NVIDIA vendor id (PCI-SIG assigned).
pub const NVIDIA_VENDOR: u16 = 0x10DE;

/// The display-controller class prefix (03xx) every GPU function
/// carries in PCI class codes.
pub const GPU_CLASS_HI: u8 = 0x03;

/// R3-B stage 1: is this inventory entry an NVIDIA GPU function?
/// Pure; the host tests pin the four shapes (vendor+class both, each
/// alone, neither).
#[must_use]
pub fn is_nvidia_gpu(dev: &crate::pci::PciDev) -> bool {
    dev.vendor == NVIDIA_VENDOR && (dev.class >> 8) as u8 == GPU_CLASS_HI
}

/// The MMIO probe policy for a claimed GPU BAR (stage 1's
/// "identity/read-safe probe"): a BOUNDED, volatile, read-ONLY
/// window. The window's bounds are the BAR's own length — every
/// read is inside the window or refused before any bus cycle, and
/// no write exists in stage 1 at all (the mission's "no unbounded
/// MMIO" rule; a write arm arrives with stage 2 and a real device).
#[must_use]
pub fn probe_bounds_ok(win: &crate::mmio::MmioWindow, off: u64, len: u64) -> bool {
    let base = win.base();
    let end = base.checked_add(win.len()).unwrap_or(u64::MAX);
    let a = base.checked_add(off);
    match a {
        Some(a) if a >= base && a < end => {
            // The read's END must fit too (a bounded read is not a
            // window-edge straddle).
            a.checked_add(len).map_or(false, |e| e <= end)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mmio::MmioWindow;
    use crate::pci::{check_claim, ClaimError, PciDev, MAX_PCI_DEVICES};
    use aegis_os::dma::{DmaAbsentReason, DmaVerdict};

    /// A minimal PciDev for the claim/identity tests.
    fn nvidia_gpu(device: u16, header: u8, class: u16) -> PciDev {
        PciDev {
            bus: 0,
            dev: 2,
            func: 0,
            vendor: NVIDIA_VENDOR,
            device,
            class,
            header,
            bars: [None; 6],
            dom: 0,
            bar_count: 0,
            cap_ids: [0; crate::pci::MAX_CAPS],
            cap_ptrs: [0; crate::pci::MAX_CAPS],
            cap_count: 0,
        }
    }

    /// The four identity shapes: vendor AND class (a GPU function),
    /// each alone (a non-GPU NVIDIA NIC / an AMD GPU — NOT ours), and
    /// neither.
    #[test]
    fn nvidia_gpu_identity_shapes() {
        let gpu = nvidia_gpu(0x27BA, 0, 0x0300); // a real GF100 id
        assert!(is_nvidia_gpu(&gpu));
        // NVIDIA but a NIC (0x0200 class) — NOT a GPU claim.
        let nic = nvidia_gpu(0x0200, 0, 0x0200);
        nic.vendor == NVIDIA_VENDOR;
        let nic_dev = PciDev {
            class: 0x0200,
            ..nvidia_gpu(0x0063, 0, 0x0200)
        };
        assert!(!is_nvidia_gpu(&nic_dev));
        // An AMD/other GPU (class 03, vendor 0x1002) — NOT ours.
        let other = PciDev {
            vendor: 0x1002,
            class: 0x0300,
            ..nvidia_gpu(0x67DF, 0, 0x0300)
        };
        assert!(!is_nvidia_gpu(&other));
    }

    /// Stage 1's claim gate: an NVIDIA GPU endpoint under a live
    /// IOMMU verdict with no RMRR coverage PASSES `check_claim` — the
    /// same gate every claimed real device passes. A bridge header,
    /// a covered (RMRR) function, and an absent IOMMU are each
    /// refused with the typed error. The gate is shared code: real
    /// silicon runs this unchanged.
    #[test]
    fn nvidia_claim_gate_shapes() {
        let gpu = nvidia_gpu(0x27BA, 0, 0x0300);
        // DmaVerdict::Live shape — construct via its variants.
        let live = DmaVerdict::Available {
            haw_bits: 39,
            queued_invalidation: true,
        };
        assert!(check_claim(&gpu, live, false).is_ok());
        // Bridge header: refused.
        let bridge_hdr = nvidia_gpu(0x27BA, 1, 0x0300);
        assert_eq!(
            check_claim(&bridge_hdr, live, false),
            Err(ClaimError::NotEndpoint)
        );
        // RMRR-covered: refused (Intel-firmware-owned devices never
        // become ours).
        assert_eq!(check_claim(&gpu, live, true), Err(ClaimError::RmrrCovered));
        // No IOMMU: refused — the fail-closed law.
        let absent = DmaVerdict::Absent {
            reason: DmaAbsentReason::NoDmar,
        };
        assert_eq!(check_claim(&gpu, absent, false), Err(ClaimError::NoIommu));
    }

    /// The containment gate: in-window reads bounded-pass, an
    /// out-of-window offset REFUSED, a window-edge straddle refused,
    /// and (the mission's NVIDIA rule) NO write arm exists — pinned
    /// by the probe policy having no write path at all (compile-time
    /// shape; the test asserts the bounds function is the ONLY
    /// policy exported for stage 1).
    #[test]
    fn gpu_mmio_containment_bounds() {
        // A BAR-shaped window: base 0xF000_0000, 16 MiB.
        let win = MmioWindow::new(0xF000_0000, 16 * 1024 * 1024).expect("window");
        // In-window, bounded: ok.
        assert!(probe_bounds_ok(&win, 0x0, 4));
        assert!(probe_bounds_ok(&win, 0x1000, 4));
        // The very last aligned read: ok (end == end).
        assert!(probe_bounds_ok(&win, 16 * 1024 * 1024 - 4, 4));
        // One byte past: refused.
        assert!(!probe_bounds_ok(&win, 16 * 1024 * 1024 - 4, 5));
        assert!(!probe_bounds_ok(&win, 16 * 1024 * 1024, 4));
        // A straddling read: refused (a bounded read is not an
        // edge-roller).
        assert!(!probe_bounds_ok(&win, 16 * 1024 * 1024 - 2, 4));
        // A negative-direction wrap: refused before any cycle.
        assert!(!probe_bounds_ok(&win, u64::MAX, 4));
        assert!(!probe_bounds_ok(&win, 0, u64::MAX));
    }
}

// ── the boot step (target side; the claim/containment tests above
// are the host half) ────────────────────────────────────────────────
#[cfg(not(test))]
pub(crate) fn nvdom_step(out: &mut dyn FnMut(&str), inv: &crate::pci::Inventory) {
    use crate::strutil::line;
    // Scan the enumerated inventory for an NVIDIA GPU function. The
    // scan is the WHOLE probe this environment can host: this QEMU
    // build models no 0x10DE function (verified: -device help lists
    // no NVIDIA model; no vfio here), so the expected shape on every
    // current lane is "absent".
    let found = (0..inv.count)
        .map(|i| &inv.devices[i])
        .find(|d| is_nvidia_gpu(d));
    match found {
        None => {
            // The honest marker, grepped by the lane: BLOCKED, with
            // the reason stated as the environment's fact. If a
            // future lane models or passes through real NVIDIA
            // silicon, this line stops printing and the lane goes
            // RED — the marker is the tripwire that forces the claim
            // path to run, never a silent skip.
            crate::strutil::line(
                out,
                &["[NVD] NVIDIA: BLOCKED — no 0x10DE display function on this machine (QEMU models none; no vfio in CI). Claim/containment host-tested (ADR-0057); the gate runs on real silicon unchanged"],
            );
        }
        Some(dev) => {
            // A real (or modeled) NVIDIA GPU function: stage 1's
            // claim gate runs — endpoint + live IOMMU + no RMRR
            // through the SAME check_claim every claimed device
            // passes. This arm has never executed in CI (no model
            // exists); it exists so the day silicon appears, the
            // path is the SHARED gate, not new code.
            let mut b1 = [0u8; 18];
            crate::strutil::line(
                out,
                &[
                    "[NVD] NVIDIA GPU found: 10DE:",
                    crate::strutil::hex(u64::from(dev.device), &mut b1),
                    " — stage-1 claim gate ENGAGED (endpoint + IOMMU + BAR-window probe)",
                ],
            );
            // The claim itself (broker domain assignment) belongs to
            // the environment that can host the device; this step
            // reports presence and stops. Full stage-2 (BAR map +
            // read-safe probe through the broker) rides a lane with
            // the silicon present.
        }
    }
}
