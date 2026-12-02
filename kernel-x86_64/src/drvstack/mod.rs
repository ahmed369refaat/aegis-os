//! The driver-stack boot orchestration (ADR-0013/0016): discovery,
//! the shared teardown discipline, and the step sequencing. The
//! per-subsystem steps live in the sibling modules.

// Host-test builds compile this module without its boot-only step
// functions; their imports stay (used by the boot build).
#![cfg_attr(test, allow(unused_imports, unused_mut, dead_code))]

use crate::arch;
use crate::arch::acpi::Discovery;
use crate::frames::FramePool;
use crate::strutil;
use crate::strutil::line;
use aegis_os::dmar::{self, Dmar, DmarStruct};

// ADR-0016: one module per subsystem — the split is a pure move; the
// step sequencing below is the only thing that knows them all.
#[cfg(test)]
pub(crate) mod testharness;

pub(crate) mod acpi;
mod ahci;
mod ahcidom;
mod broker;
pub(crate) mod console;
mod e1k;
pub(crate) mod ext2;
mod fat32;
mod gpudom;
mod hdadom;
pub(crate) mod irq;
pub(crate) mod kbd;
pub(crate) mod legacy;
// K20 (P0-2): the live virtio-net session the ring-3 NET_* arms drive.
mod e1kdom;
pub(crate) mod netdata;
mod netutil;
mod nvdom;
mod nvme;
mod nvmedom;
mod pci;
mod persist;
mod tcpip;
mod tls;
mod vballoon;
mod vblk;
mod vblkdom;
mod vcon;
mod vnet;
mod vnetdom;
mod vrng;
mod vtd;
mod wdt;
mod xhci;
pub(crate) mod xhci_proto;

// The pool owner tags stay reachable at `crate::drvstack::*` (their
// documented home in the frames ledger); the modules define them.
pub use ahci::AHCI_OWNER;
pub use e1k::E1K_OWNER;
pub use ext2::EXT2_OWNER;
pub use nvme::NVME_OWNER;
pub use persist::PERSIST_OWNER;
pub use vblk::VBLK_OWNER;
pub use vnet::VNET_OWNER;
pub use xhci::XHCI_OWNER;

/// The arch layer's opaque `Hardware(n)` codes, decoded for markers.
fn hw_code(e: &aegis_os::dma::DmaError) -> &'static str {
    match e {
        aegis_os::dma::DmaError::Hardware(1) => "wrong segment",
        aegis_os::dma::DmaError::Hardware(2) => "table budget exhausted",
        aegis_os::dma::DmaError::Hardware(3) => "map walk failed",
        aegis_os::dma::DmaError::Hardware(4) => "invalidation failed",
        aegis_os::dma::DmaError::Hardware(5) => "domain not assigned",
        aegis_os::dma::DmaError::Hardware(6) => "domain out of range",
        aegis_os::dma::DmaError::Hardware(7) => {
            "device already assigned (ADR-0018: unassign first)"
        }
        aegis_os::dma::DmaError::Hardware(_) => "arch refusal",
        _ => "policy refusal",
    }
}

/// The pool owner tag for VT-d translation tables (root, context,
/// SLPT, the IQ frame) and the proof pages — distinct so the M1
/// zero-leak accounting can name them (they are intentionally still
/// held at the end of boot: the IOMMU is live infrastructure, not a
/// leak; the ledger says so).
pub const VTD_TABLE_OWNER: u32 = 42;

/// The driver-stack entry point (kmain step 14): discover the
/// firmware's DMA-remapping description, print the ADR-0013 marker
/// set, and — when a DMAR exists — bring the real VT-d unit up
/// (PR 0.4). Absence and failure are verdicts, not crashes: the boot
/// continues and later claim paths fail closed on them.
#[cfg(not(test))]
pub fn driver_stack_step<const N: usize>(
    k: &mut aegis_os::Kernel<N>,
    pool: &mut FramePool<N>,
    out: &mut dyn FnMut(&str),
) {
    let mut buf = [0u8; dmar::MAX_TABLE_BYTES];
    match arch::acpi::discover_boot(&mut buf) {
        Discovery::Found {
            rsdp_pa,
            rsdp,
            dir_pa,
            dir_entries,
            dmar_pa,
            dmar,
        } => {
            print_found(out, rsdp_pa, &rsdp, dir_pa, dir_entries, dmar_pa, &dmar);
            // F9c: every endpoint goes quiet (IO/MEM/BME off) BEFORE
            // the VT-d unit is enabled — no device decodes or DMAs
            // while the IOMMU's own tables are being built, and the
            // later BAR sizing runs with decoding disabled.
            let quiesced = crate::pci::quiesce_all();
            let mut nq = [0u8; 20];
            line(
                out,
                &[
                    "[PCI ] quiesce_all before VT-d: ",
                    strutil::dec(quiesced as u64, &mut nq),
                    " endpoint(s) IO/MEM/BME off",
                ],
            );
            if let Some(mut unit) = vtd::vtd_step(k, pool, out, &dmar) {
                vtd::proof_step(k, pool, out, &dmar, &mut unit);
                // ADR-0019: IR comes up between the DMA engine and the
                // broker — the broker owns every IRTE from here on.
                irq::ir_setup_step(k, pool, out, &mut unit, &dmar);
                let mut broker = broker::broker_step(k, pool, out, unit);
                // ADR-0018: kernel-allocated, one IOMMU domain per
                // device (domain 0 stays the kernel's own).
                let mut domains = crate::session::DomainIds::new();
                let mut inv = pci::pci_step(out, dir_pa, &dmar, &mut broker, &mut domains);
                // ADR-0019 + the platform slice: entropy sources before
                // storage drivers — the pool needs no device at all,
                // the bus source rides the broker.
                vrng::rng_step(k, pool, out, &mut broker, &inv);
                vcon::console_step(k, pool, out, &mut broker, &inv);
                vballoon::balloon_step(k, pool, out, &mut broker, &inv);
                vblk::virtio_step(k, pool, out, &mut broker, &inv);
                // ADR-0017's first migration: the same device driven
                // again as a RING-3 driver domain — the ring-0 half
                // (the claim + the four registered core windows + the
                // ring page's broker mapping) stays here, the driver
                // logic runs at CPL=3 through SYS_DEVREG, and the read
                // is verified against the ring-0 path's own bytes.
                vblkdom::vblkdom_step(k, pool, out, &mut broker, &inv);
                vnet::net_step(k, pool, out, &mut broker, &inv);
                // K20 (P0-4): the SECOND migrated driver — the NIC.
                // Runs AFTER net_step so the ring-0 proof's teardown
                // and the netd's syscall session are long done: this
                // domain RESETS the device and brings it up on its
                // OWN rings at CPL=3.
                vnetdom::vnetdom_step(k, pool, out, &mut broker, &inv);
                // P1-1: the TCP/IP stack LIVE at ring 3 — the netstack
                // service + its gcc client over the brokered NIC. Runs
                // AFTER vnetdom (the device is free again; this step
                // re-claims it, re-arms the syscall session, and tears
                // it all back down before the e1k steps).
                tcpip::tcpip_step(k, pool, out, &mut broker, &inv);
                e1k::e1k_step(k, pool, out, &mut broker, &inv);
                // R3-B (ADR-0057): the NVIDIA status step — the honest
                // BLOCKED marker on every current lane (no 0x10DE
                // function exists here), the claim gate the day one
                // does.
                nvdom::nvdom_step(out, &inv);
                e1k::e1k_cross_device_probe_step(k, pool, out, &mut broker, &inv);
                // K26: the THIRD migrated driver — the e1000. Runs
                // AFTER the ring-0 proof and the cross-device probe:
                // this domain repoints the NIC onto its OWN legacy
                // rings at CPL=3 through the devreg channel.
                e1kdom::e1kdom_step(k, pool, out, &mut broker, &inv);
                // K27: TLS 1.3 LIVE over the kernel's own TCP/IP
                // stack — the e1000, ARP, TCP through slirp to a real
                // OpenSSL server on the host, the full handshake, and
                // the encrypted echo.
                tls::tls_step(k, pool, out, &mut broker, &inv);
                nvme::nvme_step(k, pool, out, &mut broker, &inv);
                // P2-2 (ADR-0035): the SECOND migrated storage driver —
                // the NVMe as a ring-3 driver domain, right after the
                // ring-0 proof it verifies against (the device is free:
                // the ring-0 session closed, and this domain RESETS the
                // controller onto its OWN queues at CPL=3).
                nvmedom::nvmedom_step(k, pool, out, &mut broker, &inv);
                ahci::ahci_step(k, pool, out, &mut broker, &inv);
                // P3-1 (ADR-0039): the THIRD migrated storage driver —
                // the AHCI as a ring-3 driver domain, right after the
                // ring-0 proof whose disk witnesses it verifies against
                // (the port is free: the ring-0 session closed, and the
                // domain stops the port and reprograms it onto its OWN
                // page at CPL=3).
                ahcidom::ahcidom_step(k, pool, out, &mut broker, &inv);
                // P3-2 (ADR-0040): the first AUDIO driver — the Intel
                // HDA (ich9) as a ring-3 domain, written at ring 3 from
                // the start (no ring-0 HDA path exists). The codec's
                // answers + the engine's LPIB wraps are its witnesses;
                // the host checks the WAV QEMU wrote (the audio lane).
                hdadom::hdadom_step(k, pool, out, &mut broker, &inv);
                gpudom::gpudom_step(k, pool, out, &mut broker, &inv);
                // Phase 6 S5: the M3 exit criterion — files that survive
                // the reboot (after the AHCI file demos, its own disk).
                persist::persist_step(k, pool, out, &mut broker, &mut inv, &mut domains, &dmar);
                xhci::xhci_step(k, pool, out, &mut broker, &inv);
                xhci::xhci_cmdring_step(k, pool, out, &mut broker, &inv);
                let madt_view = acpi::acpi_hpet_step(out, dir_pa);
                // P4-2 (ADR-0044): the x86 AP bring-up — the
                // INIT-SIPI-SIPI sequence, the 16-bit trampoline at
                // 0x8000, the AP's own stack from the pool, and the
                // alive-block readback. On a single-CPU MADT this is
                // a LOUD no-op line; on -smp 2 the second CPU comes
                // up and parks (the scheduler stays BSP-only this
                // slice — the honest scope line in the ADR).
                {
                    // 8 frames: [0..3] the trampoline's own page
                    // tables (PML4/PDPT/PD + one spare), [4..8] the
                    // AP's 16-KiB stack (the pool's scrub gives clean
                    // pages; no guard page this slice — the AP runs a
                    // handful of instructions then parks).
                    let mut ap_frames = [0u64; 8];
                    let mut got = 0usize;
                    for slot in ap_frames.iter_mut() {
                        if let Ok(pa) = pool.alloc_for(&mut k.frames, 48) {
                            *slot = pa;
                            got += 1;
                        }
                    }
                    if got == 8 {
                        let top = ap_frames[7] + 4096;
                        // Map-read through the direct map to prove
                        // the top word is writable before the AP
                        // trusts it.
                        crate::memops::write_u32(ap_frames[7] + 4096 - 4, 0x5A5A_5A5A);
                        crate::arch::smp::smp_step(
                            out,
                            madt_view.as_ref(),
                            ap_frames[0],
                            ap_frames[1],
                            ap_frames[2],
                            top,
                            ap_frames[0],
                        );
                    } else {
                        line(out, &["[SMP] AP frames unavailable — bring-up skipped"]);
                    }
                }
                irq::irq_step(out, madt_view.as_ref());
                wdt::wdt_step(out, &inv);
                legacy::gfx_step(out, &inv);
                legacy::ps2_step(out);
                // Item 12's completion: enumeration + the HID keyboard
                // (Enable Slot → Address Device → Get Descriptor →
                // Configure → SET_CONFIGURATION → the interrupt-IN
                // report). After the PS/2 step: the QMP driver sends the
                // USB key once "[USBH] HID armed" is in the log.
                xhci::xhci_enum_step(k, pool, out, &mut broker, &inv);
                legacy::rtc_step(out);
                // The driver phase's LAST step: the text console arms
                // (the splash stayed on screen through the whole phase
                // so the QMP screendump could capture it; from here
                // the plane is the user's screen).
                if console::init_pending() {
                    // The body's first line (write_str's live target on
                    // the boot build): the armed marker itself, ON the
                    // user's screen.
                    console::write_str("console armed — ring-3 output mirrors here\n");
                    let (cells, scrolls) = console::stats();
                    let mut b1 = [0u8; 20];
                    let mut b2 = [0u8; 20];
                    line(
                        out,
                        &[
                            "[GFX2] text console: 80x30 cells live, banner ",
                            strutil::dec(cells, &mut b1),
                            " cells, ",
                            strutil::dec(scrolls, &mut b2),
                            " scrolls — ring-3 stdout mirrors here",
                        ],
                    );
                } else {
                    line(
                        out,
                        &["[GFX2] text console: no framebuffer named — skipped"],
                    );
                }
            } else {
                line(out, &["[IOMMU] dma-drivers=0 (fail-closed: no broker)"]);
            }
        }
        Discovery::NoDmar { rsdp_pa, .. } => {
            let mut h = [0u8; 18];
            line(
                out,
                &[
                    "[IOMMU] dmar: absent (rsdp @ ",
                    strutil::hex(rsdp_pa, &mut h),
                    ", no DMAR in the directory) — DMA device claims will be refused",
                ],
            );
            line(out, &["[IOMMU] dma-drivers=0 (fail-closed: no broker)"]);

            // The q35-neg control lane: a placeholder broker whose
            // verdict is Absent lets the driver steps run anyway —
            // every claim refuses, and identity-mode drivers (the
            // e1000 control for the device-DMA investigation) run
            // their full flow against plain RAM.
            // Drivers reach device MMIO through the 4th-GiB direct-
            // map window; on the IOMMU lane vtd_step maps it — map it
            // here too or every BAR read faults (measured: #PF at
            // cr2=direct_map+0xfebc5400, the e1000's RAL).
            crate::arch::vtd::map_mmio_window();
            let broker = aegis_os::dma::DmaBroker::new(
                crate::arch::vtd::Vtd::absent(),
                aegis_os::dma::DmaQuotas {
                    max_regions: 16,
                    max_bytes: 64 * 1024,
                },
            );
            let mut broker = broker;
            let mut domains = crate::session::DomainIds::new();
            let inv = pci::pci_step(
                out,
                0, // no ACPI directory on this arm: the legacy port pair
                &aegis_os::dmar::Dmar::absent_stub(),
                &mut broker,
                &mut domains,
            );
            e1k::e1k_step(k, pool, out, &mut broker, &inv);
            // ADR-0014 step 5: the stale-FIS control lane — the SAME
            // AHCI two-command sequence without the vIOMMU.
            ahci::ahci_step(k, pool, out, &mut broker, &inv);
        }
        Discovery::Failed(err) => {
            line(
                out,
                &[
                    "[IOMMU] discovery: FAILED (",
                    describe_discovery_error(err),
                    ") — fail-closed, DMA device claims will be refused",
                ],
            );
            line(out, &["[IOMMU] dma-drivers=0 (fail-closed: no broker)"]);
        }
    }
}

/// The found-path markers (PR 0.3): the tables, the HAW, one line per
/// remapping structure (DRHDs we will program; RMRRs whose devices
/// are unusable by policy, D2).
fn print_found(
    out: &mut dyn FnMut(&str),
    rsdp_pa: u64,
    rsdp: &dmar::Rsdp,
    dir_pa: u64,
    dir_entries: usize,
    dmar_pa: u64,
    dmar: &Dmar,
) {
    let mut h1 = [0u8; 18];
    let mut n1 = [0u8; 20];
    let mut n2 = [0u8; 20];
    let mut oem = [0u8; 6];
    oem.copy_from_slice(&rsdp.oem_id);
    let oem_len = oem.iter().position(|b| *b == 0).unwrap_or(oem.len());
    line(
        out,
        &[
            "[IOMMU] rsdp: pa=",
            strutil::hex(rsdp_pa, &mut h1),
            " rev=",
            strutil::dec(u64::from(rsdp.revision), &mut n1),
            " oem=",
            core::str::from_utf8(&oem[..oem_len]).unwrap_or("?"),
        ],
    );
    line(
        out,
        &[
            "[IOMMU] rsdt: pa=",
            strutil::hex(dir_pa, &mut h1),
            " entries=",
            strutil::dec(dir_entries as u64, &mut n2),
        ],
    );
    let mut h2 = [0u8; 18];
    let mut n3 = [0u8; 20];
    let mut n4 = [0u8; 20];
    line(
        out,
        &[
            "[IOMMU] dmar: pa=",
            strutil::hex(dmar_pa, &mut h2),
            " haw=",
            strutil::dec(u64::from(dmar.haw_bits), &mut n3),
            " units=",
            strutil::dec(dmar.structure_count as u64, &mut n4),
            " ir=",
            if dmar.intr_remap { "on" } else { "off" },
        ],
    );
    for (idx, s) in dmar.structures[..dmar.structure_count].iter().enumerate() {
        let mut hb = [0u8; 18];
        let mut hl = [0u8; 18];
        let mut nb = [0u8; 20];
        match s {
            DmarStruct::Drhd(drhd) => {
                line(
                    out,
                    &[
                        "[IOMMU] drhd[",
                        strutil::dec(idx as u64, &mut n1),
                        "]: seg=",
                        strutil::dec(u64::from(drhd.segment), &mut n2),
                        " base=",
                        strutil::hex(drhd.reg_base, &mut hb),
                        " include_all=",
                        if drhd.include_all { "yes" } else { "no" },
                        " scopes=",
                        strutil::dec(drhd.scope_count as u64, &mut nb),
                    ],
                );
            }
            DmarStruct::Rmrr(rmrr) => {
                line(
                    out,
                    &[
                        "[IOMMU] rmrr[",
                        strutil::dec(idx as u64, &mut n1),
                        "]: base=",
                        strutil::hex(rmrr.base, &mut hb),
                        " limit=",
                        strutil::hex(rmrr.limit, &mut hl),
                        " scopes=",
                        strutil::dec(rmrr.scope_count as u64, &mut nb),
                        " — devices under it are unusable (D2)",
                    ],
                );
            }
            DmarStruct::Unknown { kind, len } => {
                line(
                    out,
                    &[
                        "[IOMMU] struct[",
                        strutil::dec(idx as u64, &mut n1),
                        "]: unknown kind=",
                        strutil::dec(u64::from(*kind), &mut n2),
                        " len=",
                        strutil::dec(u64::from(*len), &mut nb),
                        " (skipped)",
                    ],
                );
            }
        }
    }
}

/// One honest line per discovery failure class (details live in the
/// parser's typed errors; the marker stays stable for CI).
fn describe_discovery_error(err: arch::acpi::DiscoveryError) -> &'static str {
    match err {
        arch::acpi::DiscoveryError::NoRsdp => "no RSDP in the EBDA or ROM windows",
        arch::acpi::DiscoveryError::BadRsdp(_) => "RSDP present but invalid",
        arch::acpi::DiscoveryError::BadDir(_) => "RSDT/XSDT invalid",
        arch::acpi::DiscoveryError::BadDmar(_) => "DMAR present but malformed",
    }
}
