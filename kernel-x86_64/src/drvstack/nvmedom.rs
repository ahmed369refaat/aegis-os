//! P2-2 (ADR-0035): NVMe as a RING-3 DRIVER DOMAIN — the second
//! migrated storage driver.
//!
//! The kernel keeps the minimal ring-0 half, exactly the ADR-0017
//! shape the virtio-blk/e1000 migrations established: the claim, the
//! ONE registered device-core window (BAR0 — every register access is
//! a `SYS_DEVREG` message, window-checked by [`crate::ipc_mmio`]),
//! the broker mapping of the domain's own page into the device's
//! IOMMU domain (IOMMU mandatory: the step refuses closed when the
//! broker's verdict is absent), the run, and the teardown. Everything
//! that used to be ring-0 driver logic — the controller reset cycle,
//! the domain's OWN admin queue pair, CreateIoCq/CreateIoSq, the read
//! submission, the completion polls — runs at CPL=3 in
//! `examples/ring3-nvmed` (a flat blob with the driver profile:
//! DEVREG+EXIT, nothing else).
//!
//! **The proof shape:** the domain reports its read of LBA 0; the
//! kernel verifies it against the ring-0 path's own read of the same
//! LBA ([`crate::drvstack::nvme::lba0_truth`]) — two independent paths
//! through the same device must agree byte-for-byte (the q35 disk
//! image carries a known nonzero pattern at LBA 0, so the identity is
//! not vacuous). The domain also proves the containment seam from its
//! own side: ONE probe of an UNREGISTERED region must come back
//! refused (an unregistered region is not this domain's to name) —
//! the counted-refusal ladder for out-of-window offsets INSIDE a
//! registered region is the vblk rogue's proof, unchanged.

// Host-test builds compile this module without its boot-only step
// (the spawn machinery is target-only).
#![cfg_attr(test, allow(unused_imports, unused_mut, dead_code))]

use crate::frames::FramePool;
use crate::strutil;
use crate::strutil::line;

/// The NVMe driver domain's id (distinct from every frame-owner tag
/// and every other driver domain: vblk 61/62, e1k 72/73, tls 77,
/// tcpip 84-86).
pub(crate) const NVME_DOM: u32 = 81;

/// The domain image, built with the kernel like every ring-3 blob.
#[cfg(not(test))]
static NVME_DOM_BLOB: &[u8] = include_bytes!("../../blob/ring3-nvmed.bin");

/// The report block the kernel verifies (the blob's data-page
/// offsets; the layout is documented in the blob's module doc — the
/// page start is the IOSQ, so the boot info and reports live at
/// +0x800).
#[cfg(not(test))]
mod report {
    /// 1 when the domain witnessed CSTS.RDY=1 on ITS OWN admin qpair.
    pub(crate) const HANDSHAKE: u64 = 0x820;
    /// The read CQE's status (0 = success).
    pub(crate) const CQE_STATUS: u64 = 0x828;
    /// The last CQE DW3 / CSTS read at a failure.
    pub(crate) const RESULT: u64 = 0x830;
    /// The first 8 bytes read.
    pub(crate) const DATA0: u64 = 0x838;
    /// The last completed step (debugging).
    pub(crate) const PROGRESS: u64 = 0x840;
    /// 1 when the out-of-window probe was refused.
    pub(crate) const REFUSED_PROBE: u64 = 0x848;
}

/// P2-2: run the NVMe reset + own admin qpair + I/O qpair + one LBA-0
/// read as a ring-3 domain, prove it against the ring-0 path's read of
/// the same LBA, then tear the whole grant down — channel first
/// (unregister), broker mapping second (session close), domain last
/// (frames + identity). Refuses closed (loud markers, full cleanup) at
/// every step; the IOMMU is mandatory — the step refuses when the
/// broker's verdict is absent (the no-IOMMU lanes skip it honestly).
#[cfg(not(test))]
pub(crate) fn nvmedom_step<const N: usize>(
    k: &mut aegis_os::Kernel<N>,
    pool: &mut FramePool<N>,
    out: &mut dyn FnMut(&str),
    broker: &mut aegis_os::dma::DmaBroker<crate::arch::vtd::Vtd>,
    inv: &crate::pci::Inventory,
) {
    use crate::ipc_mmio;
    use aegis_os::dma::DmaVerdict;

    let Some(dev) = inv.find_by(0x1B36, 0x01) else {
        line(
            out,
            &["[NVMED] no NVMe to drive on this machine — the domain path skips"],
        );
        return;
    };
    if matches!(broker.verdict(), DmaVerdict::Absent { .. }) {
        line(
            out,
            &["[NVMED] broker verdict absent (IOMMU mandatory for the domain) — refusing to run the domain"],
        );
        return;
    }
    let Some(truth) = crate::drvstack::nvme::lba0_truth() else {
        line(
            out,
            &["[NVMED] the ring-0 proof did not run (no LBA-0 truth) — the domain path skips"],
        );
        return;
    };
    let Some(bar) = crate::pci::mem_bar(dev, 0) else {
        line(out, &["[NVMED] BAR0 unresolved — refusing closed"]);
        return;
    };
    crate::pci::enable_mem(dev);

    // ── the spawn: the domain with its boot info (patched below) ──
    let boot: [u8; 64] = [0; 64];
    let mut spawn = match crate::mm::user::spawn_user_blob(
        k,
        pool,
        NVME_DOM,
        aegis_os::profile::driver_profile(),
        NVME_DOM_BLOB,
        &boot,
    ) {
        Ok(sp) => sp,
        Err(_) => {
            line(out, &["[NVMED] domain spawn refused — refusing closed"]);
            return;
        }
    };
    // Patch the boot info: the data page's own physical address — the
    // ONE pa this driver ever holds (its queues and its read buffer
    // all live in this page, broker-mapped for the device below).
    let Some(data_pa) = spawn
        .run
        .tables
        .translate(crate::mm::user_layout::DATA_BASE)
    else {
        line(out, &["[NVMED] data page unresolved — refusing closed"]);
        pool.free_all_owned(&mut k.frames, NVME_DOM);
        let _ = k.destroy_domain(NVME_DOM);
        return;
    };
    crate::memops::write_u64(data_pa + 0x800, data_pa);

    // P2-2's alignment requirement (found live, TWICE, QEMU 10.0:
    // `pci_nvme_err_startfail_asq_misaligned` — nvme_start_ctrl
    // rejects an ADMIN queue at a page+offset address — and then SC
    // 0x13 NVME_INVALID_PRP_OFFSET from CreateIoCq for an I/O queue at
    // a page+offset address): EVERY queue base must be page-aligned.
    // The IOSQ rides at the data page's own page-aligned start; the
    // ASQ/ACQ/IOCQ get three dedicated frames, mapped into the
    // domain's cage at the free VAs 0x404000/0x405000/0x406000 (the
    // guard gap between the data and stack pages is never mapped, so
    // no remap), broker-mapped for the device inside the scope below.
    let asq_pa = match pool.alloc_for(&mut k.frames, NVME_DOM) {
        Ok(pa) => pa,
        Err(_) => {
            line(
                out,
                &["[NVMED] admin-queue frames exhausted — refusing closed"],
            );
            pool.free_all_owned(&mut k.frames, NVME_DOM);
            let _ = k.destroy_domain(NVME_DOM);
            return;
        }
    };
    let acq_pa = match pool.alloc_for(&mut k.frames, NVME_DOM) {
        Ok(pa) => pa,
        Err(_) => {
            line(
                out,
                &["[NVMED] admin-queue frames exhausted — refusing closed"],
            );
            pool.free_all_owned(&mut k.frames, NVME_DOM);
            let _ = k.destroy_domain(NVME_DOM);
            return;
        }
    };
    let iocq_pa = match pool.alloc_for(&mut k.frames, NVME_DOM) {
        Ok(pa) => pa,
        Err(_) => {
            line(
                out,
                &["[NVMED] io-queue frames exhausted — refusing closed"],
            );
            pool.free_all_owned(&mut k.frames, NVME_DOM);
            let _ = k.destroy_domain(NVME_DOM);
            return;
        }
    };
    {
        use crate::mm::page_table::PoolSource;
        use crate::mm::pte::PteFlags;
        let mut src = PoolSource::new(pool, &mut k.frames, NVME_DOM);
        let maps_ok = spawn
            .run
            .tables
            .map_user_page(0x0040_4000, asq_pa, PteFlags::USER_RW, &mut src)
            .is_ok()
            && spawn
                .run
                .tables
                .map_user_page(0x0040_5000, acq_pa, PteFlags::USER_RW, &mut src)
                .is_ok()
            && spawn
                .run
                .tables
                .map_user_page(0x0040_6000, iocq_pa, PteFlags::USER_RW, &mut src)
                .is_ok();
        if !maps_ok {
            line(
                out,
                &["[NVMED] the queue VA mapping refused — refusing closed"],
            );
            pool.free_all_owned(&mut k.frames, NVME_DOM);
            let _ = k.destroy_domain(NVME_DOM);
            return;
        }
    }
    // The boot info (at the data page's +0x800 — the page start is the
    // IOSQ): the data page's pa (the IOSQ base + the read buffer's
    // page) and the three dedicated queue-frame pas — the domain
    // programs the registers with the PAs and writes its entries
    // through the mapped VAs.
    crate::memops::write_u64(data_pa + 0x808, asq_pa);
    crate::memops::write_u64(data_pa + 0x810, acq_pa);
    crate::memops::write_u64(data_pa + 0x818, iocq_pa);

    // ── the session + the core + the run, scoped so the session's
    // k/pool/broker borrows END before the domain's frames + identity
    // are reclaimed; every refusal breaks out of the scope, the
    // session's Drop still revokes, and the structured teardown below
    // runs on every path — nothing leaks, nothing widens. ──
    let mut proved = false;
    let mut refused = false;
    'scope: {
        let mut session = crate::session::DriverSession::new(
            k,
            pool,
            broker,
            Some(dev),
            NVME_DOM,
            dev.dom,
            false,
            "[NVMED] teardown",
            "",
        );
        if session.map(data_pa).is_none()
            || session.map(asq_pa).is_none()
            || session.map(acq_pa).is_none()
            || session.map(iocq_pa).is_none()
        {
            line(
                out,
                &["[NVMED] broker refused a queue page — refusing closed"],
            );
            refused = true;
            break 'scope;
        }
        crate::pci::enable_bus_master(dev);

        // ── the core: the ONE region window (BAR0, the whole register
        // set incl. the doorbell bank), registered for THIS domain —
        // the SYS_DEVREG routing table. ──
        if !ipc_mmio::register_core(NVME_DOM, 0, bar.base, bar.size) {
            line(
                out,
                &["[NVMED] core registration refused (region/full) — refusing closed"],
            );
            ipc_mmio::unregister_domain(NVME_DOM);
            refused = true;
            break 'scope;
        }

        // ── the run (the kmain ring-3 pattern, verbatim) ──
        let kernel_cr3 = crate::hw::read_cr3();
        spawn.run.tables.activate();
        crate::sched::context::begin(spawn.run);
        crate::sched::context::launch(&spawn.ctx);
        // Reached only via resume_kernel's jump: the domain ran to
        // SYS_EXIT (or faulted) and the kernel owns the CPU again.
        let run = crate::sched::context::take();
        crate::hw::write_cr3(kernel_cr3);

        // ── the verification: the report block vs the ring-0 truth ──
        let (served, refused_cnt) = ipc_mmio::core_counters(NVME_DOM);
        let handshake = crate::memops::read_u64(data_pa + report::HANDSHAKE);
        let cqe_status = crate::memops::read_u64(data_pa + report::CQE_STATUS);
        let data0 = crate::memops::read_u64(data_pa + report::DATA0);
        let probe = crate::memops::read_u64(data_pa + report::REFUSED_PROBE);
        let mut hs = [0u8; 18];
        let mut ns = [0u8; 20];
        let mut ns2 = [0u8; 20];
        let mut nr = [0u8; 20];
        match run.exit {
            crate::sched::context::ExitKind::Exited(0)
                if handshake == 1 && cqe_status == 0 && data0 == truth && probe == 1 =>
            {
                line(
                    out,
                    &[
                        "[NVMED] driver-domains=1: the ring-3 domain ran the controller reset, its OWN admin qpair, CreateIoCq/CreateIoSq and the LBA-0 read through the devreg channel (",
                        strutil::dec(served, &mut ns),
                        " ops served, ",
                        strutil::dec(refused_cnt, &mut nr),
                        " counted refusals — one UNREGISTERED-region probe refused; the counted-refusal ladder is the vblk rogue's proof) — the second migrated storage driver",
                    ],
                );
                line(
                    out,
                    &[
                        "[NVMED] read LBA 0 at CPL=3: status=OK data[0..8]=",
                        strutil::hex(data0, &mut hs),
                        " — byte-identical to the ring-0 path's read of the same sector",
                    ],
                );
                proved = true;
            }
            crate::sched::context::ExitKind::Exited(0) => {
                // A clean exit whose verification FAILED: dump the
                // whole report so the mismatch is diagnosable, never a
                // bare "did not complete".
                line(
                    out,
                    &[
                        "[NVMED] domain exited 0 but the verification mismatched (progress ",
                        strutil::dec(
                            crate::memops::read_u64(data_pa + report::PROGRESS),
                            &mut ns2,
                        ),
                        "): handshake=",
                        strutil::dec(handshake, &mut ns),
                        " cqe_status=",
                        strutil::dec(cqe_status, &mut nr),
                        " data0=",
                        strutil::hex(data0, &mut hs),
                        " truth=",
                        strutil::hex(truth, &mut [0u8; 18]),
                        " probe=",
                        strutil::dec(probe, &mut [0u8; 20]),
                        " — LOUD",
                    ],
                );
            }
            crate::sched::context::ExitKind::Exited(code) => {
                // P2-2 debugging: the report block for a failed run
                // too — the last CSTS read (RESULT) names which leg
                // stuck and on what value.
                line(
                    out,
                    &[
                        "[NVMED] domain exited ",
                        strutil::dec(code, &mut ns),
                        " (progress ",
                        strutil::dec(
                            crate::memops::read_u64(data_pa + report::PROGRESS),
                            &mut ns2,
                        ),
                        "): handshake=",
                        strutil::dec(handshake, &mut [0u8; 20]),
                        " last-reg=",
                        strutil::hex(crate::memops::read_u64(data_pa + report::RESULT), &mut hs),
                        " probe=",
                        strutil::dec(probe, &mut nr),
                        " served=",
                        strutil::dec(served, &mut [0u8; 20]),
                        " refused=",
                        strutil::dec(refused_cnt, &mut [0u8; 20]),
                        ") — LOUD: the migrated driver did not complete its proof",
                    ],
                );
            }
            crate::sched::context::ExitKind::Fault { vector, .. } => {
                let mut nv = [0u8; 20];
                line(
                    out,
                    &[
                        "[NVMED] domain faulted (vector ",
                        strutil::dec(u64::from(vector), &mut nv),
                        ", progress ",
                        strutil::dec(
                            crate::memops::read_u64(data_pa + report::PROGRESS),
                            &mut ns2,
                        ),
                        ") — LOUD: the migrated driver crashed, the boot continues",
                    ],
                );
            }
            crate::sched::context::ExitKind::Running => {
                // take() after a resume_kernel jump always carries a
                // terminal exit kind; anything else is a kernel bug —
                // loud, never silent.
                line(
                    out,
                    &["[NVMED] domain still marked Running after the launch returned — LOUD kernel bug"],
                );
            }
        }

        // ── the teardown's channel + mapping halves, in order: the
        // channel dies FIRST (no message can reach a device about to
        // lose its mapping), then the broker mapping. ──
        ipc_mmio::unregister_domain(NVME_DOM);
        session.close(out);
    } // the session (and its k/pool/broker borrows) end here

    // The domain's frames + identity, LAST — after every borrow ends.
    pool.free_all_owned(&mut k.frames, NVME_DOM);
    let _ = k.destroy_domain(NVME_DOM);
    if refused {
        line(
            out,
            &["[NVMED] refused closed — the domain is fully torn down"],
        );
        return;
    }
    if proved {
        line(
            out,
            &["[NVMED] domain torn down: channel, mapping, identity"],
        );
    } else {
        line(
            out,
            &["[NVMED] domain torn down after an incomplete proof: channel, mapping, identity"],
        );
    }
}
