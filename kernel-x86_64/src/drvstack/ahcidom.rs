//! P3-1 (ADR-0039): AHCI as a RING-3 DRIVER DOMAIN — the third
//! migrated storage driver (after virtio-blk and NVMe), and the first
//! one whose device the kernel's own filesystem path reads through.
//!
//! The kernel keeps the minimal ring-0 half, the ADR-0017/0035 shape
//! the earlier migrations established: the claim, the ONE registered
//! device-core window (BAR5 — the whole ABAR incl. port 0's registers;
//! every register access is a `SYS_DEVREG` message, window-checked by
//! [`crate::ipc_mmio`]), the broker mapping of the domain's own page
//! into the device's IOMMU domain (IOMMU mandatory: the step refuses
//! closed when the broker's verdict is absent), the run, and the
//! teardown. Everything that used to be ring-0 driver logic for a
//! sector exchange — the port stop/reprogram/start cycle, the command
//! list/header/table/PRDT build, IDENTIFY DEVICE, READ DMA EXT, the
//! completion polls — runs at CPL=3 in `examples/ring3-ahcid` (a flat
//! blob with the driver profile: DEVREG+EXIT, nothing else). The whole
//! port fits in the domain's ONE data page (command list at the
//! page-aligned start, FIS receive buffer 256-aligned, the 512-byte
//! data buffer, the 128-aligned command table) — the only page this
//! driver ever holds.
//!
//! **The proof shape:** the domain reports what it read off the disk —
//! IDENTIFY word 0 + the serial's first 8 bytes, and two words of
//! sector 0 (the protective MBR's partition entry and its signature;
//! the sector's FIRST bytes are zero on a GPT disk, so they would be a
//! vacuous witness) — and the kernel verifies every one against the
//! ring-0 path's own reads of the same disk
//! ([`crate::drvstack::ahci::ahci_truth`]). Two independent paths
//! through one device must agree byte-for-byte. The containment seam
//! is proved from the domain's own side TWICE: a probe of an
//! UNREGISTERED region is refused (an unregistered region is not this
//! domain's to name), and a probe of the first offset PAST the
//! registered window is refused AND counted by the core — the window
//! check itself, witnessed by the counter a domain can neither forge
//! nor suppress.
//!
//! **What this does NOT change, stated plainly:** the kernel's
//! in-kernel filesystem proofs (ext2/FAT32/persist) still read their
//! sectors through the ring-0 `ahci_read_dma` exchange, exactly as the
//! virtio-blk path's kernel-side users do. The domain proves the
//! DRIVER LOGIC runs contained at CPL=3; routing the kernel's own
//! block reads through a long-lived ring-3 block server is a separate
//! architectural slice (an IPC request channel + a serving loop — the
//! driver phase today runs deterministically with no blocking
//! scheduler interaction, and that is load-bearing; see the checklist's
//! open row).

// Host-test builds compile this module without its boot-only step
// (the spawn machinery is target-only).
#![cfg_attr(test, allow(unused_imports, unused_mut, dead_code))]

use crate::frames::FramePool;
use crate::strutil;
use crate::strutil::line;

/// The AHCI driver domain's id (distinct from every frame-owner tag
/// and every other driver domain: vblk 61/62, vnetd 70/71, e1k 72/73,
/// tls 77, nvme 81, tcpip 84-86).
pub(crate) const AHCI_DOM: u32 = 82;

/// The domain image, built with the kernel like every ring-3 blob.
#[cfg(not(test))]
static AHCI_DOM_BLOB: &[u8] = include_bytes!("../../blob/ring3-ahcid.bin");

/// The report block the kernel verifies (the blob's data-page
/// offsets; the layout is documented in the blob's module doc — the
/// page start is the command list, so the boot info and reports live
/// at +0x800).
#[cfg(not(test))]
mod report {
    /// 1 when CMD.FRE|ST read back on the domain's OWN CLB/FB.
    pub(crate) const HANDSHAKE: u64 = 0x820;
    /// IDENTIFY word 0.
    pub(crate) const ID_WORD0: u64 = 0x828;
    /// IDENTIFY bytes 20..27 (the serial's first 8 bytes).
    pub(crate) const ID_SERIAL: u64 = 0x830;
    /// Sector 0, the u64 at +0x1C0 (the protective MBR's entry).
    pub(crate) const SEC0_C0: u64 = 0x838;
    /// Sector 0, the u64 at +0x1F8 (the 0x55AA signature).
    pub(crate) const SEC0_F8: u64 = 0x840;
    /// Port 0's SIG register (0x101 = a SATA disk).
    pub(crate) const PORT_SIG: u64 = 0x848;
    /// The last completed step (debugging).
    pub(crate) const PROGRESS: u64 = 0x850;
    /// 2 when both containment probes were refused.
    pub(crate) const REFUSED_PROBE: u64 = 0x858;
    /// The last register read at a failure.
    pub(crate) const LAST_REG: u64 = 0x860;
    /// 1 when the port was stopped cleanly on the way out.
    pub(crate) const PORT_STOPPED: u64 = 0x868;
}

/// P3-1: run the AHCI port stop/reprogram/start cycle, IDENTIFY DEVICE
/// and a READ DMA EXT of sector 0 as a ring-3 domain, prove the reads
/// against the ring-0 path's own reads of the same disk, then tear the
/// whole grant down — channel first (unregister), broker mapping second
/// (session close), domain last (frames + identity). Refuses closed
/// (loud markers, full cleanup) at every step; the IOMMU is mandatory
/// — the step refuses when the broker's verdict is absent (the
/// no-IOMMU lanes skip it honestly).
#[cfg(not(test))]
pub(crate) fn ahcidom_step<const N: usize>(
    k: &mut aegis_os::Kernel<N>,
    pool: &mut FramePool<N>,
    out: &mut dyn FnMut(&str),
    broker: &mut aegis_os::dma::DmaBroker<crate::arch::vtd::Vtd>,
    inv: &crate::pci::Inventory,
) {
    use crate::ipc_mmio;
    use aegis_os::dma::DmaVerdict;

    let Some(dev) = inv.find_by_dev(0x8086, 0x2922) else {
        line(
            out,
            &["[AHCID] no AHCI to drive on this machine — the domain path skips"],
        );
        return;
    };
    if matches!(broker.verdict(), DmaVerdict::Absent { .. }) {
        line(
            out,
            &["[AHCID] broker verdict absent (IOMMU mandatory for the domain) — refusing to run the domain"],
        );
        return;
    }
    let Some(truth) = crate::drvstack::ahci::ahci_truth() else {
        line(
            out,
            &["[AHCID] the ring-0 proof did not run (no disk witnesses) — the domain path skips"],
        );
        return;
    };
    let Some(bar) = crate::pci::mem_bar(dev, 5) else {
        line(out, &["[AHCID] ABAR (BAR5) unresolved — refusing closed"]);
        return;
    };
    if bar.size < 0x100 + 0x38 + 4 {
        // A window too small for port 0's registers could not serve the
        // driver — refuse before anything is spawned (the ring-0 proof
        // applies the same door).
        line(
            out,
            &["[AHCID] ABAR window too small for port 0 — refusing closed"],
        );
        return;
    }
    crate::pci::enable_mem(dev);

    // ── the spawn: the domain with its boot info (patched below) ──
    let boot: [u8; 64] = [0; 64];
    let spawn = match crate::mm::user::spawn_user_blob(
        k,
        pool,
        AHCI_DOM,
        aegis_os::profile::driver_profile(),
        AHCI_DOM_BLOB,
        &boot,
    ) {
        Ok(sp) => sp,
        Err(_) => {
            line(out, &["[AHCID] domain spawn refused — refusing closed"]);
            return;
        }
    };
    // Patch the boot info: the data page's own physical address (the
    // command list's base, the FIS buffer's, the data buffer's and the
    // command table's — the ONE pa this driver ever holds), the command
    // table's pa, and the registered window's length (the domain's
    // past-the-window containment probe reads at offset == length).
    let Some(data_pa) = spawn
        .run
        .tables
        .translate(crate::mm::user_layout::DATA_BASE)
    else {
        line(out, &["[AHCID] data page unresolved — refusing closed"]);
        pool.free_all_owned(&mut k.frames, AHCI_DOM);
        let _ = k.destroy_domain(AHCI_DOM);
        return;
    };
    crate::memops::write_u64(data_pa + 0x800, data_pa);
    crate::memops::write_u64(data_pa + 0x808, data_pa + 0x600);
    crate::memops::write_u64(data_pa + 0x810, bar.size);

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
            AHCI_DOM,
            dev.dom,
            false,
            "[AHCID] teardown",
            "",
        );
        if session.map(data_pa).is_none() {
            line(
                out,
                &["[AHCID] broker refused the port page — refusing closed"],
            );
            refused = true;
            break 'scope;
        }
        crate::pci::enable_bus_master(dev);

        // ── the core: the ONE region window (BAR5, the whole ABAR incl.
        // port 0), registered for THIS domain — the SYS_DEVREG routing
        // table. ──
        if !ipc_mmio::register_core(AHCI_DOM, 0, bar.base, bar.size) {
            line(
                out,
                &["[AHCID] core registration refused (region/full) — refusing closed"],
            );
            ipc_mmio::unregister_domain(AHCI_DOM);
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

        // ── the verification: the report block vs the ring-0 witnesses ──
        let (served, refused_cnt) = ipc_mmio::core_counters(AHCI_DOM);
        let handshake = crate::memops::read_u64(data_pa + report::HANDSHAKE);
        let id_w0 = crate::memops::read_u64(data_pa + report::ID_WORD0);
        let id_sn = crate::memops::read_u64(data_pa + report::ID_SERIAL);
        let sec_c0 = crate::memops::read_u64(data_pa + report::SEC0_C0);
        let sec_f8 = crate::memops::read_u64(data_pa + report::SEC0_F8);
        let sig = crate::memops::read_u64(data_pa + report::PORT_SIG);
        let probe = crate::memops::read_u64(data_pa + report::REFUSED_PROBE);
        let stopped = crate::memops::read_u64(data_pa + report::PORT_STOPPED);
        let mut h0 = [0u8; 18];
        let mut h1 = [0u8; 18];
        let mut h2 = [0u8; 18];
        let mut h3 = [0u8; 18];
        let mut hs = [0u8; 18];
        let mut ns = [0u8; 20];
        let mut ns2 = [0u8; 20];
        let mut nr = [0u8; 20];
        let mut hw = [0u8; 18];
        match run.exit {
            crate::sched::context::ExitKind::Exited(0)
                if handshake == 1
                    && probe == 2
                    && stopped == 1
                    && sig == 0x101
                    && refused_cnt == 1
                    && (id_w0, id_sn, sec_c0, sec_f8) == truth =>
            {
                line(
                    out,
                    &[
                        "[AHCID] driver-domains=1: the ring-3 domain stopped the port on the ring-0 proof's list, reprogrammed it onto its OWN single page (CLB/FB/CTBA/PRDT), and ran IDENTIFY DEVICE + READ DMA EXT of sector 0 through the devreg channel (",
                        strutil::dec(served, &mut ns),
                        " ops served, ",
                        strutil::dec(refused_cnt, &mut nr),
                        " counted refusal — the first offset past the window; the unregistered-region probe refused too) — the third migrated storage driver",
                    ],
                );
                line(
                    out,
                    &[
                        "[AHCID] read sector 0 at CPL=3: IDENTIFY w0=",
                        strutil::hex(id_w0, &mut h0),
                        " serial=",
                        strutil::hex(id_sn, &mut h1),
                        " sector0[0x1C0]=",
                        strutil::hex(sec_c0, &mut h2),
                        " sector0[0x1F8]=",
                        strutil::hex(sec_f8, &mut h3),
                        " — byte-identical to the ring-0 path's reads of the same disk",
                    ],
                );
                line(
                    out,
                    &[
                        "[AHCID] containment: region 1 (never registered) refused, offset ",
                        strutil::hex(bar.size, &mut hw),
                        " (one past the registered window's length) refused AND counted by the core — the channel stayed open; the port stopped cleanly on the way out",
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
                        "[AHCID] domain exited 0 but the verification mismatched: handshake=",
                        strutil::dec(handshake, &mut ns),
                        " probe=",
                        strutil::dec(probe, &mut nr),
                        " stopped=",
                        strutil::dec(stopped, &mut ns2),
                        " sig=",
                        strutil::hex(sig, &mut hs),
                        " id_w0=",
                        strutil::hex(id_w0, &mut h0),
                        " (truth ",
                        strutil::hex(truth.0, &mut h1),
                        ") id_sn=",
                        strutil::hex(id_sn, &mut h2),
                        " (truth ",
                        strutil::hex(truth.1, &mut h3),
                        ") sec_c0=",
                        strutil::hex(sec_c0, &mut [0u8; 18]),
                        " (truth ",
                        strutil::hex(truth.2, &mut [0u8; 18]),
                        ") sec_f8=",
                        strutil::hex(sec_f8, &mut [0u8; 18]),
                        " (truth ",
                        strutil::hex(truth.3, &mut [0u8; 18]),
                        ") served=",
                        strutil::dec(served, &mut [0u8; 20]),
                        " refused=",
                        strutil::dec(refused_cnt, &mut [0u8; 20]),
                        " — LOUD",
                    ],
                );
            }
            crate::sched::context::ExitKind::Exited(code) => {
                // The report block for a failed run too — the last
                // register read (LAST_REG) names which poll stuck and
                // on what value.
                line(
                    out,
                    &[
                        "[AHCID] domain exited ",
                        strutil::dec(code, &mut ns),
                        " (progress ",
                        strutil::dec(
                            crate::memops::read_u64(data_pa + report::PROGRESS),
                            &mut ns2,
                        ),
                        "): handshake=",
                        strutil::dec(handshake, &mut [0u8; 20]),
                        " last-reg=",
                        strutil::hex(crate::memops::read_u64(data_pa + report::LAST_REG), &mut hs),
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
                        "[AHCID] domain faulted (vector ",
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
                    &["[AHCID] domain still marked Running after the launch returned — LOUD kernel bug"],
                );
            }
        }

        // ── the teardown's channel + mapping halves, in order: the
        // channel dies FIRST (no message can reach a device about to
        // lose its mapping), then the broker mapping. ──
        ipc_mmio::unregister_domain(AHCI_DOM);
        session.close(out);
    } // the session (and its k/pool/broker borrows) end here

    // The domain's frames + identity, LAST — after every borrow ends.
    pool.free_all_owned(&mut k.frames, AHCI_DOM);
    let _ = k.destroy_domain(AHCI_DOM);
    if refused {
        line(
            out,
            &["[AHCID] refused closed — the domain is fully torn down"],
        );
        return;
    }
    if proved {
        line(
            out,
            &["[AHCID] domain torn down: channel, mapping, identity"],
        );
    } else {
        line(
            out,
            &["[AHCID] domain torn down after an incomplete proof: channel, mapping, identity"],
        );
    }
}
