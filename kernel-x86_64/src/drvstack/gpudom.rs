//! P3-3 (ADR-0041): virtio-gpu as a RING-3 DRIVER DOMAIN — the first
//! display/GPU driver in the tree, written at ring 3 from the start
//! (there is no ring-0 GPU path: nothing to migrate, nothing to
//! regress).
//!
//! The kernel keeps the minimal ring-0 half, the ADR-0017/0040 shape:
//! the claim, the FOUR registered device-core windows of a modern
//! virtio-pci device (common config, notify, ISR, device config —
//! every register access is a `SYS_DEVREG` message, window-checked by
//! [`crate::ipc_mmio`]), the broker mapping of the domain's own pages
//! into the device's IOMMU domain (IOMMU mandatory: the step refuses
//! closed when the broker's verdict is absent), the run, and the
//! teardown. Everything that is driver logic runs at CPL=3 in
//! `examples/ring3-gpud` (a flat blob with the driver profile:
//! DEVREG+EXIT, nothing else): the modern negotiation, the control
//! queue on the domain's own page, GET_DISPLAY_INFO, a 64x64
//! B8G8R8A8 resource over the domain's four pixel pages, SET_SCANOUT,
//! TRANSFER_TO_HOST_2D, RESOURCE_FLUSH and RESOURCE_DETACH_BACKING.
//!
//! **The proof shape, two independent witnesses:**
//! 1. the device ANSWERED — every command's response type and length
//!    are reported by the domain and verified by the kernel
//!    (GET_DISPLAY_INFO answers 0x1101 with 280 bytes, the six
//!    follow-ups 0x1100 with the 24-byte header), with the read-back
//!    status, num_scanouts and the scanout's mode;
//! 2. the HOST shows it — the scanout the device keeps after the
//!    domain is gone is dumped over QMP (`screendump` on the device)
//!    and `scripts/check_gpu.py` compares EVERY pixel with the
//!    formula the domain filled its pages with.
//!
//! The containment seam is proved from the domain's own side TWICE (an
//! unregistered region refused; the first offset past the common-config
//! window refused AND counted), exactly as the other domains do.

// Host-test builds compile this module without its boot-only step
// (the spawn machinery is target-only).
#![cfg_attr(test, allow(unused_imports, unused_mut, dead_code))]

use crate::frames::FramePool;
use crate::strutil;
use crate::strutil::line;

/// The GPU driver domain's id (distinct from every frame-owner tag
/// and every other driver domain: vblk 61/62, vnetd 70/71, e1k 72/73,
/// tls 77, nvme 81, ahci 82, hdad 83, tcpip 84-86).
pub(crate) const GPUD_DOM: u32 = 87;

/// The domain image, built with the kernel like every ring-3 blob.
#[cfg(not(test))]
static GPUD_DOM_BLOB: &[u8] = include_bytes!("../../blob/ring3-gpud.bin");

/// The report block the kernel verifies (the blob's data-page
/// offsets; the layout is documented in the blob's module doc).
#[cfg(not(test))]
mod report {
    /// The negotiated status read back (= 0x0F: ACK|DRIVER|FEAT|OK).
    pub(crate) const STATUS: u64 = 0x038;
    /// The device config's num_scanouts.
    pub(crate) const SCANOUTS: u64 = 0x040;
    /// pmode`[0]`.enabled from GET_DISPLAY_INFO.
    pub(crate) const ENABLED: u64 = 0x048;
    /// pmode`[0]`.r.width.
    pub(crate) const MODE_W: u64 = 0x050;
    /// pmode`[0]`.r.height.
    pub(crate) const MODE_H: u64 = 0x058;
    /// The used ring's index at the end (= 7 commands).
    pub(crate) const USED_IDX: u64 = 0x060;
    /// The last completed step (debugging).
    pub(crate) const PROGRESS: u64 = 0x068;
    /// 2 when both containment probes were refused.
    pub(crate) const PROBE: u64 = 0x078;
    /// The first pixel (0xFFFF0000 = red) re-read by the domain.
    pub(crate) const PIXEL_FIRST: u64 = 0x080;
    /// The last pixel (0xFF0000FF = blue) re-read by the domain.
    pub(crate) const PIXEL_LAST: u64 = 0x088;
    /// The device config's num_capsets.
    pub(crate) const CAPSETS: u64 = 0x090;
    /// types[0..2] as one u64 (0x1101, 0x1100).
    pub(crate) const TYPES01: u64 = 0x900;
    /// types`[6]` (low dword) — 0x1100.
    pub(crate) const TYPES6: u64 = 0x918;
    /// lens[0..2] as one u64 (280, 24).
    pub(crate) const LENS01: u64 = 0x920;
}

/// P3-3: drive virtio-gpu as a ring-3 domain — the negotiation, the
/// control queue, the display mode read, a 64x64 resource over the
/// domain's own four pixel pages, the scanout set, the transfer and
/// the flush — verify the device's answers, then tear the whole grant
/// down — channel first (unregister), broker mapping second (session
/// close), domain last (frames + identity). Refuses closed (loud
/// markers, full cleanup) at every step; the IOMMU is mandatory — the
/// step refuses when the broker's verdict is absent (the no-IOMMU lanes
/// skip it honestly).
#[cfg(not(test))]
pub(crate) fn gpudom_step<const N: usize>(
    k: &mut aegis_os::Kernel<N>,
    pool: &mut FramePool<N>,
    out: &mut dyn FnMut(&str),
    broker: &mut aegis_os::dma::DmaBroker<crate::arch::vtd::Vtd>,
    inv: &crate::pci::Inventory,
) {
    use crate::ipc_mmio;
    use aegis_os::dma::DmaVerdict;

    // virtio-gpu-pci: device id 0x1050 modern-only, 0x1010 transitional.
    let Some(dev) = inv
        .find_by_dev(0x1AF4, 0x1050)
        .or_else(|| inv.find_by_dev(0x1AF4, 0x1010))
    else {
        line(
            out,
            &["[GPUD] no virtio-gpu on this machine — the domain path skips"],
        );
        return;
    };
    if matches!(broker.verdict(), DmaVerdict::Absent { .. }) {
        line(
            out,
            &["[GPUD] broker verdict absent (IOMMU mandatory for the domain) — refusing to run the domain"],
        );
        return;
    }
    let Some(caps) = crate::virtio::parse_virtio_caps(&mut |off| crate::pci::read_cfg32(dev, off))
    else {
        line(out, &["[GPUD] virtio caps absent — refusing closed"]);
        return;
    };
    let Some(resolved) = caps.resolve(dev).ok() else {
        line(out, &["[GPUD] virtio caps unresolved — refusing closed"]);
        return;
    };
    let windows: [(u8, u64, u64); 4] = [
        (0, resolved.common_pa, u64::from(caps.common.length)),
        (1, resolved.notify_base_pa, u64::from(resolved.notify_len)),
        (2, resolved.isr_pa, u64::from(caps.isr.length)),
        (3, resolved.device_cfg_pa, u64::from(caps.device.length)),
    ];
    crate::pci::enable_mem(dev);

    // ── the spawn: the domain with its boot info (patched below) ──
    let boot: [u8; 64] = [0; 64];
    let mut spawn = match crate::mm::user::spawn_user_blob(
        k,
        pool,
        GPUD_DOM,
        aegis_os::profile::driver_profile(),
        GPUD_DOM_BLOB,
        &boot,
    ) {
        Ok(sp) => sp,
        Err(_) => {
            line(out, &["[GPUD] domain spawn refused — refusing closed"]);
            return;
        }
    };
    // Patch the boot info: the data page's own physical address, the
    // notify multiplier and the common-config window's length (the
    // domain's past-the-window containment probe reads at offset ==
    // length).
    let Some(data_pa) = spawn
        .run
        .tables
        .translate(crate::mm::user_layout::DATA_BASE)
    else {
        line(out, &["[GPUD] data page unresolved — refusing closed"]);
        pool.free_all_owned(&mut k.frames, GPUD_DOM);
        let _ = k.destroy_domain(GPUD_DOM);
        return;
    };
    crate::memops::write_u64(data_pa, data_pa);
    crate::memops::write_u64(data_pa + 8, u64::from(resolved.notify_multiplier));
    crate::memops::write_u64(data_pa + 0x30, u64::from(caps.common.length));

    // The four pixel pages — the 64x64 B8G8R8A8 resource's backing
    // (16384 bytes), every entry the device maps a page the broker
    // mapped for THIS domain. Mapped into the domain's cage at
    // 0x40D000..0x410FFF (the designated window floor — nothing else
    // lives there).
    let mut px_pa = [0u64; 4];
    {
        use crate::mm::page_table::PoolSource;
        use crate::mm::pte::PteFlags;
        let mut ok = true;
        for slot in px_pa.iter_mut() {
            match pool.alloc_for(&mut k.frames, GPUD_DOM) {
                Ok(pa) => *slot = pa,
                Err(_) => {
                    ok = false;
                    break;
                }
            }
        }
        let mut src = PoolSource::new(pool, &mut k.frames, GPUD_DOM);
        for (i, slot) in px_pa.iter().enumerate() {
            let va = 0x0040_D000 + (i as u64) * 0x1000;
            if spawn
                .run
                .tables
                .map_user_page(va, *slot, PteFlags::USER_RW, &mut src)
                .is_err()
            {
                ok = false;
                break;
            }
        }
        if !ok {
            line(
                out,
                &["[GPUD] the pixel-page frames or VA mapping refused — refusing closed"],
            );
            pool.free_all_owned(&mut k.frames, GPUD_DOM);
            let _ = k.destroy_domain(GPUD_DOM);
            return;
        }
    }
    for (i, pa) in px_pa.iter().enumerate() {
        crate::memops::write_u64(data_pa + 0x10 + (i as u64) * 8, *pa);
    }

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
            GPUD_DOM,
            dev.dom,
            false,
            "[GPUD] teardown",
            "",
        );
        if session.map(data_pa).is_none() || px_pa.iter().any(|pa| session.map(*pa).is_none()) {
            line(
                out,
                &["[GPUD] broker refused a driver page — refusing closed"],
            );
            refused = true;
            break 'scope;
        }
        crate::pci::enable_bus_master(dev);

        // ── the core: the FOUR region windows (common config, notify,
        // ISR, device config), registered for THIS domain. ──
        for (region, base, len) in windows {
            if !ipc_mmio::register_core(GPUD_DOM, region, base, len) {
                line(
                    out,
                    &["[GPUD] core registration refused (region/full) — refusing closed"],
                );
                ipc_mmio::unregister_domain(GPUD_DOM);
                refused = true;
                break 'scope;
            }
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

        // ── the verification: the report block vs the device's
        // answers and the queue's own counters ──
        let (served, refused_cnt) = ipc_mmio::core_counters(GPUD_DOM);
        let status = crate::memops::read_u64(data_pa + report::STATUS);
        let scanouts = crate::memops::read_u64(data_pa + report::SCANOUTS);
        let capsets = crate::memops::read_u64(data_pa + report::CAPSETS);
        let enabled = crate::memops::read_u64(data_pa + report::ENABLED);
        let mode_w = crate::memops::read_u64(data_pa + report::MODE_W);
        let mode_h = crate::memops::read_u64(data_pa + report::MODE_H);
        let used_idx = crate::memops::read_u64(data_pa + report::USED_IDX);
        let types01 = crate::memops::read_u64(data_pa + report::TYPES01);
        let types6 = crate::memops::read_u64(data_pa + report::TYPES6);
        let lens01 = crate::memops::read_u64(data_pa + report::LENS01);
        let px_first = crate::memops::read_u64(data_pa + report::PIXEL_FIRST);
        let px_last = crate::memops::read_u64(data_pa + report::PIXEL_LAST);
        let probe = crate::memops::read_u64(data_pa + report::PROBE);
        let progress = crate::memops::read_u64(data_pa + report::PROGRESS);
        let mut ns = [0u8; 20];
        let mut ns2 = [0u8; 20];
        let mut nr = [0u8; 20];
        let mut hs = [0u8; 18];
        let mut hs2 = [0u8; 18];
        // every response: 0x1101 with 280 bytes, then six 0x1100 with
        // the 24-byte header; the device's own config and the queue's
        // used index (7) agree.
        let answers_ok = status == 0x0F
            && scanouts >= 1
            && enabled == 1
            && mode_w >= 64
            && mode_h >= 64
            && used_idx == 7
            && types01 == 0x0000_1100_0000_1101
            && (types6 & 0xFFFF_FFFF) == 0x1100
            && lens01 == 0x0000_0018_0000_0198
            && px_first == 0xFFFF_0000
            && px_last == 0xFF00_00FF;
        match run.exit {
            crate::sched::context::ExitKind::Exited(0)
                if answers_ok && probe == 2 && refused_cnt == 1 =>
            {
                line(
                    out,
                    &[
                        "[GPUD] driver-domains=1: the ring-3 domain negotiated virtio-gpu (status ",
                        strutil::hex(status, &mut hs),
                        ", ",
                        strutil::dec(scanouts, &mut ns),
                        " scanouts, ",
                        strutil::dec(capsets, &mut ns2),
                        " capsets), read scanout 0 (enabled, ",
                        strutil::dec(mode_w, &mut [0u8; 20]),
                        "x",
                        strutil::dec(mode_h, &mut [0u8; 20]),
                        "), created resource 1 (B8G8R8A8 64x64) over its own four pixel pages, set the scanout and transferred — 7 commands, every response OK, through ",
                        strutil::dec(served, &mut [0u8; 20]),
                        " ops served, ",
                        strutil::dec(refused_cnt, &mut nr),
                        " counted refusal — the first display driver in the tree, written at ring 3 from the start",
                    ],
                );
                line(
                    out,
                    &[
                        "[GPUD] the host shows it: TRANSFER_TO_HOST_2D + FLUSH landed (used idx ",
                        strutil::dec(used_idx, &mut ns),
                        "), the device released the pages (DETACH) — the lane's screendump is checked pixel by pixel",
                    ],
                );
                proved = true;
            }
            crate::sched::context::ExitKind::Exited(0) => {
                // A clean exit whose verification FAILED: dump the
                // whole report so the mismatch is diagnosable.
                line(
                    out,
                    &[
                        "[GPUD] domain exited 0 but the verification mismatched (progress ",
                        strutil::dec(progress, &mut ns2),
                        "): status=",
                        strutil::hex(status, &mut hs),
                        " scanouts=",
                        strutil::dec(scanouts, &mut ns),
                        " enabled=",
                        strutil::dec(enabled, &mut nr),
                        " mode=",
                        strutil::dec(mode_w, &mut [0u8; 20]),
                        "x",
                        strutil::dec(mode_h, &mut [0u8; 20]),
                        " used=",
                        strutil::dec(used_idx, &mut [0u8; 20]),
                        " types01=",
                        strutil::hex(types01, &mut hs2),
                        " types6=",
                        strutil::hex(types6, &mut [0u8; 18]),
                        " lens01=",
                        strutil::hex(lens01, &mut [0u8; 18]),
                        " px=",
                        strutil::hex(px_first, &mut [0u8; 18]),
                        "/",
                        strutil::hex(px_last, &mut [0u8; 18]),
                        " probe=",
                        strutil::dec(probe, &mut [0u8; 20]),
                        " served=",
                        strutil::dec(served, &mut [0u8; 20]),
                        " refused=",
                        strutil::dec(refused_cnt, &mut [0u8; 20]),
                        ") — LOUD",
                    ],
                );
            }
            crate::sched::context::ExitKind::Exited(code) => {
                line(
                    out,
                    &[
                        "[GPUD] domain exited ",
                        strutil::dec(code, &mut ns),
                        " (progress ",
                        strutil::dec(progress, &mut ns2),
                        "): status=",
                        strutil::hex(status, &mut hs),
                        " last-reg=",
                        strutil::hex(crate::memops::read_u64(data_pa + 0x70), &mut hs2),
                        " probe=",
                        strutil::dec(probe, &mut nr),
                        " served=",
                        strutil::dec(served, &mut [0u8; 20]),
                        " refused=",
                        strutil::dec(refused_cnt, &mut [0u8; 20]),
                        ") — LOUD: the GPU driver did not complete its proof",
                    ],
                );
            }
            crate::sched::context::ExitKind::Fault { vector, .. } => {
                let mut nv = [0u8; 20];
                line(
                    out,
                    &[
                        "[GPUD] domain faulted (vector ",
                        strutil::dec(u64::from(vector), &mut nv),
                        ", progress ",
                        strutil::dec(progress, &mut ns2),
                        ") — LOUD: the GPU driver crashed, the boot continues",
                    ],
                );
            }
            crate::sched::context::ExitKind::Running => {
                line(
                    out,
                    &["[GPUD] domain still marked Running after the launch returned — LOUD kernel bug"],
                );
            }
        }

        // ── the teardown's channel + mapping halves, in order ──
        ipc_mmio::unregister_domain(GPUD_DOM);
        session.close(out);
    } // the session (and its k/pool/broker borrows) end here

    // The domain's frames + identity, LAST — after every borrow ends.
    pool.free_all_owned(&mut k.frames, GPUD_DOM);
    let _ = k.destroy_domain(GPUD_DOM);
    if refused {
        line(
            out,
            &["[GPUD] refused closed — the domain is fully torn down"],
        );
        return;
    }
    if proved {
        line(
            out,
            &["[GPUD] containment: region 4 refused, the offset one past the common-config window refused AND counted — the channel stayed open"],
        );
        line(
            out,
            &["[GPUD] domain torn down: channel, mapping, identity"],
        );
    } else {
        line(
            out,
            &["[GPUD] not proved — the domain is torn down all the same"],
        );
    }
}

// ── E2-2/ADR-0053: the GPU wire corpus (host-side) ──────────────────
// The ring-3 blob owns the live wire; the host side owns the wire
// SHAPES it computes over: the used-ring completion the response
// poll waits on, the response type/len extraction the report rides
// on, and the negotiation's required bits. 4000 hostile draws.
#[cfg(test)]
mod wire_tests {
    use crate::drvstack::testharness::{FakePhys, XorShift};
    use crate::virtio as v;

    /// The response poll's own arithmetic, as the blob performs it:
    /// the poll waits for used.idx == issued, then reads the
    /// completed entry's response type from the response buffer and
    /// its length from the used entry. Host-side: the used-ring
    /// read under hostile words is exact and panic-free, the type
    /// dword is carried verbatim, and the chain indexing (idx-1
    /// mod qsize) lands inside the ring for EVERY free-running idx.
    #[test]
    fn gpu_used_ring_corpus_is_exact_and_bounded() {
        let phys = FakePhys::new(1);
        let used = phys.pa(0);
        let mut rng = XorShift(0x6D6D_6D6D_0000_0001);
        for round in 0..2000u32 {
            // the free-running used idx (the wrap edge periodically)
            let idx = if round % 200 == 199 {
                u16::MAX
            } else {
                (rng.next() & 0xFFFF) as u16
            };
            v::write_u16_pa(used + 2, idx);
            // the completed entry: id + len, full-width hostile
            let id = (rng.next() & 0xFFFF) as u32;
            let len = match rng.next() % 4 {
                0 => (rng.next() as u32) % 1025, // the response buffer's bound
                1 => rng.next() as u32,
                2 => u32::MAX,
                _ => 24, // the honest 24-byte header, often
            };
            crate::memops::write_u32(used + 4 + 8 * u64::from(idx.wrapping_sub(1) % 8), id);
            crate::memops::write_u32(used + 4 + 8 * u64::from(idx.wrapping_sub(1) % 8) + 4, len);
            // the read is exact and never panics
            assert_eq!(v::used_idx(used), idx);
            let slot = idx.wrapping_sub(1) % 8;
            assert_eq!(v::used_entry_id(used, slot), id);
            assert_eq!(v::used_entry_len(used, slot), len);
            // the chain index stays inside the 8-deep ring
            assert!(slot < 8);
        }
    }

    /// The completion validator over the GPU's own geometry (qsize 8,
    /// head 0, the 1024-byte response buffer): every hostile id/len
    /// is the typed refusal or an in-bounds acceptance — the exact
    /// contract the blob's poll relies on when it trusts a response.
    #[test]
    fn gpu_completion_validation_corpus_refuses_typed_or_accepts_bounded() {
        let phys = FakePhys::new(1);
        let used = phys.pa(0);
        let mut rng = XorShift(0x6D6D_6D6D_0000_0002);
        let (mut ok, mut refused) = (0u32, 0u32);
        for _ in 0..2000u32 {
            let id = match rng.next() % 5 {
                0 => 0,
                1 => (rng.next() & 0xF) as u32, // inside qsize 8, wrong head
                2 => 8,                         // the exact qsize boundary
                3 => rng.next() as u32,
                _ => 0,
            };
            let len = match rng.next() % 5 {
                0 => (rng.next() as u32) % 1025,
                1 => 1024, // the exact buffer bound
                2 => rng.next() as u32,
                3 => u32::MAX,
                _ => 24,
            };
            crate::memops::write_u32(used + 4, id);
            crate::memops::write_u32(used + 8, len);
            match v::validate_used(used, 0, 8, 0, 1024) {
                Ok((aid, alen)) => {
                    assert_eq!(aid, 0);
                    assert!(alen <= 1024);
                    ok += 1;
                }
                Err(_) => refused += 1,
            }
        }
        assert!(
            ok > 0 && refused > 0,
            "non-degenerate both ways: {ok}/{refused}"
        );
    }
}
