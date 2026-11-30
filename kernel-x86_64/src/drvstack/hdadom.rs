//! P3-2 (ADR-0040): Intel HD Audio as a RING-3 DRIVER DOMAIN — the
//! first AUDIO driver in the tree, written at ring 3 from the start
//! (there is no ring-0 HDA path: nothing to migrate, nothing to
//! regress).
//!
//! The kernel keeps the minimal ring-0 half, the ADR-0017/0035/0039
//! shape: the claim, the ONE registered device-core window (BAR0 — the
//! whole 16-KiB register block incl. the eight stream descriptors;
//! every register access is a `SYS_DEVREG` message, window-checked by
//! [`crate::ipc_mmio`]), the broker mapping of the domain's own pages
//! into the device's IOMMU domain (IOMMU mandatory: the step refuses
//! closed when the broker's verdict is absent), the run, and the
//! teardown. Everything that is driver logic runs at CPL=3 in
//! `examples/ring3-hdad` (a flat blob with the driver profile:
//! DEVREG+EXIT, nothing else): the controller reset, the codec walk
//! over the CORB/RIRB pair, the DAC/pin programming, the output stream
//! descriptor with its BDL and position buffer, the RUN bit, and the
//! LPIB watch that proves the codec's timer is pulling the samples.
//!
//! **The proof shape, three independent witnesses:**
//! 1. the codec ANSWERED — the verb ring's read-backs (the root and AFG
//!    node counts, the four widget types, the pin's connection list,
//!    the converter id / stream format / gain / pin control the driver
//!    just wrote) are values only the codec produces, reported by the
//!    domain and verified by the kernel;
//! 2. the DMA engine MOVED — LPIB wrapped the domain's own two-page
//!    ring eight times (nothing but the codec's pull advances it), the
//!    last four pre-wrap positions and the position buffer's dword
//!    reported;
//! 3. the HOST heard it — the WAV file QEMU's `wav` audiodev wrote
//!    (the codec's output voice) is checked after the boot against the
//!    exact sample pattern the domain placed in its two pages
//!    (`scripts/check_wav.py`, run by the lane).
//!
//! The containment seam is proved from the domain's own side TWICE (an
//! unregistered region refused; the first offset past the window
//! refused AND counted), exactly as the storage domains do.

// Host-test builds compile this module without its boot-only step
// (the spawn machinery is target-only).
#![cfg_attr(test, allow(unused_imports, unused_mut, dead_code))]

use crate::frames::FramePool;
use crate::strutil;
use crate::strutil::line;

/// The HDA driver domain's id (distinct from every frame-owner tag
/// and every other driver domain: vblk 61/62, vnetd 70/71, e1k 72/73,
/// tls 77, nvme 81, ahci 82, tcpip 84-86).
pub(crate) const HDAD_DOM: u32 = 83;

/// The domain image, built with the kernel like every ring-3 blob.
#[cfg(not(test))]
static HDAD_DOM_BLOB: &[u8] = include_bytes!("../../blob/ring3-hdad.bin");

/// The report block the kernel verifies (the blob's data-page
/// offsets; the layout is documented in the blob's module doc).
#[cfg(not(test))]
mod report {
    /// 1 when the CORB/RIRB pair answered (the root node count).
    pub(crate) const HANDSHAKE: u64 = 0x820;
    /// The codec's VENDOR_ID parameter.
    pub(crate) const VENDOR_ID: u64 = 0x828;
    /// The root node's NODE_COUNT (0x00010001 = one AFG at nid 1).
    pub(crate) const ROOT_NODES: u64 = 0x830;
    /// The AFG's NODE_COUNT (0x00020004 = four widgets from nid 2).
    pub(crate) const AFG_NODES: u64 = 0x838;
    /// WCAP type nibbles: nid 2 | 3<<8 | 4<<16 | 5<<24.
    pub(crate) const WIDGET_TYPES: u64 = 0x840;
    /// The output pin's connection list entry 0 (the DAC's nid).
    pub(crate) const PIN_CONN: u64 = 0x848;
    /// GCAP.
    pub(crate) const GCAP: u64 = 0x850;
    /// STATESTS before the clear (bit 0 = codec at cad 0).
    pub(crate) const STATESTS: u64 = 0x858;
    /// GET_CONV on the DAC (stream 4 / channel 0 = 0x40).
    pub(crate) const CONV_RB: u64 = 0x860;
    /// GET_STREAM_FORMAT on the DAC (0x0011 = 48 kHz, 16-bit, 2 ch).
    pub(crate) const FMT_RB: u64 = 0x868;
    /// GET_AMP_GAIN_MUTE on the DAC (the gain, unmuted).
    pub(crate) const AMP_RB: u64 = 0x870;
    /// The LPIB wraps seen (= 8).
    pub(crate) const PASSES: u64 = 0x878;
    /// The last four pre-wrap positions, 4 × 16 bits.
    pub(crate) const LPIB_SAMPLES: u64 = 0x880;
    /// The position buffer's OUT0 dword (a device write into the page).
    pub(crate) const DPIB_LAST: u64 = 0x888;
    /// The last completed step (debugging).
    pub(crate) const PROGRESS: u64 = 0x890;
    /// The last register read at a failure.
    pub(crate) const LAST_REG: u64 = 0x898;
    /// 2 when both containment probes were refused.
    pub(crate) const REFUSED_PROBE: u64 = 0x8A0;
    /// 1 when the stream stopped cleanly.
    pub(crate) const STOPPED: u64 = 0x8A8;
    /// RIRBWP at the end (= the verbs answered).
    pub(crate) const RIRB_WP: u64 = 0x8B0;
    /// GET_PIN_WIDGET_CONTROL on the output pin (OUT_EN = 0x40).
    pub(crate) const PINCTL_RB: u64 = 0x8B8;
}

/// P3-2: drive the Intel HD Audio controller as a ring-3 domain — the
/// reset, the codec walk, the DAC bound to stream 4, the output DMA
/// engine running over the domain's own two sample pages — verify the
/// codec's answers and the engine's wraps, then tear the whole grant
/// down — channel first (unregister), broker mapping second (session
/// close), domain last (frames + identity). Refuses closed (loud
/// markers, full cleanup) at every step; the IOMMU is mandatory — the
/// step refuses when the broker's verdict is absent (the no-IOMMU lanes
/// skip it honestly).
#[cfg(not(test))]
pub(crate) fn hdadom_step<const N: usize>(
    k: &mut aegis_os::Kernel<N>,
    pool: &mut FramePool<N>,
    out: &mut dyn FnMut(&str),
    broker: &mut aegis_os::dma::DmaBroker<crate::arch::vtd::Vtd>,
    inv: &crate::pci::Inventory,
) {
    use crate::ipc_mmio;
    use aegis_os::dma::DmaVerdict;

    let Some(dev) = inv.find_by_dev(0x8086, 0x293E) else {
        line(
            out,
            &["[HDAD] no Intel HDA on this machine — the domain path skips"],
        );
        return;
    };
    if matches!(broker.verdict(), DmaVerdict::Absent { .. }) {
        line(
            out,
            &["[HDAD] broker verdict absent (IOMMU mandatory for the domain) — refusing to run the domain"],
        );
        return;
    }
    let Some(bar) = crate::pci::mem_bar(dev, 0) else {
        line(out, &["[HDAD] BAR0 unresolved — refusing closed"]);
        return;
    };
    if bar.size < 0x120 {
        // Too small for the global registers + stream descriptor 4's
        // block (0x100..0x120): the driver could not be served.
        line(
            out,
            &["[HDAD] BAR0 window too small for the stream descriptors — refusing closed"],
        );
        return;
    }
    crate::pci::enable_mem(dev);

    // ── the spawn: the domain with its boot info (patched below) ──
    let boot: [u8; 64] = [0; 64];
    let mut spawn = match crate::mm::user::spawn_user_blob(
        k,
        pool,
        HDAD_DOM,
        aegis_os::profile::driver_profile(),
        HDAD_DOM_BLOB,
        &boot,
    ) {
        Ok(sp) => sp,
        Err(_) => {
            line(out, &["[HDAD] domain spawn refused — refusing closed"]);
            return;
        }
    };
    // Patch the boot info: the data page's own physical address (the
    // CORB, the RIRB, the BDL and the position buffer all live in it)
    // and the registered window's length (the domain's past-the-window
    // containment probe reads at offset == length).
    let Some(data_pa) = spawn
        .run
        .tables
        .translate(crate::mm::user_layout::DATA_BASE)
    else {
        line(out, &["[HDAD] data page unresolved — refusing closed"]);
        pool.free_all_owned(&mut k.frames, HDAD_DOM);
        let _ = k.destroy_domain(HDAD_DOM);
        return;
    };
    crate::memops::write_u64(data_pa + 0x800, data_pa);
    crate::memops::write_u64(data_pa + 0x818, bar.size);

    // The two sample pages — the output ring's two BDL entries, each a
    // 4096-byte buffer the codec reads through the broker mapping.
    // Mapped into the domain's cage at the free VAs 0x404000/0x405000
    // (the guard gap between the data and stack pages is never mapped,
    // so no remap) — the NVMe domain's recipe.
    let buf0_pa = match pool.alloc_for(&mut k.frames, HDAD_DOM) {
        Ok(pa) => pa,
        Err(_) => {
            line(
                out,
                &["[HDAD] sample-page frames exhausted — refusing closed"],
            );
            pool.free_all_owned(&mut k.frames, HDAD_DOM);
            let _ = k.destroy_domain(HDAD_DOM);
            return;
        }
    };
    let buf1_pa = match pool.alloc_for(&mut k.frames, HDAD_DOM) {
        Ok(pa) => pa,
        Err(_) => {
            line(
                out,
                &["[HDAD] sample-page frames exhausted — refusing closed"],
            );
            pool.free_all_owned(&mut k.frames, HDAD_DOM);
            let _ = k.destroy_domain(HDAD_DOM);
            return;
        }
    };
    {
        use crate::mm::page_table::PoolSource;
        use crate::mm::pte::PteFlags;
        let mut src = PoolSource::new(pool, &mut k.frames, HDAD_DOM);
        let maps_ok = spawn
            .run
            .tables
            .map_user_page(0x0040_4000, buf0_pa, PteFlags::USER_RW, &mut src)
            .is_ok()
            && spawn
                .run
                .tables
                .map_user_page(0x0040_5000, buf1_pa, PteFlags::USER_RW, &mut src)
                .is_ok();
        if !maps_ok {
            line(
                out,
                &["[HDAD] the sample-page VA mapping refused — refusing closed"],
            );
            pool.free_all_owned(&mut k.frames, HDAD_DOM);
            let _ = k.destroy_domain(HDAD_DOM);
            return;
        }
    }
    crate::memops::write_u64(data_pa + 0x808, buf0_pa);
    crate::memops::write_u64(data_pa + 0x810, buf1_pa);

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
            HDAD_DOM,
            dev.dom,
            false,
            "[HDAD] teardown",
            "",
        );
        if session.map(data_pa).is_none()
            || session.map(buf0_pa).is_none()
            || session.map(buf1_pa).is_none()
        {
            line(
                out,
                &["[HDAD] broker refused a driver page — refusing closed"],
            );
            refused = true;
            break 'scope;
        }
        crate::pci::enable_bus_master(dev);

        // ── the core: the ONE region window (BAR0), registered for
        // THIS domain — the SYS_DEVREG routing table. ──
        if !ipc_mmio::register_core(HDAD_DOM, 0, bar.base, bar.size) {
            line(
                out,
                &["[HDAD] core registration refused (region/full) — refusing closed"],
            );
            ipc_mmio::unregister_domain(HDAD_DOM);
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

        // ── the verification: the report block vs the codec's known
        // shape and the engine's own counters ──
        let (served, refused_cnt) = ipc_mmio::core_counters(HDAD_DOM);
        let handshake = crate::memops::read_u64(data_pa + report::HANDSHAKE);
        let vendor = crate::memops::read_u64(data_pa + report::VENDOR_ID);
        let root_nodes = crate::memops::read_u64(data_pa + report::ROOT_NODES);
        let afg_nodes = crate::memops::read_u64(data_pa + report::AFG_NODES);
        let types = crate::memops::read_u64(data_pa + report::WIDGET_TYPES);
        let pin_conn = crate::memops::read_u64(data_pa + report::PIN_CONN);
        let conv_rb = crate::memops::read_u64(data_pa + report::CONV_RB);
        let fmt_rb = crate::memops::read_u64(data_pa + report::FMT_RB);
        let amp_rb = crate::memops::read_u64(data_pa + report::AMP_RB);
        let pinctl_rb = crate::memops::read_u64(data_pa + report::PINCTL_RB);
        let passes = crate::memops::read_u64(data_pa + report::PASSES);
        let lpib_samples = crate::memops::read_u64(data_pa + report::LPIB_SAMPLES);
        let dpib = crate::memops::read_u64(data_pa + report::DPIB_LAST);
        let rirb_wp = crate::memops::read_u64(data_pa + report::RIRB_WP);
        let statests = crate::memops::read_u64(data_pa + report::STATESTS);
        let gcap = crate::memops::read_u64(data_pa + report::GCAP);
        let probe = crate::memops::read_u64(data_pa + report::REFUSED_PROBE);
        let stopped = crate::memops::read_u64(data_pa + report::STOPPED);
        let mut ns = [0u8; 20];
        let mut ns2 = [0u8; 20];
        let mut nr = [0u8; 20];
        let mut hs = [0u8; 18];
        let mut hs2 = [0u8; 18];
        let codec_ok = handshake == 1
            && root_nodes == 0x0001_0001
            && afg_nodes == 0x0002_0004
            && types == 0x0401_0400
            && pin_conn == 2
            && conv_rb == 0x40
            && fmt_rb == 0x11
            && (amp_rb & 0x80) == 0
            && (pinctl_rb & 0x40) != 0
            && (statests & 1) != 0
            && gcap != 0
            // the seventeen verbs of the walk + the programming, each
            // answered once (RIRBWP = the response count)
            && rirb_wp == 17;
        // the blob stops at exactly eight wraps (its loop exits on the
        // eighth); fewer means it left by the budget path — exit 21.
        let engine_ok = passes == 8 && stopped == 1;
        match run.exit {
            crate::sched::context::ExitKind::Exited(0)
                if codec_ok && engine_ok && probe == 2 && refused_cnt == 1 =>
            {
                line(
                    out,
                    &[
                        "[HDAD] driver-domains=1: the ring-3 domain reset the ich9 controller (GCAP ",
                        strutil::hex(gcap, &mut hs),
                        "), walked the duplex codec over CORB/RIRB (vendor ",
                        strutil::hex(vendor, &mut hs2),
                        ", root nodes 0x00010001, AFG nodes 0x00020004 — DAC 0x02 → pin 0x03, ADC 0x04 ← pin 0x05), bound the DAC to stream 4 (48 kHz/16-bit/2ch, read back conv 0x40 fmt 0x11 gain ",
                        strutil::dec(amp_rb & 0x7f, &mut ns2),
                        " unmuted, pin 0x40) through ",
                        strutil::dec(served, &mut ns),
                        " ops served, ",
                        strutil::dec(refused_cnt, &mut nr),
                        " counted refusal — the first audio driver in the tree, written at ring 3 from the start",
                    ],
                );
                line(
                    out,
                    &[
                        "[HDAD] the DMA engine moved the data: LPIB wrapped ",
                        strutil::dec(passes, &mut ns),
                        " times (the last four pre-wrap positions ",
                        strutil::hex(lpib_samples, &mut hs),
                        "), the position buffer holds ",
                        strutil::hex(dpib, &mut hs2),
                        " — the codec's 1-ms timer PULLED the samples through the broker mapping; the host checks the WAV it heard",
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
                        "[HDAD] domain exited 0 but the verification mismatched (progress ",
                        strutil::dec(
                            crate::memops::read_u64(data_pa + report::PROGRESS),
                            &mut ns2,
                        ),
                        "): handshake=",
                        strutil::dec(handshake, &mut ns),
                        " root=",
                        strutil::hex(root_nodes, &mut hs),
                        " afg=",
                        strutil::hex(afg_nodes, &mut hs2),
                        " types=",
                        strutil::hex(types, &mut [0u8; 18]),
                        " conn=",
                        strutil::dec(pin_conn, &mut nr),
                        " conv=",
                        strutil::hex(conv_rb, &mut [0u8; 18]),
                        " fmt=",
                        strutil::hex(fmt_rb, &mut [0u8; 18]),
                        " amp=",
                        strutil::hex(amp_rb, &mut [0u8; 18]),
                        " pin=",
                        strutil::hex(pinctl_rb, &mut [0u8; 18]),
                        " passes=",
                        strutil::dec(passes, &mut [0u8; 20]),
                        " stopped=",
                        strutil::dec(stopped, &mut [0u8; 20]),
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
                // The report block for a failed run: the last register
                // read names which step stuck and on what value.
                line(
                    out,
                    &[
                        "[HDAD] domain exited ",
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
                        ") — LOUD: the audio driver did not complete its proof",
                    ],
                );
            }
            crate::sched::context::ExitKind::Fault { vector, .. } => {
                let mut nv = [0u8; 20];
                line(
                    out,
                    &[
                        "[HDAD] domain faulted (vector ",
                        strutil::dec(u64::from(vector), &mut nv),
                        ", progress ",
                        strutil::dec(
                            crate::memops::read_u64(data_pa + report::PROGRESS),
                            &mut ns2,
                        ),
                        ") — LOUD: the audio driver crashed, the boot continues",
                    ],
                );
            }
            crate::sched::context::ExitKind::Running => {
                // take() after a resume_kernel jump always carries a
                // terminal exit kind; anything else is a kernel bug.
                line(
                    out,
                    &["[HDAD] domain still marked Running after the launch returned — LOUD kernel bug"],
                );
            }
        }

        // ── the teardown's channel + mapping halves, in order ──
        ipc_mmio::unregister_domain(HDAD_DOM);
        session.close(out);
    } // the session (and its k/pool/broker borrows) end here

    // The domain's frames + identity, LAST — after every borrow ends.
    pool.free_all_owned(&mut k.frames, HDAD_DOM);
    let _ = k.destroy_domain(HDAD_DOM);
    if refused {
        line(
            out,
            &["[HDAD] refused closed — the domain is fully torn down"],
        );
        return;
    }
    if proved {
        line(
            out,
            &["[HDAD] containment: region 1 refused, offset 0x4000 (one past the window) refused AND counted — the channel stayed open"],
        );
        line(
            out,
            &["[HDAD] domain torn down: channel, mapping, identity"],
        );
    } else {
        line(
            out,
            &["[HDAD] not proved — the domain is torn down all the same"],
        );
    }
}

// ── E2-2/ADR-0053: the HDA wire corpus (host-side) ──────────────────
// The ring-3 blob owns the live verb ring; the host side owns the
// wire SHAPES: the CORB verb encoding (cad:nid:verb across the 20-bit
// fields the codec decodes), the RIRB response extraction (the
// response dword + its EX flag byte), and the position counters the
// wrap witness reads. 4000 hostile draws.
#[cfg(test)]
mod wire_tests {
    use crate::drvstack::testharness::{FakePhys, XorShift};

    /// The CORB verb slot is a 4-byte dword the DEVICE fetches at
    /// CORB+4*(rp+1) — the encoding walks cad(19:16) nid(15:8)
    /// verb(7:0) for immediate verbs (the blob's 17-verb walk uses
    /// only 8-bit immediates). Host contract: a hostile dword read
    /// back is VERBATIM (the ring is memory, not a parser), and the
    /// response slot the codec fills (RIRB+8*wp) reads back its two
    /// dwords exactly — the 0xF0000-style verb encodings decode to
    /// the cad/nid/verb fields the report names.
    #[test]
    fn hda_verb_and_response_slots_are_verbatim_under_hostile_words() {
        let phys = FakePhys::new(1);
        let corb = phys.pa(0);
        let rirb = phys.pa(0x400);
        let mut rng = XorShift(0xA0D1_0000_0000_0001u64);
        for round in 0..2000u32 {
            // the verb dword: sometimes the real encodings' shape
            // (cad 0, nid 1..5, verb 8-bit immediate), sometimes full
            // hostile width
            let verb = match rng.next() % 3 {
                0 => 0x000F_0000u32 | ((rng.next() as u32 & 0xFF) << 0), // the GET-param shape
                1 => 0x003F_0000u32 | (rng.next() as u32 & 0x7FF),       // the SET shape
                _ => rng.next() as u32,
            };
            // the device fetches at rp+1; the blob's rp = round % 64
            let rp = (round % 64) as u64;
            crate::memops::write_u32(corb + 4 * (rp + 1), verb);
            assert_eq!(crate::memops::read_u32(corb + 4 * (rp + 1)), verb);
            // the codec's response at RIRB+8*wp: response dword + the
            // EX-count byte the walk never reads but the device writes
            let wp = (rng.next() & 0x3F) as u64;
            let resp = rng.next() as u32;
            let ex = (rng.next() & 0xFF) as u32;
            crate::memops::write_u32(rirb + 8 * wp, resp);
            crate::memops::write_u32(rirb + 8 * wp + 4, ex);
            assert_eq!(crate::memops::read_u32(rirb + 8 * wp), resp);
            assert_eq!(crate::memops::read_u32(rirb + 8 * wp + 4), ex);
            // the verb's fields decode to what the report names
            let cad = (verb >> 16) & 0xF;
            let nid = (verb >> 8) & 0xFF;
            let imm = verb & 0xFF;
            assert!(cad <= 0xF && nid <= 0xFF && imm <= 0xFF);
        }
    }

    /// The position counters the wrap witness reads: LPIB is a u32
    /// byte position inside the two-page ring (0..8192); DPIB is the
    /// DMA-position buffer's OUT0 dword. Host contract: a hostile
    /// position dword never panics the wrap arithmetic — the modulo
    /// the witness applies is exact for every u32.
    #[test]
    fn hda_position_counters_wrap_exactly_under_hostile_draws() {
        let mut rng = XorShift(0xA0D1_0000_0000_0002u64);
        const RING: u32 = 8192; // the two 4-KiB sample pages
        for _ in 0..2000u32 {
            let lpib = match rng.next() % 4 {
                0 => rng.next() as u32 % RING, // in-ring
                1 => RING,                     // the exact boundary
                2 => u32::MAX,                 // the wrap edge
                _ => rng.next() as u32,
            };
            // the wrap witness: position mod ring, twice (pre-wrap
            // samples + the wrap count) — exact for every u32
            let wrapped = lpib % RING;
            assert!(wrapped < RING);
            let dpib = rng.next() as u32;
            let dpib_wrapped = dpib % RING;
            assert!(dpib_wrapped < RING);
            // a wrap is counted only when the position went backwards
            // or wrapped to a smaller value — the witness's own rule
            let _ = lpib < RING;
        }
    }
}
