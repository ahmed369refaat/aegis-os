//! The timer tick (M2-W2 / ADR-0012): what happens when the LAPIC
//! interrupt arrives — EOI, monitor windows, the preemptor's decision,
//! and (when the decision says so) the context switch itself.
//!
//! SAFETY POLICY: this module is part of the `sched/` allowlist entry,
//! but it is **unsafe-free by design**: the frame rewrite, the parked
//! table, and the CR3/USER_RUN swap all live in `sched::context` (each
//! unsafe item carries its SAFETY note there). What remains here is
//! orchestration + counters.
//!
//! The split per ADR-0011 §D3: the *decision* is the host-tested policy
//! (`aegis_os::preempt::Preemptor`, driven against the real
//! `aegis_os::sched::Scheduler`); this module is the x86_64 hardware
//! half — which vector fires, how the register image travels, and what
//! an EOI is.
//!
//! Invariants:
//! - **The tick never touches GS.** It arrives from CPL3 (GS = the user
//!   value) and returns via the unwind's iretq without swapgs — nothing
//!   on this path may use `%gs:`-relative state or `percpu::get()` (the
//!   syscall entry's `swapgs` discipline does not apply here: the
//!   interrupt entry performs no swap of its own).
//! - **The kernel is never preempted.** CPL0 runs IF=0 (SYSCALL clears
//!   IF; no `sti` exists in the kernel), so a timer frame must be CPL3 —
//!   anything else is a kernel bug and halts loudly.
//! - **No nesting.** Interrupt gates mask IF on entry; the handler is
//!   strictly non-reentrant.

use crate::arch::frame::ExceptionFrame;
use crate::arch::lapic;
use crate::hw;
use crate::sched::context;
use crate::serial;
use crate::strutil;
use aegis_os::preempt::{Preemptor, TickDecision};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// ADR-0023 D7: the guarded quiescent state. True only around the
/// idle `sti; hlt` — the ONE place the kernel runs with interrupts
/// on at CPL0, and the only CPL0 frame shape the tick handler lets
/// through (after the masked/stale-IRR check).
static IDLE: AtomicBool = AtomicBool::new(false);
/// How many hlt-wake cycles the idle state has served (kmain's
/// sleep-proof marker).
static IDLE_HLTS: AtomicU64 = AtomicU64::new(0);

/// One timer tick in TSC cycles (TSC-deadline mode): ~10 ms at a
/// 2.5 GHz reference TSC. Only cadence — never correctness — depends
/// on this; the monitor windows carry their own clock. This is the
/// FALLBACK used until the HPET calibration (ADR-0019's platform
/// slice) replaces it with the measured value.
pub const TICK_INTERVAL_TSC: u64 = 25_000_000;

/// The live tick interval: the measured value after calibration, or
/// the [`TICK_INTERVAL_TSC`] fallback. Atomic so the boot-time
/// calibration can store it while everything else keeps reading it —
/// no unsafe to hold it.
static TICK_INTERVAL: AtomicU64 = AtomicU64::new(TICK_INTERVAL_TSC);

/// Store the calibrated tick interval (HPET-measured TSC frequency;
/// refuses a zero — a zero cadence would starve the preemptor).
pub fn set_tick_interval(cycles: u64) {
    if cycles > 0 {
        TICK_INTERVAL.store(cycles, Ordering::SeqCst);
    }
}

/// The live tick interval in TSC cycles.
#[must_use]
pub fn tick_interval() -> u64 {
    TICK_INTERVAL.load(Ordering::SeqCst)
}

/// The one preemptor: slice_ticks = 1 (one tick = one CFS slice
/// charge). Stateless over the real scheduler (`Kernel::sched`), so a
/// plain static — no unsafe to hold it.
static PREEMPTOR: Preemptor = Preemptor::new(1);

/// Ticks observed since the timer was armed.
static TICKS: AtomicU64 = AtomicU64::new(0);
/// Context switches performed by the tick path (park ↔ unpark).
static SWITCHES: AtomicU64 = AtomicU64::new(0);
/// Whether the LAPIC is in TSC-deadline mode (re-arm per tick) — set
/// once by `arm`.
static TSC_DEADLINE: AtomicBool = AtomicBool::new(false);

/// Bring the LAPIC up and arm the first tick. Called once from kmain,
/// after the ring-3 machinery is fully live and before the first
/// preemptible launch. Prints the mode line (the boot log must state
/// which timer mode the machine chose — the two are not equivalent
/// and adopters deserve to know which one they are on).
pub fn arm() {
    let tsc_deadline = lapic::init();
    TSC_DEADLINE.store(tsc_deadline, Ordering::SeqCst);
    if tsc_deadline {
        lapic::arm_deadline(hw::read_tsc() + tick_interval());
        serial::write_str("[ARCH] lapic timer armed: mode=tsc-deadline vector=48\n");
    } else {
        // The fallback line is different ON PURPOSE: the periodic mode
        // is approximate (bus-clock derived), and the boot log must not
        // claim the deterministic mode when it is not active.
        serial::write_str("[ARCH] lapic timer armed: mode=periodic(div16) vector=48\n");
    }
}

/// The timer interrupt: called from the exception dispatch BEFORE any
/// fault handling (a timer frame from CPL3 would otherwise be mistaken
/// for the domain's death). Never returns early without arming the
/// next tick (TSC-deadline mode).
pub fn on_timer_tick(frame: &mut ExceptionFrame) {
    // Acknowledge first, re-arm first: the next deadline is a full
    // interval from now, so even a slow handler cannot livelock — the
    // worst case is prompt back-to-back ticks, bounded by handler cost.
    lapic::eoi();
    if TSC_DEADLINE.load(Ordering::SeqCst) {
        lapic::arm_deadline(hw::read_tsc() + tick_interval());
    }

    // A tick can only interrupt CPL3: the kernel runs IF=0 (SYSCALL
    // clears IF; nothing in CPL0 ever does `sti` outside a documented
    // window). A CPL0 timer frame therefore names one of the four
    // LEGAL window shapes — ADR-0034's classifier — or a kernel bug,
    // which halts loudly. No shape ever switches on the frame: it does
    // not carry the CPL3 tail the switch path would rewrite, and every
    // interrupt gate is on IST6 (`arch::ist_policy`), so the frame
    // never touched the user stack on the way in either.
    if frame.cs & 3 != 3 {
        let (lstar, wend) = crate::arch::syscall_entry::entry_window();
        let in_window = lstar != 0 && wend != 0 && frame.rip >= lstar && frame.rip <= wend;
        let shape = crate::arch::fault_class::classify_cpl0_tick(
            lapic::timer_masked(),
            delivery_open(),
            in_window,
            is_idle(),
        );
        match shape {
            crate::arch::fault_class::Cpl0TickShape::StaleDrop => {
                // The ADR-0023 stale pre-window IRR: acknowledge (the
                // EOI above already ran) and DROP.
                STALE_DROPS.fetch_add(1, Ordering::SeqCst);
            }
            crate::arch::fault_class::Cpl0TickShape::DeliveryKeep => {
                // An ADR-0019 delivery window with the timer
                // deliberately LIVE (ADR-0034): keep the tick, never
                // switch on it — the window's bottom half owns the
                // CPU; the preemption decision waits for the next
                // CPL3 tick.
                DELIVERY_KEEPS.fetch_add(1, Ordering::SeqCst);
                if context::active() {
                    DEFERRED_SWITCHES.fetch_add(1, Ordering::SeqCst);
                }
            }
            crate::arch::fault_class::Cpl0TickShape::EntryWindowKeep => {
                // The syscall-entry seam itself: the tick landed while
                // the stub sat between the `syscall` instruction and
                // its `cli` — on IST6, so nothing touched the user
                // stack on the way in. KEPT: no switch, no
                // user-stack write; the iretq returns to the stub,
                // which proceeds from its first instruction.
                WINDOW_TICKS.fetch_add(1, Ordering::SeqCst);
                if frame.rip == lstar {
                    WINDOW_BEFORE_SWAPGS.fetch_add(1, Ordering::SeqCst);
                } else {
                    WINDOW_AFTER_SWAPGS.fetch_add(1, Ordering::SeqCst);
                }
                if WINDOW_TICKS_PRINTED.load(Ordering::SeqCst) < 4 {
                    WINDOW_TICKS_PRINTED.fetch_add(1, Ordering::SeqCst);
                    let frame_addr = (frame as *const ExceptionFrame) as u64;
                    let ist6_top = crate::arch::exceptions::ist_tops()[5];
                    let on_ist6 = u64::from(frame_addr <= ist6_top && frame_addr > ist6_top - 4096);
                    let mut b1 = [0u8; 18];
                    let mut b2 = [0u8; 18];
                    let mut b3 = [0u8; 18];
                    let mut b4 = [0u8; 18];
                    let mut b5 = [0u8; 18];
                    serial::write_str("[P2-1] tick in the syscall-entry window: rip=lstar+");
                    serial::write_str(strutil::hex(frame.rip - lstar, &mut b1));
                    if frame.rip == lstar {
                        serial::write_str(" (before swapgs)");
                    } else {
                        serial::write_str(" (past swapgs)");
                    }
                    serial::write_str(" frame=");
                    serial::write_str(strutil::hex(frame_addr, &mut b2));
                    serial::write_str(" on_ist6=");
                    serial::write_str(strutil::dec(on_ist6, &mut [0u8; 20]));
                    // The frame is the CPL0 shape (a same-privilege
                    // interrupt: the CPU pushed no rsp/ss tail), so the
                    // privilege story is the frame's own cs — the
                    // STAR's kernel CS, the half-transitioned state —
                    // and the user stack is the one the stub carried
                    // across its last excursion.
                    serial::write_str(" cs=");
                    serial::write_str(strutil::hex(frame.cs, &mut b4));
                    serial::write_str(" rflags=");
                    serial::write_str(strutil::hex(frame.rflags, &mut b5));
                    serial::write_str(" user_rsp=");
                    serial::write_str(strutil::hex(
                        crate::arch::syscall_entry::user_rsp_save(),
                        &mut b3,
                    ));
                    serial::write_str(" — KEPT (no switch, no user-stack write)\n");
                }
            }
            crate::arch::fault_class::Cpl0TickShape::IdleKeep => {
                // ADR-0023 D7: the idle loop's hlt — acknowledge (EOI
                // above), re-arm (above), run the wake pass (sleepers
                // wake inside Kernel::tick), and return to the hlt.
                if let Some(k) = context::kernel_mut() {
                    k.tick(hw::read_tsc());
                }
            }
            crate::arch::fault_class::Cpl0TickShape::KernelBug => {
                // P1-1's forensic line, unchanged: name the frame's
                // full vector, the LAPIC's live state, and the landing
                // RIP before the halt — the evidence line for a shape
                // outside the four legal ones.
                let mut bv = [0u8; 20];
                serial::write_str("[IRQ ] KERNEL BUG: timer tick from CPL0 (vector=");
                serial::write_str(strutil::dec(frame.vector, &mut bv));
                serial::write_str(" isr48=");
                serial::write_str(strutil::hex(
                    u64::from(lapic::isr_bit_set(48)),
                    &mut [0u8; 18],
                ));
                serial::write_str(" irr48=");
                serial::write_str(strutil::hex(
                    u64::from(lapic::irr_bit_set(48)),
                    &mut [0u8; 18],
                ));
                serial::write_str(" lvt=");
                serial::write_str(strutil::hex(
                    u64::from(lapic::lvt_timer_raw()),
                    &mut [0u8; 18],
                ));
                serial::write_str(" rip=");
                serial::write_str(strutil::hex(frame.rip, &mut [0u8; 18]));
                serial::write_str(") — halting\n");
                hw::halt_forever();
            }
        }
        return;
    }

    TICKS.fetch_add(1, Ordering::SeqCst);

    // The monitor's windows close on tick — this is the exact line
    // that makes "quarantine one domain while others continue" real:
    // even a domain that never calls a syscall again cannot freeze the
    // window clock. Then the preemptor's decision, against the ONE
    // scheduler (`Kernel::sched`).
    let decision = {
        let Some(k) = context::kernel_mut() else {
            // No live kernel (host-test shape) — nothing to drive.
            return;
        };
        k.tick(hw::read_tsc());
        match context::active_domain() {
            Some(current) => PREEMPTOR.on_tick(&mut k.sched, current),
            // No active run (kmain between take and launch — the timer
            // was armed but nothing is on the CPU): nothing to preempt.
            None => return,
        }
    };

    match decision {
        TickDecision::Keep(_) => {} // the interrupt simply returns
        TickDecision::Switch(next) => {
            let current = match context::active_domain() {
                Some(id) => id,
                None => return, // raced an exit (single CPU: unreachable)
            };
            // ADR-0028's tick guard: a run that has already written
            // its exit (SYS_EXIT's arm sets it, then ticks the window
            // clock, then resumes the kernel) must NEVER be parked and
            // re-entered — the exit would be lost mid-arm and the run
            // stranded parked-not-runnable while its user RIP walked
            // on past its own exit syscall (the bench round's exit
            // storm found it live). Let it finish dying.
            if let Some(exit) = context::active_exit() {
                if !matches!(exit, crate::sched::context::ExitKind::Running) {
                    return; // Keep semantics: the arm completes the exit
                }
            }
            // Park the interrupted run from the frame, then install the
            // next one INTO the frame — the rewrite is the context
            // switch; CR3 + USER_RUN complete it.
            let (run, ctx) = context::park_from_frame(frame);
            context::stash_parked(run, ctx);
            match context::take_parked(next) {
                Some((next_run, next_ctx)) => {
                    context::unpark_into_frame(frame, &next_ctx);
                    // CR3 first (the kernel half is shared, so kernel
                    // code keeps running under either table), then the
                    // run state — from here on, USER_RUN is the domain
                    // the frame will iretq into.
                    next_run.tables.activate();
                    context::begin(next_run);
                    SWITCHES.fetch_add(1, Ordering::SeqCst);
                    let _ = current; // diagnostics only; see counters
                }
                None => {
                    // Registered in the scheduler but not parked: a
                    // bookkeeping bug (a kernel-resident domain leaked
                    // into the runnable set). Loud, never paper over.
                    let mut b = [0u8; 20];
                    serial::write_str("[SCHD] KERNEL BUG: preemptor picked unparked domain ");
                    serial::write_str(strutil::dec(next as u64, &mut b));
                    serial::write_str(" — halting\n");
                    hw::halt_forever();
                }
            }
        }
    }
}

/// Ticks observed since `arm` (kmain's summary line).
#[must_use]
pub fn ticks() -> u64 {
    TICKS.load(Ordering::SeqCst)
}

/// Context switches performed by the tick path.
#[must_use]
pub fn switches() -> u64 {
    SWITCHES.load(Ordering::SeqCst)
}

/// A domain exited (SYS_EXIT or a fault): unregister it and name the
/// next runnable domain, if any (kmain's handover path).
pub fn on_exit(sched: &mut aegis_os::sched::Scheduler, exited: u32) -> Option<u32> {
    PREEMPTOR.on_exit(sched, exited)
}

/// Is the kernel in the guarded idle state right now? (The tick
/// handler's CPL0 carve-out asks.)
#[must_use]
pub fn is_idle() -> bool {
    IDLE.load(Ordering::SeqCst)
}

/// How many hlt-wake cycles the idle state served.
#[must_use]
pub fn idle_hlts() -> u64 {
    IDLE_HLTS.load(Ordering::SeqCst)
}

/// ADR-0023 D7: the guarded quiescent state — flag, sti, hlt, cli,
/// unflag. The tick that wakes the hlt runs the handler's idle
/// branch (acknowledge, re-arm, `Kernel::tick` — sleeper wakes land
/// there) and returns here; the caller then re-picks.
pub fn idle_hlt() {
    IDLE.store(true, Ordering::SeqCst);
    hw::sti();
    hw::hlt_once();
    hw::cli();
    IDLE.store(false, Ordering::SeqCst);
    IDLE_HLTS.fetch_add(1, Ordering::SeqCst);
}

/// ADR-0023 D3: the yield decision against the one scheduler (the
/// syscall path's entry into the host-tested `Preemptor::on_yield`).
pub fn yield_decision(sched: &mut aegis_os::sched::Scheduler, current: u32) -> Option<u32> {
    PREEMPTOR.on_yield(sched, current)
}

// ── P2-1 / ADR-0034: the CPL0 tick shapes' counters, the delivery
// windows' live-timer discipline, the fast cadence, and the seam's
// boot-time selftest. The old `pause_ticks`/`resume_ticks` pair is
// GONE — the timer never stops for a window again. ──────────────────

/// Ticks kept inside the syscall entry window (the seam's headline
/// number).
static WINDOW_TICKS: AtomicU64 = AtomicU64::new(0);
/// Entry-window ticks split by landing rip: at LSTAR exactly (before
/// the stub's `swapgs` — nothing has executed yet) or past it.
static WINDOW_BEFORE_SWAPGS: AtomicU64 = AtomicU64::new(0);
static WINDOW_AFTER_SWAPGS: AtomicU64 = AtomicU64::new(0);
/// How many entry-window tick lines were printed (the proof prints the
/// first few; the counter keeps counting past the print budget).
static WINDOW_TICKS_PRINTED: AtomicU64 = AtomicU64::new(0);
/// Ticks kept inside an ADR-0019 delivery window.
static DELIVERY_KEEPS: AtomicU64 = AtomicU64::new(0);
/// Delivery-window ticks kept while a user run was active — a switch
/// candidate existed and the decision waited for the next CPL3 tick
/// (CPL0 frames never switch, by design).
static DEFERRED_SWITCHES: AtomicU64 = AtomicU64::new(0);
/// Stale pre-window IRR expiries dropped (the masked-timer shape).
static STALE_DROPS: AtomicU64 = AtomicU64::new(0);
/// The delivery-window flag: open = an ADR-0019 window is live and the
/// timer stays UNMASKED through it (ADR-0034: ticks inside are KEPT).
static DELIVERY_OPEN: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// ADR-0034: open an ADR-0019 delivery window with the timer LIVE.
/// Ticks inside are `DeliveryKeep`s — kept, never switched on (the
/// frame says CPL0; the window's bottom half owns the CPU). Replaces
/// the old pause-first discipline: pause first, window second.
pub fn open_delivery() {
    DELIVERY_OPEN.store(true, Ordering::SeqCst);
}

/// Close the delivery window: the flag drops, the timer never stopped.
pub fn close_delivery() {
    DELIVERY_OPEN.store(false, Ordering::SeqCst);
}

/// Is a delivery window open right now? (the classifier's input; also
/// the selftest's "clear outside a window" check).
#[must_use]
pub fn delivery_open() -> bool {
    DELIVERY_OPEN.load(Ordering::SeqCst)
}

/// Ticks kept inside the syscall entry window since `arm`.
#[must_use]
pub fn window_ticks() -> u64 {
    WINDOW_TICKS.load(Ordering::SeqCst)
}

/// Ticks kept inside delivery windows since `arm` — the honest
/// measure of a delivery window's tick traffic (the `ticks()` counter
/// advances only on CPL3-origin ticks, which by definition cannot land
/// while the kernel spins inside its own window).
#[must_use]
pub fn delivery_keeps() -> u64 {
    DELIVERY_KEEPS.load(Ordering::SeqCst)
}

/// Entry-window ticks that landed at LSTAR exactly (before swapgs).
#[must_use]
pub fn window_before_swapgs() -> u64 {
    WINDOW_BEFORE_SWAPGS.load(Ordering::SeqCst)
}

/// Entry-window ticks that landed past LSTAR (after swapgs began).
#[must_use]
pub fn window_after_swapgs() -> u64 {
    WINDOW_AFTER_SWAPGS.load(Ordering::SeqCst)
}

/// Delivery-window ticks kept with a switch candidate active.
#[must_use]
pub fn deferred_switches() -> u64 {
    DEFERRED_SWITCHES.load(Ordering::SeqCst)
}

/// Stale pre-window IRR expiries dropped since `arm`.
#[must_use]
pub fn stale_drops() -> u64 {
    STALE_DROPS.load(Ordering::SeqCst)
}

/// Is the machine on the TSC-deadline timer mode? (the storm's line
/// prints the cadence honestly for whichever mode is live).
#[must_use]
pub fn tsc_deadline_mode() -> bool {
    TSC_DEADLINE.load(Ordering::SeqCst)
}

/// P2-1: the storm's fast cadence — 1/`divisor` of the normal
/// interval, programmed into whichever timer mode the machine chose.
/// The kernel clock divisor (the CFS tick budget) is untouched: only
/// the timer's cadence changes, restored by `restore_cadence` right
/// after the storm.
pub fn set_fast_cadence(divisor: u64) {
    if TSC_DEADLINE.load(Ordering::SeqCst) {
        lapic::arm_deadline(hw::read_tsc() + tick_interval() / divisor);
    } else {
        lapic::set_periodic_count(lapic::periodic_count_for(divisor));
    }
}

/// Restore the normal cadence after the storm (the full-interval
/// re-arm the old resume discipline had; in periodic mode the count
/// reload restarts the normal period).
pub fn restore_cadence() {
    if TSC_DEADLINE.load(Ordering::SeqCst) {
        lapic::arm_deadline(hw::read_tsc() + tick_interval());
    } else {
        lapic::reload_periodic();
    }
}

/// P2-1: the boot-time selftest of the seam's invariants — the
/// classifier's shape table, the live entry window, the IST6 policy
/// table, the delivery flag, the live timer. Returns the failure
/// count (0 = every invariant holds on THIS machine); each failure
/// prints its own line.
pub fn window_keep_selftest() -> usize {
    use crate::arch::fault_class::{classify_cpl0_tick, Cpl0TickShape};
    use Cpl0TickShape::*;
    let mut failed = 0usize;
    macro_rules! p21_fail {
        ($name:expr) => {{
            crate::serial::write_str("[P2-1] selftest FAIL: ");
            crate::serial::write_str($name);
            crate::serial::write_str("\n");
            failed += 1;
        }};
    }
    // 1-5: the classifier's shape table.
    if classify_cpl0_tick(true, false, false, false) != StaleDrop {
        p21_fail!("a masked timer must classify as the stale drop");
    }
    if classify_cpl0_tick(false, true, false, false) != DeliveryKeep {
        p21_fail!("an open delivery window must classify as the delivery keep");
    }
    if classify_cpl0_tick(false, false, true, false) != EntryWindowKeep {
        p21_fail!("a rip inside the captured window must classify as the entry-window keep");
    }
    if classify_cpl0_tick(false, false, false, true) != IdleKeep {
        p21_fail!("the guarded idle hlt must classify as the idle keep");
    }
    if classify_cpl0_tick(false, false, false, false) != KernelBug {
        p21_fail!("a CPL0 tick with nothing suspended must classify as the kernel bug");
    }
    // 6-7: precedence — the masked timer outranks every window, the
    // delivery window outranks the entry window.
    if classify_cpl0_tick(true, true, true, true) != StaleDrop {
        p21_fail!("the masked timer must outrank every window");
    }
    if classify_cpl0_tick(false, true, true, false) != DeliveryKeep {
        p21_fail!("the delivery window must outrank the entry window");
    }
    // 8: the live entry window is captured and sane (LSTAR from the
    // MSR, the end from the stub's own lea).
    let (lstar, wend) = crate::arch::syscall_entry::entry_window();
    if lstar == 0 || wend == 0 || wend <= lstar {
        p21_fail!("the entry window is not captured (lstar/sanitize_end)");
    }
    // 9: the delivery flag is clear outside a window.
    if delivery_open() {
        p21_fail!("the delivery flag is set with no window open");
    }
    // 10: the IST6 policy table — every interrupt vector switches to
    // the IST6 stack; no exception vector does.
    let mut ist_ok = true;
    for v in [32u8, 48, 64, 96, 112, 255] {
        if !crate::arch::ist_policy::on_ist6(v) {
            ist_ok = false;
        }
    }
    for v in [0u8, 1, 8, 12, 14, 18, 31, 113, 254] {
        if crate::arch::ist_policy::on_ist6(v) {
            ist_ok = false;
        }
    }
    if !ist_ok {
        p21_fail!("the IST6 policy table is wrong for the interrupt range");
    }
    // 11: the timer is live and unmasked right now.
    if lapic::timer_masked() {
        p21_fail!("the timer is masked — the seam's ticks cannot arrive");
    }
    failed
}
