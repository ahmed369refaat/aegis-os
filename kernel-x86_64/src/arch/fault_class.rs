//! Pure fault classification for the exception dispatch (F4).
//!
//! The stack-guard selftest used to be recognized by comparing
//! `GUARD_VA == cr2` with no armed flag — and GUARD_VA's initial value
//! is 0, so a kernel NULL dereference (cr2 = 0) would print the
//! selftest's success marker and power off, hiding a real bug. The
//! classification lives here, pure and host-tested, so the dispatch
//! just asks this module.

/// True when a #PF is the armed stack-guard selftest (the terminal
/// write through a guard page). Anything else — including a NULL
/// dereference while unarmed — is not ours.
pub fn guard_selftest_hit(armed: bool, guard_va: u64, vector: u8, cr2: u64) -> bool {
    armed && vector == 14 && cr2 == guard_va
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unarmed_null_dereference_is_not_the_guard_selftest() {
        // GUARD_VA's unarmed value is 0; a NULL deref at cr2=0 used to
        // match it and print the success marker. It must not.
        assert!(!guard_selftest_hit(false, 0, 14, 0));
        // Even armed, only a #PF at exactly the armed VA matches.
        assert!(guard_selftest_hit(true, 0xdead_0000, 14, 0xdead_0000));
        assert!(!guard_selftest_hit(true, 0xdead_0000, 14, 0xdead_0004));
        assert!(!guard_selftest_hit(true, 0xdead_0000, 13, 0xdead_0000));
    }
}

/// N1 (ADR-0007 §1): who owns a fault that arrives while a user run is
/// active. Only CPL3 frames are the user's death; a CPL0 fault is a
/// kernel bug — inside the user-copy routine it is a validated-span
/// violation, anywhere else a plain kernel bug. Either way it must be
/// loud, never billed to the user, never silently resumed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultOwner {
    /// CPL3 frame: the domain's own fault — its death, kernel resumes.
    User,
    /// CPL0 fault inside the armed user-copy routine: the copy escaped
    /// the validated span (impossible by construction; loud if not).
    KernelBugUserCopy,
    /// CPL0 fault before the run's first syscall: the documented
    /// entry-relay limitation of this QEMU build
    /// (docs/arch/syscall-entry.md) — record + resume, kmain reports
    /// the run as blocked. Pre-syscall only: once the domain has
    /// served a syscall, launch-relay can no longer be the cause.
    LaunchRelayLimitation,
    /// Any other CPL0 fault while a run is active: a kernel bug.
    KernelBug,
}

/// Pure classification from the fault frame's privilege, the armed
/// copy flag, and whether the run has served a syscall yet
/// (host-tested).
pub fn fault_owner(cs_rpl: u8, in_user_copy: bool, syscall_served: bool) -> FaultOwner {
    if cs_rpl == 3 {
        return FaultOwner::User;
    }
    if in_user_copy {
        return FaultOwner::KernelBugUserCopy;
    }
    if !syscall_served {
        return FaultOwner::LaunchRelayLimitation;
    }
    FaultOwner::KernelBug
}

#[cfg(test)]
mod n1_tests {
    use super::*;

    #[test]
    fn only_cpl3_faults_belong_to_the_user() {
        assert_eq!(fault_owner(3, false, true), FaultOwner::User);
        assert_eq!(fault_owner(3, true, false), FaultOwner::User);
        // CPL0 while a run that already served syscalls is active is a
        // kernel bug — the PR-1.4 code billed it to the user and
        // resumed, hiding exactly the N1 over-read crash.
        assert_eq!(fault_owner(0, false, true), FaultOwner::KernelBug);
        assert_eq!(fault_owner(0, true, false), FaultOwner::KernelBugUserCopy);
        // CPL0 before the first syscall: the documented launch-relay
        // limitation (environment), resumed honestly.
        assert_eq!(
            fault_owner(0, false, false),
            FaultOwner::LaunchRelayLimitation
        );
    }
}

/// ADR-0031 section B: classification of a #DB (vector 1) trap.
///
/// The trap is reported with the frame of the instruction that was
/// ABOUT to execute when the trap fired (a trap, not a fault: the
/// trapped instruction already completed). Three sources are possible:
/// a user-set TF that survived the SYSCALL transition (kernel context,
/// inside the entry window), a ring-3 single-step (the domain's own
/// death — never a kernel halt), or a genuine kernel debug event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DebugTrap {
    /// CPL0, rip inside [lstar, sanitize_end]: a user-set TF that
    /// survived the transition and trapped inside the entry stub.
    /// The handler clears TF in the saved frame and resumes.
    EntryWindow,
    /// CPL3 frame: the domain single-stepped itself — the ordinary
    /// user-fault route (the domain dies, the kernel lives).
    User,
    /// CPL0 outside the window, or the window not yet captured
    /// (fails closed): the existing forensics dump.
    KernelBug,
}

/// Classify a #DB by its frame. `lstar` is the SYSCALL entry RIP (the
/// window's start — the trap-on-SYSCALL case reports rip == lstar in
/// kernel context); `sanitize_end` is the stub's runtime-captured
/// address of the instruction after the RFLAGS sanitize (the window's
/// end — once past it the stub has cleared TF itself, so any later
/// kernel-context trap is not ours). A zero `sanitize_end` means the
/// window was never captured (no syscall ran yet): fail CLOSED —
/// never resume an unknown debug event.
pub fn classify_debug(cs: u64, rip: u64, lstar: u64, sanitize_end: u64) -> DebugTrap {
    // The RPL bits name the privilege the trap fired under.
    if cs & 0x3 == 3 {
        return DebugTrap::User;
    }
    if lstar != 0 && sanitize_end != 0 && rip >= lstar && rip <= sanitize_end {
        return DebugTrap::EntryWindow;
    }
    DebugTrap::KernelBug
}

#[cfg(test)]
mod adr0031_db_tests {
    use super::*;

    const LSTAR: u64 = 0xFFFF_FFFF_8000_1000;
    const WEND: u64 = LSTAR + 0x40;

    #[test]
    fn ring3_single_step_is_the_users_own_death() {
        assert_eq!(classify_debug(0x2b, 0x400000, LSTAR, WEND), DebugTrap::User);
        // Even INSIDE the window's address range, a ring-3 frame is a
        // ring-3 trap — the privilege bits decide, the rip cannot.
        assert_eq!(classify_debug(0x2b, LSTAR, LSTAR, WEND), DebugTrap::User);
        assert_eq!(
            classify_debug(0x33, LSTAR + 8, LSTAR, WEND),
            DebugTrap::User
        );
    }

    #[test]
    fn kernel_context_inside_the_window_is_the_entry_resume() {
        // The trap-on-SYSCALL case: rip == lstar exactly.
        assert_eq!(
            classify_debug(0x30, LSTAR, LSTAR, WEND),
            DebugTrap::EntryWindow
        );
        // After the stub's first instruction.
        assert_eq!(
            classify_debug(0x30, LSTAR + 2, LSTAR, WEND),
            DebugTrap::EntryWindow
        );
        // The last in-window rip (the instruction after the sanitize).
        assert_eq!(
            classify_debug(0x30, WEND, LSTAR, WEND),
            DebugTrap::EntryWindow
        );
    }

    #[test]
    fn kernel_context_outside_the_window_is_a_kernel_bug() {
        assert_eq!(
            classify_debug(0x30, LSTAR + 0x41, LSTAR, WEND),
            DebugTrap::KernelBug
        );
        // Before the stub (impossible — LSTAR is the entry — but the
        // classifier must not accept it).
        assert_eq!(
            classify_debug(0x30, LSTAR - 8, LSTAR, WEND),
            DebugTrap::KernelBug
        );
    }

    #[test]
    fn an_uncaptured_window_fails_closed() {
        // sanitize_end == 0 (no syscall ever ran): never resume.
        assert_eq!(classify_debug(0x30, LSTAR, LSTAR, 0), DebugTrap::KernelBug);
        // lstar == 0 (MSR not armed): never resume.
        assert_eq!(classify_debug(0x30, 0x1000, 0, WEND), DebugTrap::KernelBug);
    }
}

/// ADR-0034: the shape of a timer tick whose frame says CPL0. The
/// kernel runs IF=0 by construction (SYSCALL clears IF; nothing in
/// CPL0 ever does `sti` outside a documented window), so a CPL0 timer
/// frame means the tick arrived in one of the few windows where that
/// invariant is deliberately suspended. Exactly four shapes are legal;
/// anything else is a kernel bug and must halt loudly — never billed
/// to the user, never switched on (the frame does not carry the CPL3
/// tail the switch path would rewrite).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cpl0TickShape {
    /// The timer LVT is masked: the pending expiry is a stale IRR from
    /// before the mask (ADR-0023) — acknowledge (the EOI already ran)
    /// and DROP. No switch may ever happen on it.
    StaleDrop,
    /// Inside an ADR-0019 delivery window, whose timer is deliberately
    /// LIVE (ADR-0034): KEPT — no switch, no user-stack write. The
    /// device IRQ's bottom half owns the window; the preemption
    /// decision waits for the next CPL3 tick.
    DeliveryKeep,
    /// `rip` inside the syscall entry stub's captured window
    /// ([LSTAR, the post-sanitize instruction]): KEPT on IST6 — no
    /// switch, no user-stack write. Nothing in the stub has executed
    /// yet, so there is no half-updated user state to corrupt; the
    /// `iretq` returns to the stub, which proceeds.
    EntryWindowKeep,
    /// The guarded idle loop's `hlt` (ADR-0023 D7): KEPT — the wake
    /// pass runs (sleepers wake inside `Kernel::tick`) and the hlt
    /// resumes.
    IdleKeep,
    /// None of the above: the loud halt (the frame's full forensics
    /// print happens before it, at the call site).
    KernelBug,
}

/// Pure classification from the live machine's four window facts
/// (host-tested). The rip/LSTAR pairing is the caller's — the window
/// bounds come from `syscall_entry::entry_window()`.
#[must_use]
pub fn classify_cpl0_tick(
    timer_masked: bool,
    delivery_open: bool,
    in_entry_window: bool,
    idle: bool,
) -> Cpl0TickShape {
    use Cpl0TickShape::*;
    // Precedence: a masked timer's IRR is stale no matter what else is
    // true (every window contract predates the unmask discipline); a
    // delivery window is the broadest deliberate window; the entry
    // window and the idle hlt are mutually exclusive in practice (the
    // idle loop's rip is never inside the stub).
    if timer_masked {
        StaleDrop
    } else if delivery_open {
        DeliveryKeep
    } else if in_entry_window {
        EntryWindowKeep
    } else if idle {
        IdleKeep
    } else {
        KernelBug
    }
}

#[cfg(test)]
mod adr0034_tick_tests {
    use super::*;
    use Cpl0TickShape::*;

    #[test]
    fn the_four_legal_shapes_classify_by_their_window_fact() {
        assert_eq!(classify_cpl0_tick(true, false, false, false), StaleDrop);
        assert_eq!(classify_cpl0_tick(false, true, false, false), DeliveryKeep);
        assert_eq!(
            classify_cpl0_tick(false, false, true, false),
            EntryWindowKeep
        );
        assert_eq!(classify_cpl0_tick(false, false, false, true), IdleKeep);
        // Nothing suspended: the loud halt.
        assert_eq!(classify_cpl0_tick(false, false, false, false), KernelBug);
    }

    #[test]
    fn precedence_masked_beats_everything_delivery_beats_the_entry_window() {
        assert_eq!(classify_cpl0_tick(true, true, true, true), StaleDrop);
        assert_eq!(classify_cpl0_tick(false, true, true, true), DeliveryKeep);
        // The idle flag under an open delivery window still names the
        // delivery keep (the window is the broader, deliberate state).
        assert_eq!(classify_cpl0_tick(false, true, false, true), DeliveryKeep);
        // The entry window outranks plain idle.
        assert_eq!(
            classify_cpl0_tick(false, false, true, true),
            EntryWindowKeep
        );
    }
}
