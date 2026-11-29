//! The single IST policy table (ADR-0034): which exception vectors
//! switch to an IST stack, as code with a host test — not convention.
//!
//! The syscall-entry tick seam rests on one property: **every
//! interrupt vector** (32..=112 — the legacy 8259 pair, the LAPIC
//! timer, and the broker-owned device range — plus 255, the spurious
//! vector) takes IST6. A tick whose frame says CPL0 — the shape that
//! arrives while the SYSCALL entry stub sits between the `syscall`
//! instruction and its `cli` (ADR-0010's hunt found it live at
//! `rip = syscall_entry + 2`) — therefore never pushes its frame onto
//! the user stack (the not-yet-switched RSP that ADR-0030 caught
//! SMAP-faulting). The exceptions keep their own IST slots; everything
//! else keeps the current stack.
//!
//! SAFETY POLICY: pure table, host-tested. `stubs` consults it when
//! building the IDT gates — the allowlisted module stays the one place
//! this table reaches hardware.

/// IST6: the interrupt family's stack (ADR-0030's fix — every
/// interrupt gets an unconditional kernel-stack switch, so none of
/// them can push a frame onto the user stack through the entry
/// window's not-yet-switched RSP).
pub const IST6: u8 = 6;

/// Which IST stack (1..=7) does `vector`'s gate switch to? 0 keeps the
/// current stack. Single source of truth for the IDT gate build.
#[must_use]
pub const fn ist_for(vector: u8) -> u8 {
    match vector {
        8 => 1,  // #DF: the current stack may be the thing that is broken
        2 => 2,  // #NMI: can interrupt any context, including other ISTs
        18 => 3, // #MC: most severe, its own stack
        12 => 4, // #SS: a stack fault cannot trust that stack
        14 => 5, // #PF: own stack since PR-1.4 (was: none)
        // ADR-0031 section B: #DB gets its own stack (IST7). A user-set
        // TF that survives the SYSCALL transition traps inside the entry
        // stub — possibly after the stub switched RSP to the kernel
        // stack but before its frame is complete, where a same-stack
        // push would clobber the half-built frame.
        1 => 7,
        // ADR-0030's third shape, SOLVED: an interrupt delivered at CPL0
        // keeps the CURRENT stack — and in the syscall-entry window that
        // is the USER stack. IST6 gives every interrupt an unconditional
        // kernel-stack switch; the `cli` at exception_common's head
        // makes IST6 single-threaded.
        32..=112 | 255 => 6,
        _ => 0,
    }
}

/// True when `vector`'s gate is on the IST6 interrupt stack — the
/// property the tick-seam proof restates per kept tick.
#[must_use]
pub const fn on_ist6(vector: u8) -> bool {
    ist_for(vector) == IST6
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_interrupt_vector_is_on_ist6() {
        for v in [32u8, 33, 47, 48, 49, 64, 96, 111, 112, 255] {
            assert_eq!(ist_for(v), IST6, "vector {v} must be IST6");
            assert!(on_ist6(v));
        }
    }

    #[test]
    fn exceptions_keep_their_own_slots_and_plain_vectors_none() {
        assert_eq!(ist_for(8), 1); // #DF
        assert_eq!(ist_for(2), 2); // #NMI
        assert_eq!(ist_for(18), 3); // #MC
        assert_eq!(ist_for(12), 4); // #SS
        assert_eq!(ist_for(14), 5); // #PF
        assert_eq!(ist_for(1), 7); // #DB
                                   // Not interrupts, not IST exceptions: no switch.
        for v in [0u8, 3, 4, 13, 16, 17, 20, 31, 113, 254] {
            assert_eq!(ist_for(v), 0, "vector {v} must keep the current stack");
            assert!(!on_ist6(v));
        }
    }
}
