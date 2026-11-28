//! The AArch64 second boot (P1-4, complete): a REAL kernel
//! bring-up on `qemu-system-aarch64 -M virt,virtualization=on` — not
//! a smoke stub. Five proofs, in order, each printed as a marker the
//! gate greps:
//!
//!  1. **EL2 → EL1**: the virt board's loader hands us EL2 when
//!     `virtualization=on`; the boot stub reads CurrentEL and drops
//!     to EL1 through SPSR_EL2/ELR_EL2 + `eret` (EL1h, DAIF masked).
//!  2. **The MMU on**: the top of the 48-bit VA walk (T0SZ=16,
//!     4-KiB granule) built by RUST code in .bss: an L0 table whose
//!     single entry [0] covers [0, 512 GiB), and an L1 table of 1-GiB
//!     blocks — L1[0] maps the low GiB (the MMIO hole, the UART's
//!     home) DEVICE nGnRE, L1[1] maps [0x40000000, 0x80000000) (all
//!     the RAM `-m 1G` gives) normal write-back, identity. TTBR0_EL1
//!     + TCR_EL1 + MAIR_EL1 from Rust `asm!`, then SCTLR_EL1.M. The
//!     first cut said T0SZ=25 — but a 39-bit VA walk STARTS at L1,
//!     so TTBR0's L0 table was never consulted: every fetch took a
//!     level-1 translation fault with the tables provably correct in
//!     RAM (QEMU's monitor dumped them), and the trace's IFSC=0x05
//!     named the level. T0SZ=16 is the layout the two-table code
//!     actually describes.
//!  3. **Everything through translation**: the instruction stream,
//!     the stack, and the UART all work after MMU-on — the data path
//!     (.data probe round-trip) and the device path (the markers
//!     themselves, written through the nGnRE block).
//!  4. **The SVC round trip**: `svc #0x42` from EL1 → the sync
//!     vector (current-EL-with-SPx slot, 0x200) → the Rust handler
//!     reads ESR_EL1, verifies EC=0x15 and the immediate 0x42,
//!     prints, `eret` back — control flow through the vector table.
//!  5. **The demand map — VA≠PA, the real proof**: a store to
//!     0x8F001234 (L1 index 2 — VA>>30, the first cut mis-derived
//!     the index as the top byte and the fault never fired where the
//!     code looked) data-aborts (EC=0x25); the handler reads
//!     FAR_EL1, installs L1[2] = the 1-GiB block based at PA
//!     0x40000000 — a 1-GiB VA→PA shift, so the VA and the PA it
//!     lands on are DIFFERENT addresses — invalidates the TLB for
//!     the VA, and `eret` RETRIES the store, which now lands at PA
//!     0x4F001234. Reading the SAME physical word back through the
//!     identity map (VA 0x4F001234, inside L1[1]) must return what
//!     the store wrote: a genuine translation round trip, not an
//!     identity tautology.
//!
//! Exit: semihosting SYS_EXIT (ADP_Stopped_ApplicationExit → QEMU
//! exits 0); the gate REQUIRES the exit — a hang fails.
//!
//! Build path (the sandbox has NO aarch64 binutils, and needs none):
//! rustc's bundled LLVM assembles both the stub and the sysreg
//! `asm!` (`--target aarch64-unknown-none-softfloat`, `--emit=obj`),
//! `rust-lld` links. Markers are Rust `&[u8]` slices — the length is
//! `len()`, by construction, not a hand-counted constant (the smoke's
//! off-by-two lesson, designed out).
//!
//! Invariants: no std, no core `fmt`, no allocation, no panics
//! reachable (fixed indices, raw volatile pointers); every fault
//! path prints a loud marker and parks instead of looping silently.
#![no_std]

use core::arch::{asm, global_asm};
use core::ptr::{read_volatile, write_volatile};

// ── the boot stub + the vector table (AArch64 asm) ──────────────────

global_asm!(
    r#"
    .section .text.boot, "ax"
    .globl _start
_start:
    /* The entry EL, preserved in x19 across the drop (x19 survives
     * eret — nothing in the exception return touches it). */
    mrs x19, CurrentEL
    lsr x19, x19, #2
    cmp x19, #2
    b.ne 4f
    /* EL2 → EL1. The first cut ASSUMED HCR_EL2's reset was benign and
     * wrote only SPSR_EL2/ELR_EL2 — and the eret took Illegal
     * Execution State on the spot: QEMU's cortex-a57 reset leaves
     * HCR_EL2.RW = 0 (EL1 is AArch32), which makes SPSR_EL2.M = EL1h
     * an illegal PSTATE combination. The exception routed to the EL2
     * vector slot at 0x200, the empty boot ROM there decoded as udf,
     * and the machine spun in an exception/udf loop at EL2 — the
     * trace (`-d in_asm,int`) pinned it in one look: "from EL2 to
     * EL2, ESR EC=0x0E, ELR=eret's target". RW=1 (EL1 is AArch64)
     * is the canonical drop's first write; the boot now makes it
     * explicit instead of trusting a reset value. */
    mov x0, #(1 << 31)
    msr hcr_el2, x0
    isb
    /* SPSR_EL2 = EL1h (0b0101) | DAIF masked (0x3C0); ELR_EL2 =
     * el1_start; eret. */
    mov x0, #0x3c5
    msr spsr_el2, x0
    adr x0, el1_start
    msr elr_el2, x0
    eret
4:  /* EL1 direct (the smoke's shape) — fall through. */

    .globl el1_start
el1_start:
    ldr x0, =__stack_top
    mov sp, x0
    /* Zero .bss — QEMU's ELF loader zeroes the memsz tail, but the
     * tables are built here anyway; the belt does not trust the
     * suspenders. */
    ldr x0, =__bss_start
    ldr x1, =__bss_end
1:  cmp x0, x1
    b.hs 2f
    stp xzr, xzr, [x0], #16
    b 1b
2:  adr x0, vectors
    msr vbar_el1, x0
    isb
    mov x0, x19                /* the entry EL, for the boot marker */
    bl kmain
3:  wfe                        /* kmain never returns */
    b 3b
"#,
);

global_asm!(
    r#"
    /* VBAR_EL1's table: 4 regions × 4 handlers, each slot 0x80 B,
     * the whole table 2 KiB-aligned. All four SYNC slots route to one
     * handler (we run EL1/SP_EL1, so live traffic lands in the
     * current-EL-with-SPx slot at 0x200; the other sync slots are
     * wired for honesty, not dead code). IRQ/FIQ/SError park loudly —
     * nothing in this boot arms an interrupt source. */
    .balign 0x800
    .globl vectors
vectors:
    b vector_sync
    .rept 31
    nop
    .endr
    b vector_unexpected
    .rept 31
    nop
    .endr
    b vector_unexpected
    .rept 31
    nop
    .endr
    b vector_unexpected
    .rept 31
    nop
    .endr
    b vector_sync
    .rept 31
    nop
    .endr
    b vector_unexpected
    .rept 31
    nop
    .endr
    b vector_unexpected
    .rept 31
    nop
    .endr
    b vector_unexpected
    .rept 31
    nop
    .endr
    b vector_sync
    .rept 31
    nop
    .endr
    b vector_unexpected
    .rept 31
    nop
    .endr
    b vector_unexpected
    .rept 31
    nop
    .endr
    b vector_unexpected
    .rept 31
    nop
    .endr
    b vector_sync
    .rept 31
    nop
    .endr
    b vector_unexpected
    .rept 31
    nop
    .endr
    b vector_unexpected
    .rept 31
    nop
    .endr
    b vector_unexpected
    .rept 31
    nop
    .endr

    /* The sync entry: the exception arrives on the CURRENT sp (EL1 +
     * SP_EL1 → no stack switch), so push below it. Save x0-x30, call
     * the Rust handler, restore, eret — the handler's contract: for
     * the fault it fixes, RETURN (eret retries the faulting
     * instruction); for anything else, park and never come back. */
    .balign 16
vector_sync:
    sub sp, sp, #256
    stp x0, x1, [sp, #0]
    stp x2, x3, [sp, #16]
    stp x4, x5, [sp, #32]
    stp x6, x7, [sp, #48]
    stp x8, x9, [sp, #64]
    stp x10, x11, [sp, #80]
    stp x12, x13, [sp, #96]
    stp x14, x15, [sp, #112]
    stp x16, x17, [sp, #128]
    stp x18, x19, [sp, #144]
    stp x20, x21, [sp, #160]
    stp x22, x23, [sp, #176]
    stp x24, x25, [sp, #192]
    stp x26, x27, [sp, #208]
    stp x28, x29, [sp, #224]
    str x30, [sp, #240]
    bl sync_handler
    ldp x0, x1, [sp, #0]
    ldp x2, x3, [sp, #16]
    ldp x4, x5, [sp, #32]
    ldp x6, x7, [sp, #48]
    ldp x8, x9, [sp, #64]
    ldp x10, x11, [sp, #80]
    ldp x12, x13, [sp, #96]
    ldp x14, x15, [sp, #112]
    ldp x16, x17, [sp, #128]
    ldp x18, x19, [sp, #144]
    ldp x20, x21, [sp, #160]
    ldp x22, x23, [sp, #176]
    ldp x24, x25, [sp, #192]
    ldp x26, x27, [sp, #208]
    ldp x28, x29, [sp, #224]
    ldr x30, [sp, #240]
    add sp, sp, #256
    eret

vector_unexpected:
    bl unexpected_handler
1:  wfe
    b 1b
"#,
);

// ── the UART (PL011) ────────────────────────────────────────────────

const UART: *mut u8 = 0x0900_0000 as *mut u8;
/// FR at +0x18; bit 5 = TXFF (transmit FIFO full).
const UART_FR: *mut u32 = 0x0900_0018 as *mut u32;

fn uart_write(s: &[u8]) {
    for &b in s {
        // SAFETY: the PL011's FR/DR registers at their fixed virt
        // board addresses; the mapping covers them from boot (the
        // device block) — see the module doc's proof 3.
        unsafe {
            while read_volatile(UART_FR) & (1 << 5) != 0 {}
            write_volatile(UART, b);
        }
    }
}

fn line(parts: &[&[u8]]) {
    for p in parts {
        uart_write(p);
    }
    uart_write(b"\r\n");
}

/// `0x` + 16 lowercase hex digits — the only number format this boot
/// needs; hand-rolled, no core `fmt`.
fn hex(v: u64) -> [u8; 18] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut b = *b"0x0000000000000000";
    let mut i = 0;
    while i < 16 {
        b[17 - i] = HEX[((v >> (i * 4)) & 0xf) as usize];
        i += 1;
    }
    b
}

// ── the sysreg helpers ──────────────────────────────────────────────

fn read_esr_el1() -> u64 {
    let v;
    unsafe { asm!("mrs {}, esr_el1", out(reg) v) };
    v
}

fn read_far_el1() -> u64 {
    let v;
    unsafe { asm!("mrs {}, far_el1", out(reg) v) };
    v
}

// ── the translation tables ──────────────────────────────────────────

/// Descriptor type: valid + block (L1).
const BLOCK: u64 = 0b01;
/// Table descriptor (L0 → L1): valid + table.
const TABLE: u64 = 0b11;
/// AF (access flag, bit 10) — without it every access takes a
/// permission/access-flag fault.
const AF: u64 = 1 << 10;
/// SH = inner-shareable (bits [9:8]).
const SH_ISH: u64 = 0b11 << 8;
/// AttrIndx 0: MAIR[0] — normal, write-back (0xFF).
const ATTR_NORMAL: u64 = 0 << 2;
/// AttrIndx 1: MAIR[1] — device, nGnRE (0x04).
const ATTR_DEVICE: u64 = 1 << 2;

/// A 4-KiB-aligned table (repr(align) applies to types, not statics).
#[repr(align(4096))]
struct Table([u64; 512]);

static mut L0: Table = Table([0; 512]);
static mut L1: Table = Table([0; 512]);

/// The demand-map region: the 1-GiB window at L1 index 2
/// ([0x80000000, 0xC0000000) — VA>>30, deliberately unmapped), its
/// block based at PA 0x40000000: every VA in the window lands 1 GiB
/// BELOW its own number, so the store's VA and its PA are different
/// addresses — the proof that translation translates.
///
/// The base MUST be 1-GiB aligned — an L1 block descriptor's output
/// address is bits [47:30] only. The first cut used 0x60000000
/// (512-MiB aligned): bit 29 fell into the descriptor's res0 field,
/// the hardware silently truncated the base to 0x40000000, the store
/// landed at 0x4F001234 — and the readback read the intended-but-
/// never-written word and FAILED LOUDLY. A QEMU `pmemsave` RAM dump
/// found the pattern exactly where the truncation put it. A base the
/// field can actually represent (0x40000000) makes the 1-GiB shift
/// the design instead of an accident.
const DEMAND_L1_INDEX: usize = 2;
const DEMAND_VA: *mut u64 = 0x8F00_1234 as *mut u64;
const DEMAND_BACKING: u64 = 0x4000_0000;
const DEMAND_PATTERN: u64 = 0xA11C_E517_BAD_2FACE;
/// The same physical word, read through the identity block (L1[1]):
/// 0x8F001234 - 0x40000000 = 0x4F001234.
const DEMAND_BACKING_VA: *const u64 = 0x4F00_1234 as *const u64;

/// One demand map per boot — a second fault in the region is fatal
/// (printed + parked), never an infinite fault loop.
static mut DEMAND_INSTALLED: bool = false;

fn mmu_on() {
    // SAFETY: the table statics are ours (zeroed by the stub, built
    // here, read by the walker); the sysreg writes are the documented
    // enable order — attributes first, then the root, then the enable
    // bit, each ordering barrier sealed.
    unsafe {
        // L1[0]: [0x00000000, 0x40000000) — the MMIO hole, device
        // nGnRE. The UART (0x09000000) lives here.
        L1.0[0] = 0x0000_0000 | ATTR_DEVICE | AF | SH_ISH | BLOCK;
        // L1[1]: [0x40000000, 0x80000000) — all the RAM -m 1G gives,
        // normal write-back, identity. The image, the stack, the
        // tables, and every .data probe live here.
        L1.0[1] = 0x4000_0000 | ATTR_NORMAL | AF | SH_ISH | BLOCK;
        // L0[0] → the L1 table. Only entry 0 is populated: every VA
        // this boot touches is under 512 GiB.
        L0.0[0] = (&raw const L1.0) as u64 | TABLE;

        // MAIR_EL1: [0]=normal WB (0xFF), [1]=device nGnRE (0x04).
        let mair: u64 = 0xFF | (0x04 << 8);
        asm!("msr mair_el1, {x}", x = in(reg) mair);
        // TCR_EL1: T0SZ=16 (the 48-bit VA walk — L0's 512-GiB entries
        // then L1's 1-GiB blocks; see the module doc for why 25 was
        // wrong), SH0/IRGN0/ORGN0 = inner + write-back (the WALK
        // attributes — the translated memory takes its cacheability
        // from MAIR, which is why the device block stays uncached),
        // 4-KiB granule, IPS untouched (reset = 32-bit PA; every PA
        // here is under 4 GiB).
        let tcr: u64 = (0b11 << 12) | (0b01 << 10) | (0b01 << 8) | 16;
        asm!("msr tcr_el1, {x}", x = in(reg) tcr);
        asm!("msr ttbr0_el1, {x}", x = in(reg) (&raw const L0.0) as u64);
        asm!("isb");
        // SCTLR_EL1: I (instruction cache, bit 12) + C (data cache,
        // bit 2) + M (the MMU, bit 0). Read-modify-write — the reset
        // value is preserved otherwise.
        let sctlr: u64;
        asm!("mrs {}, sctlr_el1", out(reg) sctlr);
        asm!("msr sctlr_el1, {x}", x = in(reg) (sctlr | 0x1005));
        asm!("isb");
        // The instruction stream was fetched un-cached until this
        // point; flush it before trusting the new regime.
        asm!("ic iallu");
        asm!("dsb sy");
        asm!("isb");
    }
}

// ── the Rust entry ──────────────────────────────────────────────────

#[no_mangle]
pub extern "C" fn kmain(entry_el: u64) -> ! {
    if entry_el == 2 {
        line(&[b"[AA64] boot: EL2 entry, dropped to EL1 (eret)"]);
    } else {
        line(&[b"[AA64] boot: EL1 entry (direct)"]);
    }
    mmu_on();
    line(&[b"[AA64] mmu on: T0SZ=16 1GiB blocks, TTBR0=", &hex(
        unsafe { (&raw const L0.0) as u64 },
    )]);

    // Proof 3: the data path through translation — a .data write and
    // read-back, plus the fact that THIS line printed at all (the
    // device path through the nGnRE block).
    static mut VM_PROBE: u64 = 0;
    // SAFETY: single-CPU boot, no concurrency; the probe is ours.
    unsafe {
        VM_PROBE = 0x1A64_B007_5EC5_1700;
        if VM_PROBE != 0x1A64_B007_5EC5_1700 {
            line(&[b"[AA64] ERROR: the .data probe round-trip FAILED - LOUD"]);
            park();
        }
    }
    line(&[b"[AA64] vm round-trip: .data write/read-back ok (data+device paths live)"]);

    // Proof 4: the SVC round trip — control flow through the vector
    // table and back. The handler prints and verifies; if it parks,
    // this line never runs.
    // SAFETY: `svc` from EL1 with the vector table armed is the
    // documented exception entry; nothing clobbered is live across it.
    unsafe { asm!("svc #0x42") };
    line(&[b"[AA64] sync exception: svc #0x42 round trip complete"]);

    // Proof 5: the demand map. The store below faults (VA 0x95001234
    // is outside every installed block); the handler installs the
    // block, eret RETRIES the store, and it lands.
    // SAFETY: the handler's contract — see the module doc. The
    // unmapped store is the point.
    unsafe { write_volatile(DEMAND_VA, DEMAND_PATTERN) };
    let seen = unsafe { read_volatile(DEMAND_BACKING_VA) };
    if seen != DEMAND_PATTERN {
        line(&[b"[AA64] ERROR: the demand-map readback FAILED - LOUD"]);
        park();
    }
    line(&[
        b"[AA64] demand map: retried store ok; readback through the identity map = ",
        &hex(seen),
        b" (VA!=PA proven)",
    ]);

    // The exit: semihosting SYS_EXIT, reason ADP_Stopped_ApplicationExit.
    line(&[b"[AA64] semihosting SYS_EXIT"]);
    // SAFETY: the trap is QEMU-intercepted (-semihosting); the reason
    // block lives until the hlt, which never returns.
    unsafe {
        let reason: [u64; 2] = [0x20026, 0];
        asm!("hlt #0xf000", in("x0") 0x18u64, in("x1") reason.as_ptr());
    }
    loop {
        // SAFETY: parks forever — QEMU exits at the hlt above; if the
        // trap somehow returned, the gate's timeout catches it.
        unsafe { asm!("wfe") };
    }
}

fn park() -> ! {
    loop {
        // SAFETY: the loud-fail park; the gate's timeout reaps it.
        unsafe { asm!("wfe") };
    }
}

// ── the exception handlers ──────────────────────────────────────────

/// The sync handler — the vector table's single brain. Contract:
/// RETURN only for a fault it fixed (eret retries the faulting
/// instruction) or a benign trap (svc); everything else prints and
/// parks, loudly.
#[no_mangle]
extern "C" fn sync_handler() {
    let esr = read_esr_el1();
    let ec = esr >> 26;
    if ec == 0x15 {
        // SVC from AArch64, current EL. The immediate is ESR[15:0].
        let imm = esr & 0xffff;
        line(&[
            b"[AA64] handler: svc caught (ESR=",
            &hex(esr),
            b", imm=",
            &hex(imm),
            b")",
        ]);
        if imm != 0x42 {
            line(&[b"[AA64] ERROR: unexpected svc immediate - LOUD"]);
            park();
        }
    } else if ec == 0x25 {
        // Data abort, current EL — the demand-map path or a real bug.
        let far = read_far_el1();
        line(&[
            b"[AA64] handler: data abort VA=",
            &hex(far),
            b" (ESR=",
            &hex(esr),
            b")",
        ]);
        let in_demand_region = far >= 0x8000_0000 && far < 0xC000_0000;
        // SAFETY: the table entry and the flag are ours; the TLB
        // invalidation is the documented post-install sequence.
        unsafe {
            if in_demand_region && !DEMAND_INSTALLED {
                L1.0[DEMAND_L1_INDEX] = DEMAND_BACKING | ATTR_NORMAL | AF | SH_ISH | BLOCK;
                DEMAND_INSTALLED = true;
                asm!("dsb sy");
                asm!("tlbi vaae1, {x}", x = in(reg) far);
                asm!("dsb sy");
                asm!("isb");
                line(&[
                    b"[AA64] handler: installed the demand block (PA=",
                    &hex(DEMAND_BACKING),
                    b"), retrying",
                ]);
            } else {
                line(&[b"[AA64] ERROR: unexpected data abort - LOUD"]);
                park();
            }
        }
    } else {
        line(&[
            b"[AA64] ERROR: unexpected sync exception EC=",
            &hex(ec),
            b" - LOUD",
        ]);
        park();
    }
}

#[no_mangle]
extern "C" fn unexpected_handler() {
    // IRQ/FIQ/SError: nothing in this boot arms an interrupt source;
    // arriving here means a timer or device woke up uninvited — the
    // run is wrong, say so and stop.
    line(&[b"[AA64] ERROR: unexpected ASYNC exception (irq/fiq/serror) - LOUD"]);
    park();
}
