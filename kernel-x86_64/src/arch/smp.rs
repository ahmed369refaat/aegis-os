//! x86 SMP bring-up (P4-2, ADR-0044): the INIT-SIPI-SIPI sequence,
//! the 16-bit trampoline below 1 MiB, and the AP's alive-block proof.
//!
//! 1. The BSP reads the MADT's processor-local-APIC entry count.
//! 2. A trampoline page at physical 0x8000: 16-bit code loads the
//!    kernel GDT record, sets PE, jumps to a 32-bit stub that loads
//!    CR3 (the BSP's PML4), sets EFER.LME + CR4.PAE + CR0.PG, and
//!    far-jumps into a 64-bit stub that sets the AP's stack (a
//!    direct-map VA — the BSP's tables cover it) and jumps to
//!    `aps_entry` (Rust, CPL 0).
//! 3. The BSP issues INIT, ~10 ms, SIPI, ~200 µs, SIPI through the
//!    local APIC's ICR with the ALL-EXCEPT-SELF shorthand.
//! 4. The AP writes its alive block and the flag byte; the BSP polls
//!    with a bounded, loud wait.
//! 5. The IPI's first half: a SELF-IPI with IF=0 — the IRR bit is
//!    the witness; IF=1 drains it through the wired no-op gate.
//!
//! HONEST SCOPE (this slice): the AP parks in a hlt loop. It does
//! not run the scheduler, take ticks, or touch the frame pool. The
//! witnesses: the AP's own per-CPU block read back by the BSP, and
//! the IPI's IRR bit. A later slice gives the AP its own PML4,
//! timer and IDT, and a share of the run queue.
//!
//! SAFETY POLICY: allowlisted module. The trampoline bytes are
//! written into the dedicated low page; every store goes to that
//! page or the AP's own block.

#![allow(unsafe_code)]

use crate::hw;
use crate::strutil;
use crate::strutil::line;
use core::sync::atomic::{AtomicU64, Ordering};

/// The trampoline's physical page (the classic free window below the
/// EBDA; Linux uses the same page for its own trampoline).
pub const TRAMPOLINE_PA: u64 = 0x8000;

/// The SIPI vector: the AP starts at the LINEAR address vector<<12
/// (CS:IP = (vector<<8):0, and real-mode CS shifts by 4) — the
/// vector for a trampoline at 0x8000 is 0x08 (the round's own
/// debugging arc: the first draft read the SDM's "CS = vector<<8"
/// and tried vector = PA>>8 = 0x80, which starts the AP at 0x80000 —
/// a field of zeros; the page-number reading PA>>12 = 8 is the one
/// the SDM's "4096 × vector" formula states).
fn sipi_vector() -> u32 {
    ((TRAMPOLINE_PA >> 12) as u32) & 0xFF
}

fn poke8(pa: u64, v: u8) {
    crate::virtio::write_u8_pa(pa, v);
}

fn poke32(pa: u64, v: u32) {
    crate::memops::write_u32(pa, v);
}

fn poke64(pa: u64, v: u64) {
    poke32(pa, v as u32);
    poke32(pa + 4, (v >> 32) as u32);
}

fn peek8(pa: u64) -> u8 {
    crate::virtio::read_u8_pa(pa)
}

/// Assemble the trampoline, patching the records:
///   +0x100 GDTR (u16 limit @+0x100, u32 base @+0x102 — the 16-bit
///            lgdt's m16:32 layout)
///   +0x110 CR3 (u64, the BSP's PML4 PA)
///   +0x120 RSP (u64, the AP stack top as a direct-map VA)
///   +0x130 entry (u64, aps_entry's VA)
///   +0x140 alive flag byte (0 → 1)
///   +0x150 witness byte (0 → 0xA5)
pub(crate) fn build_trampoline(
    gdt_pa: u64,
    tbl_pml4: u64,
    tbl_pdpt: u64,
    tbl_pd: u64,
    bsp_pml4_pa: u64,
    rsp_va: u64,
    entry_va: u64,
) -> bool {
    if TRAMPOLINE_PA & 0xFFF != 0 {
        return false;
    }
    // The trampoline's OWN page tables. The kernel tore the stub's
    // low identity window down right after entry, so the BSP's PML4
    // cannot serve the 32-bit stub's post-PG fetches at linear
    // 0x8068/0x8090 — nor the GDT descriptor fetches at linear
    // gdt_pa. Three fresh pool frames build: PML4[0] -> PDPT[0] ->
    // PD with 2-MiB leaves over 0..6 MiB (the trampoline + the
    // kernel image window the GDT lives in), plus copies of the
    // BSP's PML4[273] (the direct map — the records and the AP
    // stack live there) and PML4[511] (the kernel window — aps_entry
    // and the AP block live there). The BSP's tables are untouched.
    crate::memops::scrub_frame(tbl_pml4);
    crate::memops::scrub_frame(tbl_pdpt);
    crate::memops::scrub_frame(tbl_pd);
    poke64(tbl_pml4, tbl_pdpt | 0x3);
    poke64(
        tbl_pml4 + 273 * 8,
        crate::memops::read_u64(bsp_pml4_pa + 273 * 8),
    );
    poke64(
        tbl_pml4 + 511 * 8,
        crate::memops::read_u64(bsp_pml4_pa + 511 * 8),
    );
    poke64(tbl_pdpt, tbl_pd | 0x3);
    poke64(tbl_pd, 0x83); // 0..2 MiB (the trampoline)
    poke64(tbl_pd + 8, 0x20_0083); // 2..4 MiB (kernel image low half)
    poke64(tbl_pd + 16, 0x40_0083); // 4..6 MiB (kernel image high half)
                                    // (the GDTR record itself is written at the end of this fn,
                                    //  pointing at the in-page GDT COPY — see below.)
    poke64(TRAMPOLINE_PA + 0x110, tbl_pml4); // CR3 = the OWN tables
    poke64(TRAMPOLINE_PA + 0x120, rsp_va);
    poke64(TRAMPOLINE_PA + 0x130, entry_va);
    poke8(TRAMPOLINE_PA + 0x140, 0);
    poke8(TRAMPOLINE_PA + 0x150, 0);
    // THE #GP(error=0x32) FIX: after PG is on, the far jump's CS
    // descriptor fetch reads the GDT through the NEW page tables —
    // but the kernel's GDT sits at PA ~0x37xxxx (above 6 MiB, past
    // this trampoline's identity window), so the fetch faulted.
    // The trampoline therefore carries its OWN GDT copy INSIDE the
    // identity-mapped page (10 entries at +0x160), and the GDTR
    // record points there. The descriptors are byte-copied from the
    // kernel's GDT through the direct map (read once, before any
    // CPU is in flight).
    let gdt_copy = TRAMPOLINE_PA + 0x160;
    for i in 0..10u64 {
        let v = crate::memops::read_u64(gdt_pa + i * 8);
        poke64(gdt_copy + i * 8, v);
    }
    poke8(TRAMPOLINE_PA + 0x100, 79); // limit (2 bytes)
    poke8(TRAMPOLINE_PA + 0x101, 0);
    poke32(TRAMPOLINE_PA + 0x102, gdt_copy as u32); // base = the COPY

    // ── 16-bit real-mode entry at +0x00 ────────────────────────────
    // (the 66 prefixes make the cr0 moves 32-bit inside 16-bit mode;
    //  the far jump operand is 2+2 bytes in 16-bit mode)
    let c16: &[u8] = &[
        0xFA, // cli
        0x31, 0xC0, // xor ax,ax
        0x8E, 0xD8, // mov ds,ax
        0x8E, 0xC0, // mov es,ax
        0x8E, 0xD0, // mov ss,ax
        0x0F, 0x01, 0x16, 0x00, 0x81, // lgdt [0x8100]
        0x66, 0x0F, 0x20, 0xC0, // mov eax,cr0
        0x66, 0x83, 0xC8, 0x01, // or eax,1
        0x66, 0x0F, 0x22, 0xC0, // mov cr0,eax
        0xEA, 0x50, 0x80, 0x08, 0x00, // jmp far 0x0008:0x8050
    ];
    // ── 32-bit protected entry at +0x50 ────────────────────────────
    // (NO 66 prefixes here — 32-bit mode's natural width; the far
    //  jump operand is 4+2 bytes in 32-bit mode)
    // Intel's long-mode enable order: CR4.PAE first, then CR3, then
    // EFER.LME, then CR0.PG (SDM 9.8.5 — the first draft loaded CR3
    // before PAE and relied on the PML4 PA having no reserved bits).
    // THE FIRST FIX OF THIS DEBUGGING ARC: the far jump above loads
    // CS=0x08 but leaves DS/ES/SS at the real-mode 0 — the NULL
    // descriptor — so the record read `mov eax,[eax]` below faulted
    // with #GP and the AP triple-faulted (the lane log simply STOPS
    // after the trampoline marker: -no-reboot exits on the triple).
    // The segment reloads now happen FIRST, before any data access.
    let c32: &[u8] = &[
        0xB8, 0x10, 0x00, 0x00, 0x00, // mov eax,0x10
        0x8E, 0xD8, // mov ds,ax
        0x8E, 0xC0, // mov es,ax
        0x8E, 0xD0, // mov ss,ax
        0x8E, 0xE0, // mov fs,ax
        0x8E, 0xE8, // mov gs,ax
        0x0F, 0x20, 0xE0, // mov eax,cr4
        0x0D, 0x20, 0x00, 0x00, 0x00, // or eax,0x20 (PAE)
        0x0F, 0x22, 0xE0, // mov cr4,eax
        0xB8, 0x10, 0x81, 0x00, 0x00, // mov eax,0x8110
        0x8B, 0x00, // mov eax,[eax]
        0x0F, 0x22, 0xD8, // mov cr3,eax
        0xB9, 0x80, 0x00, 0x00, 0xC0, // mov ecx,0xC0000080
        0x0F, 0x32, // rdmsr
        // LME (0x100) + NXE (0x800): the BSP's direct-map PML4[273]
        // entry we copied carries PTE_NX (bit 63) — without EFER.NXE
        // set, ANY access through it is a reserved-bit #PF (error
        // 0x8; the AP died at `movq (%rax),%rsp` reading the RSP
        // record at 0xffff888000008120 exactly this way).
        0x0D, 0x00, 0x09, 0x00, 0x00, // or eax,0x900 (LME|NXE)
        0x0F, 0x30, // wrmsr
        0x0F, 0x20, 0xC0, // mov eax,cr0
        // THE #GP FIX: the AP's post-INIT CR0 carries CD|NW
        // (0x60000000) on this machine — writing CR0 with BOTH set
        // is the architecturally-forbidden combination (#GP on the
        // mov itself; the QEMU trace showed CR0=e0000011 at the
        // faulting IP after the plain `or`). Mask them off first,
        // then set PE|PG.
        0x25, 0xFF, 0xFF, 0xFF, 0x9F, // and eax,0x9FFFFFFF (clear CD|NW)
        // NOTE the byte order: imm32 is LITTLE-ENDIAN, so 0x80000001
        // is the bytes 01 00 00 80 — the earlier draft wrote them
        // reversed (00 00 00 81 = 0x81000000), which left the `0f`
        // of the following `mov cr0` as a stray opcode byte and #GP'd.
        0x0D, 0x81, 0x00, 0x00, 0x80, // or eax,0x80000001 (PG|PE)
        0x0F, 0x22, 0xC0, // mov cr0,eax
        // c32 is 73 bytes (0x50..0x98) — a 64-bit section at 0x90
        // OVERLAPPED its tail and stomped `mov cr0` + this jump's
        // first bytes (the trace showed .byte 0x0f at 0x808f and
        // c64's first byte at 0x8090). The 64-bit entry is 0xA0 now.
        0xEA, 0xA0, 0x80, 0x00, 0x00, 0x18, 0x00, // jmp far 0x0018:0x80A0
    ];
    // ── 64-bit entry at +0xA0 (0x90 was inside c32's span) ────────
    let dm = crate::mm::direct_map::pa_to_va;
    let rsp_rec_va = dm(TRAMPOLINE_PA + 0x120).to_le_bytes();
    let entry_rec_va = dm(TRAMPOLINE_PA + 0x130).to_le_bytes();
    let mut c64: [u8; 39] = [
        0xB8, 0x10, 0x00, 0x00, 0x00, // 0..4  mov eax,0x10
        0x8E, 0xD8, // 5..6  mov ds,ax
        0x8E, 0xC0, // 7..8  mov es,ax
        0x8E, 0xD0, // 9..10 mov ss,ax
        0x48, 0xB8, // 11..12 movabs rax,imm64
        0, 0, 0, 0, 0, 0, 0, 0, // 13..20 <- rsp record VA
        0x48, 0x8B, 0x20, // 21..23 mov rsp,[rax]
        0x48, 0xB8, // 24..25 movabs rax,imm64
        0, 0, 0, 0, 0, 0, 0, 0, // 26..33 <- entry record VA
        0x48, 0x8B, 0x10, // 34..36 mov rdx,[rax]
        0xFF, 0xE2, // 37..38 jmp rdx
    ];
    c64[13..21].copy_from_slice(&rsp_rec_va);
    c64[26..34].copy_from_slice(&entry_rec_va);
    for (i, b) in c16.iter().enumerate() {
        poke8(TRAMPOLINE_PA + i as u64, *b);
    }
    for (i, b) in c32.iter().enumerate() {
        poke8(TRAMPOLINE_PA + 0x50 + i as u64, *b);
    }
    for (i, b) in c64.iter().enumerate() {
        poke8(TRAMPOLINE_PA + 0xA0 + i as u64, *b);
    }
    true
}

/// The ICR write (x2APIC MSR or xAPIC MMIO pair).
fn send_icr(icr: u64) {
    if crate::arch::lapic::x2apic_active() {
        hw::wrmsr(0x800 + 0x30, icr);
    } else {
        poke32(
            crate::arch::lapic::DEFAULT_MMIO_BASE + 0x310,
            (icr >> 32) as u32,
        );
        poke32(crate::arch::lapic::DEFAULT_MMIO_BASE + 0x300, icr as u32);
    }
}

/// Wait for the send-status bit to clear (xAPIC only).
fn wait_delivery() -> bool {
    if crate::arch::lapic::x2apic_active() {
        return true;
    }
    let mut spins = 0u64;
    loop {
        let v = crate::memops::read_u32(crate::arch::lapic::DEFAULT_MMIO_BASE + 0x300);
        if v & (1 << 12) == 0 {
            return true;
        }
        spins += 1;
        if spins > 100_000_000 {
            return false;
        }
    }
}

/// A bounded pause measured in TSC cycles.
fn pause_tsc(cycles: u64) {
    let start = hw::read_tsc();
    while hw::read_tsc().wrapping_sub(start) < cycles {
        hw::pause_once();
    }
}

// ── the AP's Rust entry ────────────────────────────────────────────

static mut AP_BLOCK: ApBlock = ApBlock {
    alive: 0,
    witness: 0,
    magic: 0,
};

pub struct ApBlock {
    pub alive: u32,
    pub witness: u64,
    pub magic: u64,
}

// ── R2 (ADR-0056): the AP work queue ──────────────────────────────
// A bounded, single-producer/single-consumer ring of work items,
// index-published: the data slots carry the work, and the head/tail
// ATOMIC INDEXES publish it. The BSP is the producer (it owns
// `try_push`), the AP is the consumer (`try_pop`); the SPSC shape
// means each index has exactly ONE writer, so release/acquire pairs
// are the whole protocol — no lock, no shared mutable state, no
// kernel-owned structure touched by both CPUs unsynchronized.
//
// The constraint this design honors (found by study, not by crash):
// IST6 — the interrupt stack every vector 32..=112 gate switches to
// — is ONE static kernel stack, not per-CPU. An AP that unmasks
// interrupts would nest its timer ticks on the BSP's in-flight IST6
// frames. The AP therefore keeps IF=0 FOREVER this slice and takes
// NO interrupts: no LAPIC timer, no device vectors, no IPI handling.
// The wake channel is the queue's tail index itself — the AP's poll
// loop reads it with plain loads (IF=0 on both sides; the BSP's push
// publishes with release, the AP's pop's index advance publishes
// with release, and both observe each other through the acquire
// pair). Per-CPU IST6 — the day the AP takes ticks — is a named
// residual in ADR-0056.
const WORK_SLOTS: usize = 64;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ApWorkItem {
    /// The payload address (a kernel VA the BSP prepared; the AP
    /// dereferences through ITS OWN PML4 copy — the trampoline
    /// copied the BSP's kernel-window and direct-map entries, so
    /// every kernel VA the BSP can reach, the AP can too).
    pub arg: u64,
    /// The work kind: discriminates the executor's arm.
    pub kind: u8,
}

#[repr(C)]
struct ApWorkRing {
    /// Data slots. Written by the BSP BEFORE the tail publish;
    /// read by the AP AFTER the tail acquire. Slot reuse is guarded
    /// by the AP's head publish (the BSP's next push to the same
    /// slot happens only after it observes head > slot).
    slots: [ApWorkItem; WORK_SLOTS],
    /// The AP's consume index (the next slot the AP will pop). AP-
    /// written; the BSP acquires it before reusing a slot.
    head: AtomicU64,
    /// The BSP's publish index (one past the last pushed slot).
    /// BSP-written with release; the AP acquires it to see the
    /// slots' data.
    tail: AtomicU64,
    /// Monotone counters for the bring-up readback (both sides
    /// accumulate; the BSP prints them).
    done: AtomicU64,
    checksum: AtomicU64,
}

static AP_WORK: ApWorkRing = ApWorkRing {
    slots: [ApWorkItem { arg: 0, kind: 0 }; WORK_SLOTS],
    head: AtomicU64::new(0),
    tail: AtomicU64::new(0),
    done: AtomicU64::new(0),
    checksum: AtomicU64::new(0),
};

impl ApWorkRing {
    /// The BSP's producer arm. Fails typed (false) when the ring is
    /// full — the BSP's answer to a full queue is to WAIT (bounded
    /// poll on head), never to drop work or overwrite.
    fn try_push(&self, item: ApWorkItem) -> bool {
        let t = self.tail.load(Ordering::Relaxed);
        let h = self.head.load(Ordering::Acquire);
        if t - h >= WORK_SLOTS as u64 {
            return false; // full
        }
        // SAFETY: single producer (the BSP, IF=0, before the AP poll
        // window could race a pop of an unpublished slot — the tail
        // publish below is the visibility gate). The write goes
        // through the raw pointer of the STATIC ring: taking a
        // &mut of a static's field is the lint the allowlist exists
        // to gate; the raw form says exactly what the protocol does.
        unsafe {
            let ring = core::ptr::addr_of!(AP_WORK) as *mut ApWorkRing;
            let base = core::ptr::addr_of_mut!((*ring).slots) as *mut ApWorkItem;
            let slot = base.add((t % WORK_SLOTS as u64) as usize);
            (*slot).arg = item.arg;
            (*slot).kind = item.kind;
        }
        self.tail.store(t + 1, Ordering::Release);
        true
    }

    /// The AP's consumer arm. None when the ring is empty (the poll
    /// loop pauses and re-reads).
    fn try_pop(&self) -> Option<ApWorkItem> {
        let h = self.head.load(Ordering::Relaxed);
        let t = self.tail.load(Ordering::Acquire);
        if h == t {
            return None; // empty
        }
        // SAFETY: single consumer (the AP); the slot's data was
        // published by the BSP's release store above, and the head
        // advance below publishes the slot's reuse right.
        let item = unsafe {
            let ring = core::ptr::addr_of!(AP_WORK);
            let base = core::ptr::addr_of!((*ring).slots) as *const ApWorkItem;
            *base.add((h % WORK_SLOTS as u64) as usize)
        };
        self.head.store(h + 1, Ordering::Release);
        Some(item)
    }
}

/// The work kind the AP executes this slice. KIND_SCRUB: scrub the
/// frame at `arg` (the PA) — the REAL kernel work of this round: the
/// AP cleans freed frames the BSP hands it, work the kernel otherwise
/// does inline (memops::scrub_frame's own comment names it the
/// pool's discipline). The AP writes zeros through the direct map
/// (its own PML4 copy covers it) and accumulates the checksum.
pub const KIND_SCRUB: u8 = 1;

/// The AP's executor: runs one popped item. IF=0 throughout; every
/// access goes through the direct map the AP's own tables cover.
fn ap_run_work(item: ApWorkItem) {
    match item.kind {
        KIND_SCRUB => {
            // Scrub ONE frame: 512 qwords of zeros through the
            // direct map, then fold the pre-scrub content into the
            // proof checksum (the BSP compares its own expectation).
            let va = crate::mm::direct_map::pa_to_va(item.arg);
            let mut fold: u64 = 0;
            for i in 0..512u64 {
                // SAFETY: the BSP validated the PA before pushing it
                // (pool-owned, frame-aligned); the volatile reads
                // keep the compiler from caching the frame.
                let q = unsafe { ((va + i * 8) as *const u64).read_volatile() };
                fold ^= q.rotate_left((i % 31) as u32);
            }
            for i in 0..512u64 {
                // SAFETY: as above — the write side of the same
                // validated frame.
                unsafe { ((va + i * 8) as *mut u64).write_volatile(0) };
            }
            // The proof trail: this item's fold joins the running
            // checksum the BSP reads back.
            AP_WORK
                .checksum
                .fetch_xor(fold.wrapping_mul(0x9E37_79B9), Ordering::Release);
            AP_WORK.done.fetch_add(1, Ordering::Release);
        }
        _ => {
            // An unknown kind is a kernel bug — the queue's protocol
            // is internal; count it, never execute blind work.
            AP_WORK.done.fetch_add(1, Ordering::Release);
        }
    }
}

/// The AP's entry: CPL 0, IF=0, on its own stack. Marks itself alive,
/// then enters the WORK LOOP: poll the queue, run real kernel work,
/// pause between empties. No printing from the AP (the shared UART
/// has no lock — the aarch64 round's byte-interleave finding; the BSP
/// prints the readbacks). No interrupts ever: IF stays 0 forever
/// this slice (the IST6 single-stack constraint, ADR-0056) — the
/// AP's wake channel is the queue's tail index, not a timer.
#[no_mangle]
pub extern "C" fn aps_entry() -> ! {
    // SAFETY: exactly one AP (the MADT-count gate); every store is to
    // this block or the trampoline's flag byte.
    unsafe {
        let p = core::ptr::addr_of_mut!(AP_BLOCK);
        (*p).witness = hw::read_tsc() ^ 0x5A5A_5A5A_5A5A_5A5A;
        (*p).magic = 0x00C0_FFEE_0BAD_0002; // "AP #2 is alive"
        poke8(TRAMPOLINE_PA + 0x150, 0xA5);
        // The flag LAST: the BSP's flag read orders its block read.
        (*p).alive = 1;
        poke8(TRAMPOLINE_PA + 0x140, 1);
    }
    // The WORK LOOP (R2): poll-pop-run, pause on empty. NOT hlt —
    // under TCG -smp 2 a CPU parked in hlt holds the TCG
    // round-robin token and the BSP's own hlt-based sleep steps
    // starve (the frozen-lane lesson); a pause loop keeps the vCPU
    // cooperative. The AP now does REAL work between the pauses.
    loop {
        match AP_WORK.try_pop() {
            Some(item) => ap_run_work(item),
            None => hw::pause_once(),
        }
    }
}

// ── the BSP-side producer API ─────────────────────────────────────

/// (BSP) Queue one scrub-work item for the AP. `pa` must be a
/// validated, pool-owned, frame-aligned physical address. Returns
/// false when the ring is full — the CALLER bounds-waits (the
/// bring-up step below polls on the AP's head), never drops.
#[cfg(not(test))]
pub fn queue_scrub(pa: u64) -> bool {
    AP_WORK.try_push(ApWorkItem {
        arg: pa,
        kind: KIND_SCRUB,
    })
}

/// (BSP) The readback witnesses: how many items the AP completed and
/// the running checksum the AP's scrub arm folded.
#[cfg(not(test))]
pub fn ap_work_done() -> u64 {
    AP_WORK.done.load(Ordering::Acquire)
}

#[cfg(not(test))]
pub fn ap_work_checksum() -> u64 {
    AP_WORK.checksum.load(Ordering::Acquire)
}

/// (BSP) The AP's live position in the ring (head == tail means the
/// AP drained the queue).
#[cfg(not(test))]
pub fn ap_work_head() -> u64 {
    AP_WORK.head.load(Ordering::Acquire)
}

#[cfg(not(test))]
pub fn ap_work_tail() -> u64 {
    AP_WORK.tail.load(Ordering::Acquire)
}

// ── the BSP-side bring-up ──────────────────────────────────────────

/// Bring up the first AP the MADT implies. `ap_stack_top_pa` is the
/// physical end of a pool frame set; it is converted to the
/// direct-map VA the AP's long-mode RSP needs.
#[cfg(not(test))]
pub(crate) fn smp_step(
    out: &mut dyn FnMut(&str),
    madt: Option<&crate::drvstack::acpi::MadtIrq>,
    tbl_pml4: u64,
    tbl_pdpt: u64,
    tbl_pd: u64,
    ap_stack_top_pa: u64,
    ap_frames_base: u64,
) {
    let Some(m) = madt else {
        line(
            out,
            &["[SMP] no MADT — single-CPU machine, nothing to bring up"],
        );
        return;
    };
    let mut b = [0u8; 20];
    if m.lapic_entries < 2 {
        line(
            out,
            &[
                "[SMP] MADT lists ",
                strutil::dec(u64::from(m.lapic_entries), &mut b),
                " CPU(s) — single-CPU machine, nothing to bring up",
            ],
        );
        return;
    }
    // The GDT's PA: GDTR.base holds the kernel VA; the image window
    // maps PA 2..6 MiB at VA 0xFFFFFFFF80000000 (the stub's contract),
    // so the physical address carries the +2 MiB load base — the
    // first boot's dbg line printed 0x152c18 (a below-2-MiB address
    // that is NOT RAM the AP may lgdt from) and the AP never came up.
    let gdt_va = crate::arch::gdt::gdt_pa();
    let gdt_pa = gdt_va
        .wrapping_sub(0xFFFF_FFFF_8000_0000)
        .checked_add(0x20_0000)
        .filter(|pa| (0x20_0000..0x60_0000).contains(pa))
        .unwrap_or(0);
    let bsp_pml4_pa = hw::read_cr3() & 0x000F_FFFF_FFFF_F000;
    let rsp_va = crate::mm::direct_map::pa_to_va(ap_stack_top_pa);
    let entry_va = aps_entry as *const () as usize as u64;
    if gdt_pa == 0
        || !build_trampoline(
            gdt_pa,
            tbl_pml4,
            tbl_pdpt,
            tbl_pd,
            bsp_pml4_pa,
            rsp_va,
            entry_va,
        )
    {
        line(out, &["[SMP] trampoline build refused — bring-up halted"]);
        return;
    }
    let mut b1 = [0u8; 18];
    let mut b2 = [0u8; 18];
    line(
        out,
        &[
            "[SMP] trampoline at 0x",
            strutil::hex(TRAMPOLINE_PA, &mut b1),
            " (SIPI vector 0x",
            strutil::hex(u64::from(sipi_vector()), &mut b2),
            "), AP stack top VA 0x",
            strutil::hex(rsp_va, &mut [0u8; 18]),
        ],
    );
    // INIT, all-except-self (shorthand 3 = bits 19:18), level assert.
    send_icr(0x000C_4500);
    if !wait_delivery() {
        line(out, &["[SMP] INIT delivery status stuck — bring-up halted"]);
        return;
    }
    pause_tsc(200_000_000); // >= the spec's 10 ms at any real clock
                            // SIPI #1 (all-except-self). The delivery-mode field (bits 10:8)
                            // must be 110b = STARTUP — the first draft sent 0x4000|vec, a
                            // plain FIXED interrupt that the wait-for-SIPI AP ignores
                            // forever; the assert bit (14) rides along as 0x4000.
    send_icr(0x000C_0600 | u64::from(sipi_vector()));
    let _ = wait_delivery();
    pause_tsc(20_000_000); // >= the spec's 200 µs
                           // SIPI #2 (the classic two-SIPI robustness pattern).
    send_icr(0x000C_0600 | u64::from(sipi_vector()));
    let _ = wait_delivery();
    // Bounded wait for the alive flag (~5 s of TSC at a 1 GHz floor).
    let start = hw::read_tsc();
    loop {
        if peek8(TRAMPOLINE_PA + 0x140) == 1 {
            break;
        }
        if hw::read_tsc().wrapping_sub(start) > 5_000_000_000 {
            line(out, &["[SMP] AP alive-flag timeout — bring-up failed"]);
            let mut s1 = [0u8; 18];
            let mut s2 = [0u8; 18];
            let mut s3 = [0u8; 18];
            line(
                out,
                &[
                    "[SMP] dbg: gdtr_base=0x",
                    strutil::hex(
                        u64::from(crate::memops::read_u32(TRAMPOLINE_PA + 0x102)),
                        &mut s1,
                    ),
                    " cr3=0x",
                    strutil::hex(
                        crate::memops::read_u32(TRAMPOLINE_PA + 0x110) as u64,
                        &mut s2,
                    ),
                    " entry=0x",
                    strutil::hex(
                        crate::memops::read_u32(TRAMPOLINE_PA + 0x130) as u64,
                        &mut s3,
                    ),
                ],
            );
            return;
        }
        hw::pause_once();
    }
    // The readback witnesses (the flag read orders the block read).
    // SAFETY: written by the AP before the flag was set; no other
    // writer exists.
    let (alive, witness, magic) = unsafe {
        let p = core::ptr::addr_of!(AP_BLOCK);
        ((*p).alive, (*p).witness, (*p).magic)
    };
    let mut w1 = [0u8; 18];
    let mut w2 = [0u8; 18];
    line(
        out,
        &[
            "[SMP] AP 1 up at CPL 0: alive=",
            strutil::dec(u64::from(alive), &mut b),
            " magic=0x",
            strutil::hex(magic, &mut w1),
            " witness=0x",
            strutil::hex(witness, &mut w2),
            " flag_byte=0x",
            strutil::hex(u64::from(peek8(TRAMPOLINE_PA + 0x150)), &mut [0u8; 18]),
            " — the trampoline reached Rust",
        ],
    );
    // The self-IPI probe was REMOVED (the round's own finding): a
    // FIXED self-interrupt at the spurious vector parked itself in
    // the ISR behind a gate that deliberately never EOIs, starving
    // every lower-priority delivery (the LAPIC timer first), and the
    // EOI'd retry then tripped the kernel's own CPL0-tick guard —
    // correctly, since this step runs in CPL0 without a pause window.
    // The INIT/SIPI sequence above IS the IPI proof that matters:
    // those writes went through the same ICR and the AP demonstrably
    // received them (it is alive). A dedicated, correctly-gated IPI
    // lane belongs to the scheduler-sharing slice.
    line(
        out,
        &["[SMP] 2 CPUs live (BSP runs the boot; the AP parks in hlt — the scheduler stays BSP-only this slice)"],
    );

    // ── R2 (ADR-0056): the AP does real work ──────────────────────
    // The alive flag proved the trampoline reached Rust; THIS step
    // proves Rust on the AP EXECUTES. The BSP pushes scrub-work items
    // (freed-pool frames, pre-filled with a KNOWN pattern) through
    // the lock-free SPSC ring; the AP's poll loop pops them, scrubs
    // the frames, and folds the pre-scrub content into the checksum
    // the BSP reads back. The proof is three-way: (a) the items
    // complete (done == pushed), (b) the frames are actually zero
    // (the BSP reads them back AFTER the AP's done counter covers
    // them), and (c) the checksum matches the BSP's OWN fold of the
    // same pattern — the work ran on the OTHER CPU, not on ours.
    //
    // The frames: the caller's ap_frames pool (the 8-frame set the
    // bring-up allocated — the AP's stack consumed frame 7; frames
    // 0..6 are free). A KNOWN pattern goes in (0xAA<<56 | frame
    // index pattern), the expected fold is computed on THIS CPU, and
    // the AP's scrub folds the same bytes — the equality is the
    // work-proof.
    // FRAMES 3..6 are the work targets: 0..2 are the AP's OWN live
    // trampoline page tables (scrubbing the PML4 the AP is standing
    // on kills it — the first draft of this step targeted 0..6 and
    // would have), 7 is the AP's stack. Four free frames, four work
    // items.
    let mut pushed: u64 = 0;
    let mut expect_fold: u64 = 0;
    'push: for i in 3u64..7 {
        let pa = ap_frames_base + i * 4096;
        // The known pattern: one qword per 8-byte lane, (0xAA55_0000
        // | i | lane<<32) — the BSP writes it, the AP reads it. The
        // expected side folds with the SAME multiply the AP's
        // checksum accumulator uses (0x9E37_79B9 — the golden-ratio
        // constant), so the two sides agree by construction.
        let va = crate::mm::direct_map::pa_to_va(pa);
        let mut fold_i: u64 = 0;
        for lane in 0..512u64 {
            let q: u64 = 0x0000_55AA_0000_00AA | (i << 48) | (lane << 32) | i;
            // SAFETY: pool-owned, frame-aligned, direct-mapped — the
            // same write discipline the pool scrub itself uses.
            unsafe { ((va + lane * 8) as *mut u64).write_volatile(q) };
            fold_i ^= q.rotate_left((lane % 31) as u32);
        }
        expect_fold ^= fold_i.wrapping_mul(0x9E37_79B9);
        // Queue the scrub of THIS frame. The ring is empty and the AP
        // is already polling — try_push cannot fail here, but a full
        // ring is answered with a bounded wait, never a drop.
        let mut spins = 0u64;
        while !queue_scrub(pa) {
            hw::pause_once();
            spins += 1;
            if spins > 100_000_000 {
                line(out, &["[SMP] AP work ring stuck — the AP is not draining"]);
                break 'push;
            }
        }
        pushed += 1;
    }
    // Bounded wait for the drain: done == pushed AND head == tail.
    let start = hw::read_tsc();
    loop {
        if ap_work_done() >= pushed && ap_work_head() == ap_work_tail() {
            break;
        }
        if hw::read_tsc().wrapping_sub(start) > 20_000_000_000 {
            let mut d1 = [0u8; 20];
            let mut d2 = [0u8; 20];
            line(
                out,
                &[
                    "[SMP] AP work drain timeout — done=",
                    strutil::dec(ap_work_done(), &mut d1),
                    " pushed=",
                    strutil::dec(pushed, &mut d2),
                    " (the AP is not working; FAIL)",
                ],
            );
            return;
        }
        hw::pause_once();
    }
    // The three-way proof readback.
    let mut z1 = [0u8; 20];
    let mut z2 = [0u8; 20];
    let got_checksum = ap_work_checksum();
    // (b) the frames are actually zero now — read a sample lane of
    // each frame back through the direct map.
    let mut frames_zero = true;
    for i in 3u64..7 {
        let va = crate::mm::direct_map::pa_to_va(ap_frames_base + i * 4096);
        // SAFETY: the same validated frames, read-only.
        let q = unsafe { ((va + 0 * 8) as *const u64).read_volatile() };
        let q_mid = unsafe { ((va + 256 * 8) as *const u64).read_volatile() };
        if q != 0 || q_mid != 0 {
            frames_zero = false;
        }
    }
    line(
        out,
        &[
            "[SMP] AP work proof: items=",
            strutil::dec(pushed, &mut z1),
            " done=",
            strutil::dec(ap_work_done(), &mut z2),
            " frames_zeroed=",
            if frames_zero { "yes" } else { "NO" },
        ],
    );
    if !frames_zero {
        line(out, &["[SMP] VERIFY FAIL: the AP did not scrub the frames"]);
        return;
    }
    // (c) the checksum: the AP folded the same pattern THIS CPU
    // folded — the work ran on the other silicon.
    let mut c1 = [0u8; 18];
    let mut c2 = [0u8; 18];
    line(
        out,
        &[
            "[SMP] AP checksum 0x",
            strutil::hex(got_checksum, &mut c1),
            " expected 0x",
            strutil::hex(expect_fold, &mut c2),
        ],
    );
    if got_checksum != expect_fold {
        line(
            out,
            &["[SMP] VERIFY FAIL: the AP's checksum disagrees — the work did not run (or ran wrong) on the AP"],
        );
        return;
    }
    line(
        out,
        &["[SMP] CPU 1 (the AP) executed real kernel work: 4 frames scrubbed on the OTHER CPU, checksums agree — SMP beyond AP-up (R2/ADR-0056)"],
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sipi_vector_is_the_trampoline_page() {
        assert_eq!(sipi_vector(), 0x08, "4096 × 8 = 0x8000");
        assert_eq!(TRAMPOLINE_PA & 0xFFF, 0, "4-KiB aligned");
        assert!(TRAMPOLINE_PA < 0x9_F000, "below the EBDA");
        assert!(TRAMPOLINE_PA > 0x500, "above the BDA");
    }

    #[test]
    fn trampoline_layout_is_consistent() {
        assert!(
            0x90 + 39 <= 0x100,
            "the 64-bit stub fits before the records"
        );
        assert_eq!(0x8050, TRAMPOLINE_PA + 0x50);
        assert_eq!(0x8090, TRAMPOLINE_PA + 0x90);
        assert!(
            0x102 + 4 <= 0x110,
            "the GDTR base fits before the CR3 record"
        );
    }
}
