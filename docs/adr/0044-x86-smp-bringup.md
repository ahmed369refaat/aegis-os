# ADR-0044: x86 SMP bring-up — the INIT-SIPI-SIPI sequence, the trampoline, and the second CPU alive in Rust

- Status: CLOSED (P4-2)
- Date: 2026-11-29
- Supersedes the x86 half of ADR-0042's verdict (the "design written, not coded" row)
- Lan­ce: `./boot.sh --verify-smp` (q35, `-smp 2`, intel-iommu, e1000, AHCI disk) — **BOOT VERIFY: PASS**

## Context

ADR-0042 closed the audit's fifth gap with an honest verdict: x86 boots
the BSP only; every `*_step` in the driver stack takes `&mut` kernel
borrows, which the type system itself proves single-threaded. A real
machine (the P4 goal: bare-metal readiness) has more than one core, and
the audit asked for the modern, used-today parts of a computer. This
slice makes the second CPU REAL without breaking the single-CPU
discipline: the AP comes up, proves it is alive from Rust, and parks.

## The design (as built)

1. **The MADT gate.** The driver stack's own `MadtIrq::lapic_entries`
   count decides: fewer than 2 local-APIC entries is a loud no-op line
   (`[SMP] MADT lists N CPU(s)`), never a crash.
2. **The trampoline page at 0x8000** — the classic free window below
   the EBDA (Linux parks its own trampoline on the same page):
   - `+0x000` 16-bit real-mode stub: `cli`, zero the data segments,
     `lgdt` the in-page record, set CR0.PE, far-jump `0x0008:0x8050`.
   - `+0x050` 32-bit stub: reload DS/ES/SS/FS/GS from selector 0x10,
     set CR4.PAE, load CR3 from the record, set EFER.LME|NXE, set
     CR0.PG (masking the forbidden CD|NW combination first), far-jump
     `0x0018:0x80A0`.
   - `+0x0A0` 64-bit stub: reload the segments, load RSP from the
     RSP record (a direct-map VA), load the entry, `jmp rdx` —
     straight into Rust.
   - `+0x100` GDTR record (m16:32 — 2-byte limit, 4-byte base),
     `+0x110` CR3, `+0x120` RSP, `+0x130` entry, `+0x140` alive flag,
     `+0x150` witness byte, `+0x160` the GDT COPY (10 entries).
3. **The trampoline's OWN page tables** (three pool frames: PML4,
   PDPT, PD): PML4[0]→PDPT[0]→PD with 2-MiB leaves over 0..6 MiB
   (the trampoline + the kernel image window), plus byte-copies of
   the BSP's PML4[273] (direct map) and PML4[511] (kernel window).
   The BSP's own tables are never touched.
4. **The INIT-SIPI-SIPI sequence** through the LAPIC ICR with the
   ALL-EXCEPT-SELF shorthand (0xC): INIT (0x4500), ~10 ms, SIPI
   (delivery mode 0x600 | vector 8), ~200 µs, SIPI again.
5. **The AP's Rust entry** (`aps_entry`): writes its own `ApBlock`
   (alive/witness/magic), sets the trampoline's flag byte LAST (the
   BSP's flag read orders its block read — same-CPU program order +
   x86 TSO), then parks in a `pause` loop.
6. **The BSP's bounded wait**: ~5 s of TSC, then loud failure with the
   trampoline's own records in the log.

## The eight bugs the lane caught (the debugging arc, kept honest)

Every one of these was a real architectural finding, proven by the
QEMU `-d int,in_asm` trace before the fix:

1. **The GDTR record's limit was written with `poke32`** — four bytes
   for a two-byte field, stomping the base's low half. The AP's first
   descriptor fetch triple-faulted (three CPU-1 resets, no logged
   exception — the fault is inside the descriptor fetch itself).
2. **The GDT's physical address was computed without the +2 MiB load
   base** — the VA→PA arithmetic dropped the image window's base and
   the first dbg line printed a below-2-MiB address that is not RAM.
3. **The 32-bit stub did not reload DS/ES/SS** after the mode switch —
   the far jump loads CS only; the segments stayed at the real-mode 0
   (the NULL descriptor) and the first `mov eax,[eax]` #GP'd.
4. **CR3 was loaded before CR4.PAE** — Intel's long-mode enable order
   (SDM 9.8.5) is PAE, CR3, EFER, PG.
5. **The post-INIT CR0 carries CD|NW (0x60000000) on this machine** —
   writing CR0 with both set is the architecturally-forbidden
   combination and the `mov cr0` itself #GP'd. The stub masks them
   first.
6. **The imm32 bytes of `or eax,0x80000001` were written
   little-endian-reversed** (`00 00 00 81` = 0x81000000) — which left
   the `0f` of the following `mov cr0` as a stray opcode byte. The
   QEMU asm trace pinned it: `orl $0x81000000, %eax`.
7. **The 64-bit section at +0x90 overlapped the 73-byte 32-bit
   section's tail** (0x50..0x98) — `mov cr0` and the far jump were
   stomped by the c64 writes. The 64-bit entry moved to +0xA0.
8. **EFER.NXE was not set** — the BSP's direct-map PML4[273] entry
   carries PTE_NX (bit 63), and without NXE ANY access through it is
   a reserved-bit #PF (error 0x8; the AP died at `movq (%rax),%rsp`
   reading the RSP record at 0xffff888000008120 exactly this way).
   The stub now sets LME|NXE (0x900).

Plus two integration findings after the AP came up:

9. **The self-IPI probe starved the interrupt family**: a FIXED
   self-interrupt at the spurious vector (0xFF) parked itself in the
   ISR behind a gate that deliberately never EOIs (a REAL spurious
   vector must not be acked), blocking every lower-priority delivery
   — the LAPIC timer (vector 48) first. The boot froze right after
   `[PKG]`. The EOI'd retry then tripped the kernel's own CPL0-tick
   guard — correctly, since the step runs in CPL0 without a pause
   window. **The probe was removed**: the INIT/SIPI sequence IS the
   IPI proof that matters (the same ICR, and the AP demonstrably
   received it — it is alive). A dedicated, correctly-gated IPI lane
   belongs to the scheduler-sharing slice.
10. **The AP parks in a `pause` loop, not `hlt`**: under TCG `-smp 2`
    a CPU parked in hlt holds the round-robin token and the BSP's own
    hlt-based sleep steps (`[M3] sleep`) starve.

## The witnesses (the lane's greps)

- `[SMP] trampoline at 0x8000 (SIPI vector 0x8), AP stack top VA …`
- `[SMP] AP 1 up at CPL 0: alive=1 magic=0x00c0ffee0bad0002
  witness=0x… flag_byte=0xa5 — the trampoline reached Rust`
- `[SMP] 2 CPUs live (BSP runs the boot; the AP parks in hlt — the
  scheduler stays BSP-only this slice)`
- The lane's own `EXTRA_GREPS` pins the AP-up line, and the FULL
  verify marker set (M3, N2, ADR-0031, PKG, guard-page) still passes
  on the two-CPU machine.

## Honest scope (unchanged discipline)

The AP parks. It does not run the scheduler, take ticks, or touch the
frame pool — the `&mut` kernel-borrow discipline is untouched. No
per-CPU PML4/IDT/timer for the AP yet; no run-queue sharing; no
TLB-shootdown IPIs. Those are the scheduler-sharing slice's work, and
every README sentence about the scheduler still says "BSP". What this
slice proves is the bring-up path itself: SIPI delivery, the
real-mode-to-long-mode trampoline with its own tables, and the second
CPU executing kernel Rust — the prerequisites everything else builds
on.

## The lane's single-CPU controls

- `--verify` (pc, 1 CPU): BOOT VERIFY: PASS — no regression.
- `--verify-iso` (the bare-metal GRUB path, 1 CPU): BOOT VERIFY: PASS
  — the ramdisk, the PKG provisioning and the whole M3 set still pass
  on the real-hardware boot path.
- Host tests: 344/344 in the kernel crate; 24 result-sets green
  workspace-wide; clippy clean at `-D warnings`.

## Files

- `kernel-x86_64/src/arch/smp.rs` (new): the trampoline builder, the
  ICR writes, the AP entry, the BSP bring-up step, the layout tests.
- `kernel-x86_64/src/arch/gdt.rs`: `gdt_pa()` (the trampoline's GDTR
  record needs the physical address).
- `kernel-x86_64/src/hw.rs`: `pause_once()` (the SMP wait loops).
- `kernel-x86_64/src/arch/mod.rs`: module registration.
- `kernel-x86_64/src/drvstack/mod.rs`: the 8-frame allocation (3 page
  tables + 1 spare + the 16-KiB AP stack) and the `smp_step` call,
  gated on the MADT's CPU count, placed right after the ACPI walk.
- `boot.sh`: the `--verify-smp` lane (q35, `-smp 2`, the disk, the
  pinned AP-up grep).
