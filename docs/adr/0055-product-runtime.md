# ADR-0055: R1 — the product runtime: the boot fork, PID 1's forever supervisor, the continuous schedule loop

- Status: Accepted (R1-1 / R1-2 / R1-3)
- Lane: `--verify-product` — the `[R1]` markers grep in boot.sh; the
  aliveness proof is the budget kill itself (rc=124 = still alive);
  host tests 1019 → 1020 (the cmdline token scanner).

## Context

Every boot to date was a PROOF boot: a linear walk of selftests that
ends in a deliberate guard-page #PF (a machine that halts on purpose
— a CI gate, not a product). The mission's R1 asks for the split: a
PRODUCT path that boots, checks what a deployment needs, starts PID
1, and stays alive.

## Decision

1. **The boot fork (R1-1)** — `boot_mode` word, not the cmdline.
   The obvious carrier was the multiboot cmdline
   (`aegis.product=1` via QEMU's `-append`): the scanner
   (`cmdline_has_product_token`, whole-word, bounded, host-tested)
   was built, the info flag gate wired — and the carrier proved DEAD
   on this emulator: QEMU 10.0.13 sets flag bit 2 and fills the
   `cmdline` PA field, but NEVER writes the string into guest RAM
   (verified three ways: the probe read len=0 at the PA; a full
   1 GiB in-kernel scan found no token; a QEMU-monitor scan on a
   minimal multiboot kernel found nothing either). The boot mode
   therefore rides the channel the entry address already rides: a
   link-time constant. `boot.sh` links a SECOND image
   (`aegis-boot-product.elf`) with `--defsym=product_mode=1`; the
   stub moves the word into R8 at the handoff; the naked entry
   carries it through .bss zeroing in r13; kmain forks on it. Every
   existing verify lane boots the proof image and is unchanged.

2. **PID 1's forever supervisor (R1-2)** — mode 3 of the
   ring3-init blob. The E1-2 proof ran a BUDGET (3 runs, exit); the
   product runs FOREVER: fork → child execve("/bin/sh") → parent
   blocking wait4(-1) → reap → fork again, forever. Orphan reaping
   rides the same wait4(-1) (the reparenting already points every
   orphan at PID 1). A crashed service RESTARTS (a nonzero wstatus
   respawns; the failure exits 87/88/89 name themselves only on
   kernel-side refusals). The supervisor never exits on its own.

3. **The continuous schedule loop (R1-3)** —
   `park::dispatch_forever()` (the thin wrapper over the proven
   `dispatch_next`): PID 1's eternal wait4 guarantees at least one
   parked run always exists, so the dispatcher never runs dry — the
   loop schedules every domain the supervisor forks, drains exits
   through the same teardown contract, and idles (sti+hlt) under
   sleepers. The only PID-1-exit shape is FATAL (halt loudly).

## Found live (the fork's own yield)

- **The product path needs step 10's bring-up**: the first launch
  faulted #UD at `enter_ring3`'s sysretq — EFER.SCE/STAR/LSTAR were
  never armed, because their owner sat in the proof-only step 10.
  `product_runtime` now performs the same bring-up (guarded 8-page
  syscall stack, rsp0/kstack, entry MSRs) before its first launch,
  and arms the timer AFTER the entry MSRs (the proof walk's own
  order).
- The mode-3 marker string rides the data page (every blob
  message's contract — boot.sh copies `.text.ring3` only).

## Verification

`--verify-product`: **PRODUCT BOOT: PASS (markers + aliveness)** —
the three `[R1]` markers print, `[SH] up`/`[SH] idle` CYCLE (the
respawn loop visibly working), and the machine is still fighting the
45 s budget when the TERM arrives (rc=124 — an alive machine; a
halt/crash would exit clean before it). Regression: `--verify`
**PASS** (56 s), workspace **1020/0**, fmt clean. The proof lanes
boot the unchanged proof image.

## Residuals (named)

- No explicit-shutdown path exists yet (PID 1 exits only on it —
  by design this round); a shutdown syscall + drain is a named
  next slice.
- The service is still `/bin/sh` (the exec registry's citizen);
  R4's real services arrive with the pkg path.
