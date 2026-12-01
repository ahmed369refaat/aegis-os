# ADR-0060: R6-A — v1 boots BIOS/ISO only; the UEFI stub is deliberately deferred

- Status: Accepted (R6 — the launch-shape decision for v1, recorded
  BEFORE any vendor asks; the honest cost of a premature UEFI path is
  measured below)
- Scope: the boot firmware story of the v1 launch image. Nothing in
  this ADR reopens any kernel path: both live boot lanes enter the
  kernel in the same machine state, so a future UEFI loader is an
  ADDITION beside the BIOS pair, not a rework under them.

## The two live boot paths (what v1 actually ships)

1. **QEMU `-kernel` (the dev lanes):** the kernel links as ELF64 but
   boots through `boot-x86_64/stub.S` — a tiny ELF32 multiboot-v1
   image (`.incbin` on the 64-bit blob at its 2 MiB base) that gets
   loaded at 1 MiB and entered in 32-bit protected mode with the
   multiboot handoff registers. QEMU's `-kernel` loader accepts
   exactly this shape (it refuses ELF64: "Cannot load x86-64 image,
   give a 32bit one" — the reason the stub exists).
2. **Bare-metal ISO (ADR-0043, `boot.sh --iso` / `--verify-iso`):**
   GRUB i386-pc-eltorito, El Torito BIOS emulation, `-no-emul-boot`,
   the same ELF32 stub as the multiboot kernel — the "no QEMU
   `-kernel` anywhere" property ADR-0043 was written for.

Both paths hand the kernel the SAME state: protected mode, the
multiboot info pointer, a loaded image at a known base. The kernel
has no idea which loader ran.

## Why no UEFI stub in v1 (the honest engineering reasons)

1. **The kernel needs nothing from it.** A UEFI boot would deliver the
   same entry state the stub already builds by hand (the stub's own
   comment: pure machine-state setup, no data interpretation). A UEFI
   stub would duplicate the stub's job with a second trust base —
   EDK2/GNU-EFI headers, the boot-services environment, a PE/COFF
   image — for zero new kernel capability.
2. **The security model would grow, not shrink.** The stub is ~300
   lines of commented assembly with no logic. A UEFI application
   pulls in a firmware vendor's runtime services (the very surface
   the security model drives to a minimum elsewhere: unclaimed
   devices fail closed, broker-owned IRTEs, the policy gate). An
   attacker with a UEFI boot-services hook has a richer pre-kernel
   environment than a BIOS MBR/El Torito one. Launching v1 through
   the SMALLER trust base is the conservative choice.
3. **The bare-metal population this lane exists for.** ADR-0043's
   found-live lesson: the `--verify-iso` lane deliberately runs the
   default `qemu64` CPU (no RDRAND/RDSEED/SMEP/SMAP) — exactly the
   population of older hardware this lane exists for; a #UD shipped
   because someone assumed "modern" features. That population boots
   BIOS. UEFI-only vendors are a v2 conversation once a real one
   asks.
4. **The cost was already measured, not guessed.** The El Torito
   chicken-and-egg (embedded early config, the prefix resolution
   loop) cost a full debugging session in ADR-0043. A UEFI path adds
   OVMF-image provenance (which firmware binary, signed by whom —
   the same trust question this repo already refuses to hand-wave
   for QEMU builds) on top of that class of problem.

## What a v2 UEFI stub would look like (the entry is already open)

The multiboot handoff registers (RDI magic, RSI info, RDX TSC) and
the stub's page-table bring-up stay byte-identical; a UEFI loader
would be a sibling of `stub.S` that exits boot services and jumps to
the same entry with the same register contract. The kernel-side
contract is frozen at exactly that shape by this ADR.

## The v1 launch statement

**v1 boots BIOS/ISO only.** The dev lanes use `-kernel` (the ELF32
stub); the launch image is the ADR-0043 ISO (GRUB eltorito, real
BIOS path, `--verify-iso` green). UEFI boot is a documented,
entry-open v2 item — not an accidental omission.

## Found-live (R6-D + this session's fix): the lane's red was OURS, not the environment's

The `--verify-iso` lane went red after round R1 and stayed red
through R6-D. The R6-D session first mis-diagnosed it as a
sandbox-grub problem (a mixed u2/u4 tree after a re-download —
the theory is RETRACTED below); the next session found the REAL
root cause by diffing the green round: **`stub.S`'s MB_FLAGS**.

Round R1 changed `MB_FLAGS` from `0x3` to `0x7` to request the
cmdline (the product token). But bit 2 in the ORIGINAL multiboot-1
spec is **"want video mode info"** — and GRUB honors it literally:
at `multiboot /boot/aegis.elf` it tries to set a graphical VGA
mode. Under `-display none` there is no video device to configure,
so GRUB errors `unsupported graphical mode type -1996484592` and
NEVER LOADS the kernel — the follow-on `you need to load the
kernel first` at `boot`. QEMU's own `-kernel` loader ignores the
bit entirely, which is exactly why the main `--verify` lane stayed
green while the BIOS/GRUB path died: the bug lived ONLY on the
real-firmware lane.

The fix: `MB_FLAGS 0x7 -> 0x3` (bit 2 CLEAR). The cmdline carrier
was already DEAD by R1's own finding (the stub's own comment:
QEMU never writes the -append string into guest RAM) — the boot
mode travels the `product_mode` defsym constant — so the bit
carried nothing and cost the whole BIOS boot path.

After the fix, three lanes verified green on the same tree:
`--verify-iso` BOOT VERIFY: PASS (bare-metal ISO path),
`--verify` PASS, and `--verify-product` PASS (the defsym carrier
unaffected).

RETRACTED (the earlier, wrong theory): the mixed u2/u4 grub-tree
diagnosis. The grub tree WAS mixed (u4 mkimage + u2 normal.mod —
`strings normal.mod` pinned it), but that mixing was cosmetic:
replacing it with the old u4 tree changed nothing (the error was
byte-identical). Recorded here because a retracted diagnosis is
part of the trail: the evidence that killed it was `grub-file
--is-x86-multiboot` accepting the kernel and the menu rendering
over serial — GRUB itself was fine; the header bit was not.
