# ADR-0043: the bare-metal boot path — the GRUB ISO, the ramdisk root, and the CPUID gates

- Status: CLOSED (P4-1 + P4-1b)
- Date: 2026-11-29
- Lane: `./boot.sh --verify-iso` — **BOOT VERIFY: PASS (bare-metal ISO path)**

## Context

Every boot before this round went through QEMU's `-kernel` loader —
a development convenience that does not exist on real hardware. The
P4 goal (the audit's directive: run on a REAL machine, not a virtual
one) starts with a boot path a real BIOS can walk: SeaBIOS → GRUB →
El Torito → the multiboot stub → the 64-bit kernel. No `-kernel`
anywhere.

## The ISO (P4-1)

- The kernel ELF (the ELF32 multiboot stub with the embedded 64-bit
  kernel) is dropped in an ISO tree and booted by GRUB's `multiboot`
  command — `grub-file --is-x86-multiboot` passes it as-is.
- The El Torito boot image is `grub-mkimage -O i386-pc-eltorito` —
  the FIRST attempt used `-O i386-pc` (the DISK format), whose first
  stage reads the rest of itself with LBA disk reads the CD BIOS
  extension does not offer; SeaBIOS printed garbage and fell through
  to iPXE. The eltorito format's first stage uses the CD-specific
  BIOS extensions.
- The boot image carries an EMBEDDED early config (`grub-mkimage -c`):
  `serial`, `terminal_input/output serial console`, then
  `search --file --set=root /boot/aegis.elf` + `set prefix` + the
  jump into `normal`. Without it GRUB dropped to the `grub>` shell:
  the prefix could not be resolved before a config could be read —
  the classic chicken-and-egg. The `(cd0)` name was also wrong on
  this GRUB (2.12): the drive is `(cd)`; `search` avoids the name
  entirely.
- The toolchain runs from a local prefix (`tools/grub-root/`) — the
  dev box has no root, so grub-mkimage/xorriso and their libs are
  extracted .debs.

## The #UD finding (the real hardware-compatibility bug)

The first ISO boot died at `#UD vector=6` with splitmix64 constants
in the registers — `rdseed %rax` under kmain's entropy step. The
lane CPUs (`-cpu max`) always report RDRAND/RDSEED, so the missing
CPUID gate never fired there; the default CPU model (and any real
processor older than ~2015) executes the bare instruction and faults.
The fix: `hw::set_entropy_gates(cpuid1_ecx, cpuid7_ebx)` latches the
feature bits before the first pool mix, and `rdrand64`/`rdseed64`
refuse (return `None`) when their gate is clear — the same pattern
`set_smap_active` already uses. The gates are read at the entropy
step itself (before the N4 block that reads the words much later).

## The ramdisk root (P4-1b)

An ISO boot has no AHCI disk — the first run ended at
`[PKG] ERROR: boot provisioning failed` and `halt_forever()`. The
fix is the initrd discipline: GRUB loads the SAME ext2 image the
AHCI lanes use (`target/sdisk0.img`, built by `scripts/mkext2.py`)
as **multiboot module 0** (`module /boot/sdisk0.img` in grub.cfg —
the stub's MB_FLAGS already asked for page-aligned modules).

- `multiboot.rs` gained the pure module parser: FLAG_MODS (bit 3),
  the mods_count/mods_addr words at +20/+24, the 16-byte descriptor,
  and checked geometry (end ≥ start, start ≥ 1 MiB, the range inside
  reported low RAM). Host-tested.
- `kmain` reads module 0's words, validates them through the parser,
  and hands `[start, end)` to `ext2_over_ramdisk`.
- `ext2.rs` gained `ext2_over_ramdisk`: the SAME policy-core walk
  (part:: GPT-first, ext2:: superblock/inode/dirent) with a
  bounds-checked RAM transport instead of the AHCI READ DMA —
  hello.txt, the /bin/hello registry slot, and the whole /pkgsrc
  store (7 files). No second implementation of any structure: only
  the transport changed. The markers carry `[RD]`.
- TWO shared-buffer bugs found live on the lane: after reading an
  inode into `sec`, the root-directory block must be RE-READ before
  the next `find_dirent`/`dir_lookup` (the AHCI twin re-reads; the
  first draft of the ramdisk path did not, and both /bin/hello and
  /pkgsrc silently "went missing").

With the module served from RAM, the K22 provisioning runs whole on
the bare-metal path: all seven fixture files installed, the package
resolved, Ed25519-verified, and execve'd at CPL=3; the M3 markers,
the shell, and the guard proofs all follow — the full 330k-line boot
on the GRUB path.

## The lane

`--verify-iso` boots the ISO with `-cdrom` (no `-kernel`) on the
default CPU model — deliberately NOT `-cpu max`: the default qemu64
lacks RDRAND/RDSEED/SMEP/SMAP, exactly the population of machines
this lane exists for. The greps pin the kernel banner, the multiboot
handoff, the frame pool, the W^X proofs, and the absence of any
"unexpected fault" line. The artifact is `target/aegis.iso` —
burnable to CD/USB as-is.

## Files

- `boot.sh`: the `--iso` / `--verify-iso` modes (the mkext2 build,
  the ISO tree, the grub.cfg + early config, the grub-mkimage +
  xorriso invocation, the lane and its greps).
- `kernel-x86_64/src/multiboot.rs`: FLAG_MODS, ModInfo, parse_mod,
  mods_words (+ tests).
- `kernel-x86_64/src/kmain.rs`: the entropy gates call, the module-0
  handoff to the ramdisk walk.
- `kernel-x86_64/src/hw.rs`: `RDRAND_GATE`/`RDSEED_GATE` +
  `set_entropy_gates` (the #UD fix).
- `kernel-x86_64/src/drvstack/ext2.rs`: `ext2_over_ramdisk` (+ the
  `rd_load` transport).
- `kernel-x86_64/src/drvstack/mod.rs`: `pub(crate) mod ext2` / `acpi`
  visibility.
