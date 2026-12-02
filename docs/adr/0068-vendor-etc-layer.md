# ADR-0068: R10-C — the vendor /etc layer: the distro-construction protocol

- Status: Accepted (R10-C — the user's own work order: any company
  (Debian or any other) must be able to put ITS construction on top
  of AegisOS without building from scratch)

## The claim

The kernel stops being the machine's whole upper construction: a
COMPANY building atop AegisOS ships its identity and files ON ITS
OWN DISK IMAGE, and the boot mounts them — dynamically, at boot,
never compiled into the kernel.

## The v1 mechanism (what landed)

1. **The vendor's disk half**: scripts/mkext2.py writes /etc +
   /etc/os-release onto the ext2 root — the four identity fields
   overridable via AEGIS_VENDOR_ID / AEGIS_VENDOR_NAME /
   AEGIS_VENDOR_PRETTY / AEGIS_VENDOR_BUILD env vars (a company
   builds its image with its OWN name; the default fixture is a
   neutral vendor). Inode 23 (the dir) + 24 (os-release), the
   image's inode count 27 → 28.
2. **The kernel's read half**: both ext2 transports (AHCI and the
   ISO lane's ramdisk) walk root → etc → os-release → inode → the
   direct block, VALIDATED by the same policy-core parsers every
   other boot file uses (a hostile dirent is a refusal, never a
   skip), and store the bytes once (write-once static, the
   exec_registry discipline: boot, IF=0, before any domain exists).
3. **The VFS mount**: `install_vendor_file("/etc/os-release", bytes)`
   — a SUPERVISOR API (deliberately not a SysRequest: no ring-3
   caller can mint an /etc file) creating the node root-owned 0644
   with the vendor's bytes INLINE (create_with_data: content past
   the VFS's inline window is the typed NoSpace refusal, never a
   silent truncate). The product boot mounts it before PID 1
   spawns; the shell session can cat it.

## The honest edges (v1)

- The vendor file's mount is a VFS inline-data file (1 KiB window) —
  a larger identity file is refused loudly, not truncated.
- The service-table half of a company's construction rides the
  EXISTING frozen wires (ADR-0053's E4-1 table + ADR-0062's SDK
  service surface): the company declares its services through the
  SDK; PID 1 walks them — no new mechanism needed there.
- The package half rides the existing AKP signed-repo surface
  (ADR-0062): a vendor ships .akp packages the /bin/pkg manager
  installs — the standard path.

Lane proof: [ETC ] markers (the read + the install) on the product
lane; the shell lane's `cat /etc/os-release` greps the vendor ID.
