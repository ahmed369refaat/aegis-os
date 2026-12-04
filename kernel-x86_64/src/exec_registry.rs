//! The execve registry (ADR-0003 v1 slice 4): the kernel's compiled-in
//! executable images, keyed by absolute path.
//!
//! execve(2) resolves `path` against THIS table, not a filesystem —
//! Phase 6 (tmpfs/devfs/procfs, the ext2 read-write mount) has not
//! landed, and the honest refusal for a path with no backing image is
//! `-ENOENT`, exactly as Linux answers a path no filesystem resolves.
//! The registry is the same "static root filesystem" the flat spawn
//! blobs have always been: kernel-owned, immutable at runtime,
//! writable by no syscall (a child cannot exec into existence an
//! image the kernel never carried). When the Phase 6 VFS arrives,
//! `resolve` becomes a VFS lookup and every other execve guarantee in
//! this slice is unchanged.
//!
//! The registry entry's `image` is the IMAGE BYTES — a full ELF64
//! file, not a flat blob: the slice-4 loader parses it
//! (`aegis_os::elf::build_exec_plan`) and maps its PT_LOADs at their
//! DECLARED vaddrs; its `layout` is the memory contract the image was
//! linked for (K22 — stack, trampoline, cage). The first entry is
//! `ring3-exec-target` — the bss-probing, entry-honoring, exit_group(11)
//! image the linux-abi lane's fork + execve + wait4 round-trip runs.

// SAFETY discipline (module-level): the ONE static-mut slot below
// (the disk-sourced exec image) is written once at boot — driver
// stack, IF=0, before any exec-capable domain exists — and read
// only afterwards; every access is documented at the site.
#![allow(unsafe_code)]
use crate::mm::user_layout::{ExecLayout, CANONICAL};
/// The exec target: ELF64, text RX at 0x400000, data RW at 0x403000
/// with the bss tail at 0x403800 (the zero-fill probe), entry
/// `_start` = 0x400000. Built by boot.sh (rustc --emit=obj + ld -T
/// exec.ld — see the script's step `[0]`).
pub const EXEC_TARGET_ELF: &[u8] = include_bytes!("../blob/ring3-exec-target.bin");

/// The registry: one entry per absolute path. Lookup is exact-match —
/// no prefix games, no wildcards; a path either names an image or it
/// does not.
///
/// K22: an entry names the image's MEMORY CONTRACT beside its bytes.
/// `CANONICAL` is the contract every earlier image is linked for (7
/// image pages below the stack's guard page, a one-page stack); the
/// package manager is `no_alloc` — every buffer is a fixed stack array
/// — and links for `SERVICE` (a 128-page cage, a 256 KiB stack). The
/// exec arm takes the stack, the trampoline, the window floor and the
/// quota pre-check from this field, never from a constant.
pub const EXEC_SH_ELF: &[u8] = include_bytes!("../blob/ring3-sh.bin");

/// The package manager (`pkg/`, K22): the `no_alloc` ring-3 image —
/// three PT_LOADs under the `SERVICE` contract (a 128-page cage, a
/// 256 KiB stack), built by boot.sh step `[0d]`, contract-checked at
/// every build (`scripts/check-pkg-image.py`) and carried in the
/// kernel's SECOND 2 MiB leaf (PA 4..6 MiB): the image that outgrew
/// the single-leaf kernel.
// P1-1 (the security round): the /bin/pkg manager image is a
// boot.sh step `[0d]` artifact — `cargo test` on a fresh clone must not
// need it. Host-test builds get a LOUD 1-page stub (its image id is
// distinct, so no exec-policy declared for the real image ever
// matches it — and the stub's plan fails the cage check anyway);
// every non-test build still requires the REAL image at compile
// time: include_bytes! stays in the cfg(not(test)) arm, so the
// bare-metal build fails LOUDLY if boot.sh step `[0d]` was skipped.
#[cfg(not(test))]
pub const EXEC_PKG_ELF: &[u8] = include_bytes!("../blob/pkg.bin");
// G2/B4: the keepalive service image (see REGISTRY above). Built by
// boot.sh [0c]; in host-test builds a 16-byte ELF-magic stub (same
// discipline as PKG — the registry's SHAPE is what tests pin).
#[cfg(not(test))]
pub const KEEPALIVE_ELF: &[u8] = include_bytes!("../blob/keepalive.elf");
#[cfg(test)]
pub const KEEPALIVE_ELF: &[u8] = &[0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
#[cfg(test)]
pub const EXEC_PKG_ELF: &[u8] = &[0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
#[cfg(test)]
const PKG_STUB_MARKER: &str =
    "TEST-ONLY stub: EXEC_PKG_ELF is NOT the real /bin/pkg image (build it with ./boot.sh or scripts/build-host-fixtures.sh)";
#[cfg(test)]
const _: () = {
    // The marker string must stay findable in the crate (grep-able in
    // test binaries) — a debug_assert keeps the constant alive without
    // a runtime cost.
    debug_assert!(!PKG_STUB_MARKER.is_empty());
};

/// One compiled-in executable: where execve finds it, its bytes, and
/// the layout it was linked for.
pub struct RegistryEntry {
    pub path: &'static str,
    pub image: &'static [u8],
    pub layout: &'static ExecLayout,
}

/// Phase 7: the registry's second citizen — the shell init execve's.
/// K22: the third is the package manager, under its own contract.
pub const REGISTRY: &[RegistryEntry] = &[
    entry("/bin/exec-target", EXEC_TARGET_ELF),
    // R11 (ADR-0071): /bin/sh rides the SHELL contract — the full
    // 34-command image (text 0x4054b8 + the guard-gapped data at
    // 0x407000) cannot fit CANONICAL's 3-page cage, and the lib's
    // guard-gap policy requires a page between the text and data
    // segments. The shell's own home: the 128-page cage with a
    // 16-page stack (the shell's own discipline — one page of line
    // buffers, SERVICE-taught headroom), see user_layout::SHELL.
    shell_entry("/bin/sh", EXEC_SH_ELF),
    service_entry("/bin/pkg", EXEC_PKG_ELF),
    // G2/B4 (the audit round): the THIRD long-lived product service
    // — the net-facing keepalive. A real ELF64 under the canonical
    // contract (the exec-target recipe): an asm heartbeat loop that
    // writes a [KA] line and sleeps 300 ms, FOREVER — it never exits
    // on its own; the mode-4 supervisor's restart policy is the only
    // thing that ever replaces it. Linked by boot.sh step [0c] into
    // blob/keepalive.elf.
    entry("/bin/keepalive", KEEPALIVE_ELF),
];

const fn entry(path: &'static str, image: &'static [u8]) -> RegistryEntry {
    RegistryEntry {
        path,
        image,
        layout: &CANONICAL,
    }
}

/// An image linked for the `SERVICE` contract (the package manager).
const fn service_entry(path: &'static str, image: &'static [u8]) -> RegistryEntry {
    RegistryEntry {
        path,
        image,
        layout: &crate::mm::user_layout::SERVICE,
    }
}

/// R11 (ADR-0071): an image linked for the SHELL contract — `/bin/sh`.
const fn shell_entry(path: &'static str, image: &'static [u8]) -> RegistryEntry {
    RegistryEntry {
        path,
        image,
        layout: &crate::mm::user_layout::SHELL,
    }
}

/// What a resolved path names: the image bytes and the contract they
/// were linked for (both `'static` — the compiled-in table, or the
/// boot-registered disk slot).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedImage {
    pub image: &'static [u8],
    pub layout: &'static ExecLayout,
}

// ── K20 (P0-3): the disk-sourced extension slot ──
//
// The registry above is compile-time: the kernel binary carries the
// bytes. P0-3's userland citizen arrives differently — the gcc-built
// ELF rides the ext2 root DISK IMAGE, and the boot READS it off the
// AHCI drive into this slot (once, at IF=0 in the driver stack,
// before the first exec-capable domain exists). One slot, fixed
// path, fixed capacity, write-once: the honest middle step
// between "the kernel binary is the filesystem" and the Phase-6 VFS
// — the bytes are real disk bytes at boot, immutable from ring 3
// after registration, and the arm answers ENOENT for every path but
// this one until the registration happened.

/// The one disk-sourced image this slot holds (the gcc userland
/// citizen). 16 KiB = the exec cage's whole extent — an image that
/// cannot fit the cage cannot fit the slot either.
pub const DISK_IMAGE_PATH: &str = "/bin/hello";
pub const DISK_IMAGE_MAX: usize = 16 * 1024;

static mut DISK_IMAGE: [u8; DISK_IMAGE_MAX] = [0; DISK_IMAGE_MAX];
static DISK_LEN: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
static DISK_INSTALLED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Register the disk image for `DISK_IMAGE_PATH`. Fails (false) when
/// the bytes are empty, over-long, or a registration already
/// happened — never silently overwritten.
pub fn register_disk_image(bytes: &[u8]) -> bool {
    use core::sync::atomic::Ordering;
    if bytes.is_empty() || bytes.len() > DISK_IMAGE_MAX {
        return false;
    }
    if DISK_INSTALLED.swap(true, Ordering::AcqRel) {
        return false; // one registration, ever
    }
    // SAFETY: the sole write happens here, once, at boot (driver
    // stack, IF=0, before any domain that could exec exists); every
    // later reader goes through `resolve`, which only reads. Single
    // CPU — no concurrent access exists to exclude.
    unsafe {
        DISK_IMAGE[..bytes.len()].copy_from_slice(bytes);
    }
    DISK_LEN.store(bytes.len(), Ordering::Release);
    true
}

/// Resolve `path` to its image bytes. `None` is `-ENOENT` at the arm.
/// The compiled-in table first, then the disk slot — a path either
/// names an image or it does not.
#[must_use]
pub fn resolve(path: &str) -> Option<&'static [u8]> {
    resolve_image(path).map(|r| r.image)
}

/// K22: resolve `path` to its image AND its memory contract — what
/// the exec arm builds the new address space from. The disk-sourced
/// image is linked for the canonical contract (it is a gcc-built
/// flat-layout citizen of the same cage).
#[must_use]
pub fn resolve_image(path: &str) -> Option<ResolvedImage> {
    use core::sync::atomic::Ordering;
    if let Some(e) = REGISTRY.iter().find(|e| e.path == path) {
        return Some(ResolvedImage {
            image: e.image,
            layout: e.layout,
        });
    }
    if path == DISK_IMAGE_PATH {
        let len = DISK_LEN.load(Ordering::Acquire);
        if !DISK_INSTALLED.load(Ordering::Acquire) || len == 0 {
            return None;
        }
        // SAFETY: the buffer was written once at registration (before
        // any exec-capable domain existed) and never written again;
        // the length is published after the bytes (Release/Acquire).
        // The slice borrows a static — read-only for the boot's life.
        let image = unsafe {
            core::slice::from_raw_parts(core::ptr::addr_of!(DISK_IMAGE) as *const u8, len)
        };
        return Some(ResolvedImage {
            image,
            layout: &CANONICAL,
        });
    }
    None
}

/// K20 (P0-3): is the disk image for `DISK_IMAGE_PATH` installed?
#[must_use]
pub fn disk_image_installed() -> bool {
    DISK_INSTALLED.load(core::sync::atomic::Ordering::Acquire)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_registry_resolves_exact_paths_only() {
        assert!(resolve("/bin/exec-target").is_some());
        // No prefix games, no trailing-slash mercy, no directories.
        assert!(resolve("/bin").is_none());
        assert!(resolve("/bin/exec-target/").is_none());
        assert!(resolve("exec-target").is_none());
        assert!(resolve("").is_none());
    }

    #[test]
    fn the_embedded_image_plans_as_a_valid_exec() {
        // The strongest registry test there is: the EMBEDDED bytes
        // (exactly what exec_tables will parse in the kernel) plan
        // through the slice-4 loader — the entry inside a PT_LOAD,
        // page-congruent offsets, no W+X, no overlap, cage-shaped.
        let plan = aegis_os::elf::build_exec_plan(EXEC_TARGET_ELF)
            .expect("the embedded target must be a loadable ELF");
        assert_eq!(plan.entry, 0x400000);
        assert_eq!(plan.n_segments, 2);
        assert!(plan.segments[0].executable && !plan.segments[0].writable);
        assert!(plan.segments[1].writable && !plan.segments[1].executable);
        assert_eq!(plan.map_bytes, 2 * 4096);
        // The bss probe's byte lies in the RW segment's memsz tail,
        // beyond filesz — the zero-fill contract has a real byte to
        // honor at 0x403800.
        let d = &plan.segments[1];
        assert!(d.vaddr + d.filesz <= 0x403800 && 0x403800 < d.vaddr + d.memsz);
    }
}

/// The scratch ownership tag the SYS_EXEC arm builds the new image
/// under while the old image's frames are still live: free-by-owner
/// id (the old image) cannot reach scratch-tagged frames, and after
/// the handover the finished image re-tags to the domain
/// (`FramePool::retag_owner`). Exec is single-CPU one-at-a-time;
/// the tag never collides with a domain id (the domain table is far
/// smaller than 0x5AFE_0000).
pub const EXEC_SCRATCH_OWNER: u32 = 0x5AFE_0E0E;

#[cfg(test)]
mod adr0032_tests {
    use super::*;

    /// ADR-0032 section B: alias paths canonicalize to one registry
    /// entry, and the resolved image carries ONE identity — the
    /// declared policy cannot be dodged by spelling.
    #[test]
    fn aliases_canonicalize_to_the_same_image_and_identity() {
        let canon = |input: &str| -> String {
            let mut out = [0u8; 64];
            let n = aegis_os::proc::canonicalize_path(input, &mut out).expect("canonical");
            core::str::from_utf8(&out[..n]).unwrap().to_string()
        };
        assert_eq!(canon("//bin/./sh"), "/bin/sh");
        assert_eq!(canon("/bin/../bin/sh"), "/bin/sh");
        assert_eq!(canon("/bin//exec-target/"), "/bin/exec-target");
        // The canonical paths resolve to the same bytes, hence the
        // same identity — one policy entry for every spelling.
        assert_eq!(
            aegis_os::proc::image_id(resolve(&canon("//bin/./sh")).unwrap()),
            aegis_os::proc::image_id(EXEC_SH_ELF)
        );
        assert_eq!(
            aegis_os::proc::image_id(resolve(&canon("/bin/../bin/exec-target")).unwrap()),
            aegis_os::proc::image_id(EXEC_TARGET_ELF)
        );
        // Different bytes, different identity — a policy declared for
        // one never applies to the other.
        assert_ne!(
            aegis_os::proc::image_id(EXEC_SH_ELF),
            aegis_os::proc::image_id(EXEC_TARGET_ELF)
        );
    }
}

/// ADR round N2 (the exec image quota): the typed refusal of the
/// pure pre-check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecQuotaError {
    /// The image's mapped pages + stack + trampoline exceed the
    /// caller's LIVE quota. Checked before the point of no return —
    /// zero side effects (the old image keeps running, the mask
    /// untouched, no frame spent).
    OverQuota { need: usize, quota: usize },
}

/// ADR round N2: can this image exec under this quota? Pure
/// arithmetic, host-tested: `map_bytes` is the plan's page-rounded
/// byte count; the stack and trampoline pages ride with every image.
pub fn exec_quota_check(
    map_bytes: u64,
    stack_pages: usize,
    trampoline_pages: usize,
    quota_pages: usize,
) -> Result<(), ExecQuotaError> {
    // Checked end to end: a hostile map_bytes near u64::MAX must
    // refuse, never wrap.
    let image_pages = map_bytes
        .checked_add(4095)
        .and_then(|rounded| rounded.checked_div(4096))
        .ok_or(ExecQuotaError::OverQuota {
            need: usize::MAX,
            quota: quota_pages,
        })?;
    let need = image_pages as usize + stack_pages + trampoline_pages;
    if need > quota_pages {
        return Err(ExecQuotaError::OverQuota {
            need,
            quota: quota_pages,
        });
    }
    Ok(())
}

#[cfg(test)]
mod n2_tests {
    /// G2/B4 (the audit round): the REAL keepalive.elf (the blob
    /// boot.sh/fixtures builds — NOT the cfg(test) stub) must pass the
    /// full exec shape: the loader's plan, the canonical cage, and a
    /// fresh-domain spawn through the real policy gate. This is the
    /// host mirror of the product lane's third-service execve.
    #[test]
    fn the_real_keepalive_image_loads_and_fits_the_canonical_cage() {
        // Host tests run from the crate dir; the blob is the PARENT's.
        let elf = std::fs::read("../kernel-x86_64/blob/keepalive.elf")
            .expect("boot.sh/fixtures must have built blob/keepalive.elf");
        let plan = aegis_os::elf::build_exec_plan(&elf)
            .unwrap_or_else(|e| panic!("keepalive.elf must load: {e:?}"));
        assert!(
            crate::mm::user::exec_cage_check(&plan, &crate::mm::user_layout::CANONICAL).is_ok(),
            "keepalive must fit the canonical cage"
        );
    }

    use super::*;

    /// The round's exact numbers: a 20-page image.
    const P20: u64 = 20 * 4096;

    #[test]
    fn a_20_page_image_fits_quota_64() {
        assert_eq!(exec_quota_check(P20, 1, 1, 64), Ok(()));
        // The boundary is exact: need = 22.
        assert_eq!(exec_quota_check(P20, 1, 1, 22), Ok(()));
    }

    #[test]
    fn a_20_page_image_is_refused_under_quota_8() {
        assert_eq!(
            exec_quota_check(P20, 1, 1, 8),
            Err(ExecQuotaError::OverQuota { need: 22, quota: 8 })
        );
        // One page short is still refused.
        assert_eq!(
            exec_quota_check(P20, 1, 1, 21),
            Err(ExecQuotaError::OverQuota {
                need: 22,
                quota: 21
            })
        );
    }

    #[test]
    fn a_hostile_map_bytes_refuses_instead_of_wrapping() {
        assert_eq!(
            exec_quota_check(u64::MAX, 1, 1, 64),
            Err(ExecQuotaError::OverQuota {
                need: usize::MAX,
                quota: 64
            })
        );
    }

    /// Every compiled-in image, checked against ITS OWN contract: the
    /// plan fits its cage, and image + the contract's overhead fit the
    /// quota the boot runs it under (service 256 for the canonical
    /// citizens, the package manager's own 192 for the service one). A
    /// new registry entry is covered the moment it is added.
    #[test]
    fn the_real_registry_images_pass_their_own_spawn_footprints() {
        use crate::mm::user_layout::CANONICAL;
        // P1-1: the /bin/pkg entry is the loud TEST-ONLY stub in host
        // builds — its cage/quota proof belongs to the boot lane that
        // has the REAL image (boot.sh greps it); skipping it here is
        // not a coverage hole, it is the documented split.
        // G2/B4: /bin/keepalive rides the SAME split (its ELF is a
        // build product; host builds carry the 16-byte stub).
        for entry in REGISTRY
            .iter()
            .filter(|e| e.path != "/bin/pkg" && e.path != "/bin/keepalive")
        {
            let plan = aegis_os::elf::build_exec_plan(entry.image)
                .unwrap_or_else(|e| panic!("{} must be a loadable ELF: {e:?}", entry.path));
            assert!(
                crate::mm::user::exec_cage_check(&plan, entry.layout).is_ok(),
                "{} must fit its own cage ({:?})",
                entry.path,
                entry.layout
            );
            let quota = if entry.layout == &CANONICAL {
                aegis_os::profile::service_profile().quota_pages
            } else {
                aegis_os::profile::package_manager_profile().quota_pages
            };
            assert!(
                exec_quota_check(plan.map_bytes, entry.layout.stack_pages, 1, quota).is_ok(),
                "{} must exec under the quota its boot gives it ({quota})",
                entry.path
            );
            assert_eq!(
                resolve_image(entry.path),
                Some(ResolvedImage {
                    image: entry.image,
                    layout: entry.layout
                }),
                "{} resolves to itself",
                entry.path
            );
        }
    }
}
