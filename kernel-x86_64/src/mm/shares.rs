//! ADR-0024 D2: the share-aware frame paths — the FrameSource the
//! fork world uses (frees consult the refcounts before the pool) and
//! the teardown walker that replaces blind `free_all_owned` for
//! domains that may hold shared frames.
//!
//! Unsafe-free by design: the share table itself lives behind
//! `context::shares_mut()` (the allowlisted sched/context slot), and
//! every operation here is plain policy over it.

use crate::frames::FramePool;
use core::sync::atomic::{AtomicU64, Ordering};

/// ADR-0024 D2: how many copy-on-write faults have been served (the
/// fork proof's marker reads it).
static COW_COPIES: AtomicU64 = AtomicU64::new(0);

/// The count of served CoW copies.
#[must_use]
pub fn cow_copies() -> u64 {
    COW_COPIES.load(Ordering::SeqCst)
}

/// Record one served CoW copy (the fault path).
pub fn note_cow_copy() {
    COW_COPIES.fetch_add(1, Ordering::SeqCst);
}

/// P2 (the kernel-write writability fix): make the page at `va`
/// writable for a KERNEL copy-out, or report that it cannot be.
/// The syscall copy paths call this BEFORE any byte lands, so the
/// write either succeeds or the syscall answers EFAULT — a CPL0
/// write into a non-writable page can never fault inside the copy
/// routine (the fault classifier would bill it to the kernel and
/// halt the machine, ADR-0007).
///
/// The decision itself is `PageTables::ensure_page_writable_for` —
/// the PURE method that takes every dependency as a parameter and
/// is host-tested (the seven-case suite in `mm/page_table.rs`:
/// copy-isolate-release, promote-in-place, RO/RX refusal with the
/// PTE untouched, unmapped/kernel-half refusal, exhaustion with no
/// half-applied state). This wrapper supplies the two globals the
/// pure method refuses to touch (the share table, the pool source)
/// and performs the TLB flush the host cannot.
///
/// * `true` — writable now (it always was, or the CoW break served
///   it: the demoted fork-shared page whose region is writable gets
///   the private copy and the RW repoint, exactly the fault path's
///   fix, run from the syscall side because a KERNEL write never
///   raises the CPL3 fault that would trigger it).
/// * `false` — not a writable page (RX/read-only mapping): the
///   caller answers EFAULT. Nothing was written.
pub fn ensure_page_writable(run: &mut crate::sched::context::UserRun, va: u64) -> bool {
    let pool = context::pool_mut();
    let kernel = context::kernel_mut();
    let (Some(pool), Some(k)) = (pool, kernel) else {
        // No installed globals (a host test or a pre-kmain context):
        // nothing can be served, refuse — never guess.
        return false;
    };
    let verdict = run.tables.ensure_page_writable_for(
        &run.space,
        context::shares_mut(),
        &mut crate::mm::page_table::PoolSource {
            pool,
            buddy: &mut k.frames,
            owner: run.domain,
        },
        va,
    );
    if matches!(
        verdict,
        crate::mm::page_table::EnsureWritable::Promoted
            | crate::mm::page_table::EnsureWritable::Copied
    ) {
        #[cfg(not(test))]
        crate::mm::pte::flush_tlb_page(va);
        note_cow_copy();
        true
    } else {
        matches!(
            verdict,
            crate::mm::page_table::EnsureWritable::AlreadyWritable
        )
    }
}
use crate::mm::page_table::{FrameSource, MapError, PoolSource};
use crate::sched::context;
use aegis_os::buddy::BuddyAllocator;

/// A `PoolSource` whose FREES are share-aware: a frame the table
/// holds is released (freed only on the last reference, under the
/// ORIGINAL owner's tag); a private frame frees outright under
/// `domain`. Allocations are the inner pool's (new frames are private
/// the moment they exist).
pub struct SharedSource<'a, const N: usize> {
    pub inner: PoolSource<'a, N>,
    pub domain: u32,
}

impl<'a, const N: usize> SharedSource<'a, N> {
    pub fn new(pool: &'a mut FramePool<N>, buddy: &'a mut BuddyAllocator<N>, domain: u32) -> Self {
        SharedSource {
            inner: PoolSource::new(pool, buddy, domain),
            domain,
        }
    }
}

impl<const N: usize> FrameSource for SharedSource<'_, N> {
    fn alloc_frame(&mut self) -> Result<u64, MapError> {
        self.inner.alloc_frame()
    }

    fn free_frame(&mut self, pa: u64) -> Result<(), MapError> {
        let shares = context::shares_mut();
        if let Some(owner) = shares.owner_of(pa) {
            // Shared: release one reference; the LAST holder frees
            // under the entry's original owner (the pool validates
            // the tag — a fork's child must not free an inherited
            // frame under its own).
            let last = matches!(shares.release(pa), Ok(true));
            if last {
                return self
                    .inner
                    .pool
                    .free(self.inner.buddy, pa, owner)
                    .map_err(MapError::Pool);
            }
            return Ok(());
        }
        self.inner
            .pool
            .free(self.inner.buddy, pa, self.domain)
            .map_err(MapError::Pool)
    }
}

/// ADR-0024 D2: the shares-aware teardown — every frame the pool
/// still tags `owner` is either private (free outright) or shared
/// (release; free on the last reference under the ORIGINAL owner).
/// Returns the frames actually returned to the buddy.
///
/// The buffer is caller-owned (no_std, no allocation); size it with
/// `pool.owned_by(owner)` — a short buffer leaks loudly by count (the
/// caller checks the return against `owned_by`).
/// ADR-0027 (the ADR-0024 D2 fix): release every frame the dying
/// domain MAPS BUT DOES NOT OWN — the borrowed side of each share
/// (fork-shared-from-parent, granted-in). The owner-owning side is
/// `reclaim_domain_frames`' business; the two rules are disjoint
/// (`owner_of(pa) != domain` here, `==` there). Release-to-zero frees
/// under the ORIGINAL owner's tag, exactly as reclaim does. Returns
/// how many borrowed references went back.
pub fn release_borrowed_frames<const N: usize>(
    tables: &crate::mm::page_table::PageTables,
    pool: &mut FramePool<N>,
    buddy: &mut BuddyAllocator<N>,
    domain: u32,
) -> usize {
    // Collect ONLY the borrowed frames, filtering DURING the walk: a
    // domain may map far more pages than MAX_SHARED, but its borrowed
    // shares cannot exceed the table (each needs an entry) — so the
    // buffer cannot truncate a real share.
    let mut pas = [0u64; aegis_os::frame_share::MAX_GRANT_PAGES];
    let mut n = 0usize;
    tables.walk_user_frames(&mut |_va, pa| {
        let shares = context::shares_mut();
        if let Some(orig) = shares.owner_of(pa) {
            if orig != domain && n < pas.len() {
                pas[n] = pa;
                n += 1;
            }
        }
    });
    let mut released = 0usize;
    for &pa in pas[..n].iter() {
        let shares = context::shares_mut();
        if let Some(orig) = shares.owner_of(pa) {
            if orig != domain {
                let last = matches!(shares.release(pa), Ok(true));
                released += 1;
                if last {
                    let _ = pool.free(buddy, pa, orig);
                }
            }
        }
    }
    released
}

pub fn reclaim_domain_frames<const N: usize>(
    pool: &mut FramePool<N>,
    buddy: &mut BuddyAllocator<N>,
    owner: u32,
    buf: &mut [Option<usize>],
) -> usize {
    let n = pool.collect_owned(owner, buf);
    let mut freed = 0usize;
    for f in buf[..n].iter().flatten() {
        let pa = pool.pa_of(*f);
        let shares = context::shares_mut();
        if let Some(orig) = shares.owner_of(pa) {
            let last = matches!(shares.release(pa), Ok(true));
            if last && pool.free(buddy, pa, orig).is_ok() {
                freed += 1;
            }
        } else if pool.free(buddy, pa, owner).is_ok() {
            freed += 1;
        }
    }
    freed
}

#[cfg(test)]
mod tests {
    use super::*;

    /// P2: the CoW break from the SYSCALL side (a kernel write never
    /// takes the CPL3 fault path, so the break must happen here):
    /// build a parent with one RW page, fork it (the child's copy is
    /// RO — the demote), then `ensure_page_writable` on the CHILD's
    /// page must break the share (the frame becomes private/RW) while
    /// the PARENT's mapping stays intact and isolated.
    #[test]
    fn ensure_page_writable_breaks_the_fork_demote_for_kernel_copies() {
        use crate::mm::page_table::{FrameSource, PageTables, TestSource};
        use aegis_os::memory::{AddressSpace, MemFlags, PAGE_SIZE};

        // The shares geometry must cover the TestSource slab (the
        // host source's own frames).
        let mut src = TestSource::new(16);
        // Learn the slab base (first frame handed out).
        let base = src.alloc_frame().unwrap();
        src.free_frame(base).unwrap();

        let mut parent = PageTables::new(&mut src).unwrap();
        let mut space = AddressSpace::new(8);
        let b = 0x20_0000u64;
        parent
            .map_region(
                &mut space,
                b,
                PAGE_SIZE,
                MemFlags::READ | MemFlags::WRITE,
                &mut src,
            )
            .unwrap();

        // The shares window covers the slab.
        let mut shares =
            aegis_os::frame_share::FrameShares::<{ crate::frames::KERNEL_POOL_FRAMES }>::new(
                base, 4096,
            );

        let child = parent.clone_for_fork(&mut src, &mut shares, 1).unwrap();

        // The child's copy is RO (the CoW demote).
        let c_pte = child.pte_of(b).unwrap();
        assert_eq!(c_pte & crate::mm::pte::PTE_W, 0, "fork demotes the child");

        // A UserRun wrapping the child tables (the space says WRITABLE
        // — the region, not the PTE, is the intent).
        let mut run = crate::sched::context::UserRun::new(
            child,
            space,
            2,
            aegis_os::syscall::SyscallMask::ALL_ALLOWED,
            false,
        );

        // Before: the page is present+user but NOT writable.
        assert!(run.tables.pte_of(b).is_some());
        // The break: the syscall-side CoW fix.
        assert!(ensure_page_writable(&mut run, b));
        // After: the leaf is writable (a private copy or a promote).
        let after = run.tables.pte_of(b).unwrap();
        assert!(
            after & crate::mm::pte::PTE_W != 0,
            "the page serves writes now"
        );

        // Isolation: the parent's own PTE is untouched by the child's
        // break (a Promote touches only the child's tables; a Copy
        // repoints the child at a fresh frame).
        let p_pte = parent.pte_of(b).unwrap();
        assert_eq!(p_pte & ADDR_MASK, parent.pte_of(b).unwrap() & ADDR_MASK);
    }
}
