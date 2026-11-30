//! ADR-0022: the process table — the Unix lifecycle layer over the
//! domain table.
//!
//! - **Pids never repeat within a boot**: a monotonic counter starting
//!   at [`FIRST_DYNAMIC_PID`][crate::proc::FIRST_DYNAMIC_PID]
//!   (supervisor-created static domains keep
//!   small ids; PID 1 is init by convention). A stale wait/kill
//!   handle therefore fails closed FOREVER instead of hitting an
//!   unrelated successor — monotonic ids replace generation counters.
//! - **A meta slot exists for every process, living or zombie**: the
//!   domain table bounds concurrency, the meta table bounds
//!   live+un-reaped (the slot a zombie holds is the slot a new child
//!   cannot take).
//! - **Orphans reparent to init** (PID 1); with no living init there
//!   is no reaper, so exits DISCARD their status instead of leaking a
//!   zombie no one can ever wait for.
//!
//! All of it is pure bookkeeping over `Copy` data in fixed arrays —
//! host-testable, `#![forbid(unsafe_code)]` intact.

use crate::syscall::SyscallMask;

/// PID 1 by convention: the process orphans reparent to.
pub const INIT_PID: u32 = 1;
/// Supervisor-created static domains live below this; the monotonic
/// allocator starts here.
pub const FIRST_DYNAMIC_PID: u32 = 100;
/// Living + zombie processes: bounded by the domain table.
pub const MAX_PROCS: usize = crate::MAX_DOMAINS;
/// Entries in the exec policy table (ADR-0022 D5). K20 (P0-1):
/// 16 -> 32 — one declared surface per registry image plus room for
/// third-party binaries (P0-3 makes the registry path real).
pub const MAX_EXEC_ENTRIES: usize = 32;

/// How a process ended. `code` is the raw wait status word's payload
/// (the exit code, or the signal number for kills).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitReason {
    Normal,
    Killed(u8),
    Fault { vector: u8 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExitStatus {
    pub code: u32,
    pub reason: ExitReason,
}

impl ExitStatus {
    #[must_use]
    pub const fn normal(code: u32) -> Self {
        ExitStatus {
            code,
            reason: ExitReason::Normal,
        }
    }

    #[must_use]
    pub const fn killed(sig: u8) -> Self {
        ExitStatus {
            code: sig as u32,
            reason: ExitReason::Killed(sig),
        }
    }

    #[must_use]
    pub const fn fault(vector: u8) -> Self {
        ExitStatus {
            code: vector as u32,
            reason: ExitReason::Fault { vector },
        }
    }
}

/// One process's lifecycle record. `exit: None` = alive; `Some` =
/// zombie (domain gone, status waiting for a parent's wait).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcMeta {
    pub pid: u32,
    /// The parent's pid (0 = parentless: supervisor-created with no
    /// init alive, or detached because no reaper exists).
    pub parent: u32,
    pub exit: Option<ExitStatus>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcError {
    /// The domain or meta table is full.
    TooManyProcesses,
    /// The monotonic pid counter is exhausted (typed refusal, never a
    /// wraparound).
    PidExhausted,
    /// The parent's per-profile child limit is reached.
    TooManyChildren { limit: u16 },
    /// No live process with this pid.
    UnknownProcess(u32),
    /// ADR-0022 D2: the spawn request is wider than the parent's
    /// CURRENT state (fail closed; counted as an escalation attempt).
    ProfileEscalation,
    /// fd_map entry with an out-of-range or duplicated child fd.
    FdMapInvalid { fd: u8 },
    /// fd_map entry whose parent fd is not open.
    FdNotOpen(u8),
    /// wait: the caller has no children at all (ECHILD).
    NoChildren,
    /// wait: children exist but none has exited yet (EAGAIN / would
    /// block — the pure core never blocks; the kernel runtime does).
    WouldBlock,
    /// wait: that pid is not a child of the caller.
    NotAChild(u32),
    /// fork/exec on a quarantined process: its surface is exit-only.
    Quarantined(u32),
    /// The exec policy table is full.
    PolicyTableFull,
    /// E2-3/ADR-0053: a malformed service spec (empty/over-long
    /// path, zero budget, or a truncated/tampered table image).
    InvalidServiceSpec,
    /// E2-3/ADR-0053: the service table's fixed buffer is full.
    ServiceTableFull,
    /// E4-1/ADR-0053: the declared dependency graph has a cycle (or
    /// a self-dep) — the table can never run, in any order.
    ServiceCycle,
}

/// The process table: pid allocator + meta slots.
impl Default for ProcTable {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone)]
pub struct ProcTable {
    next_pid: u32,
    metas: [Option<ProcMeta>; MAX_PROCS],
}

impl ProcTable {
    pub const fn new() -> Self {
        ProcTable {
            next_pid: FIRST_DYNAMIC_PID,
            metas: [None; MAX_PROCS],
        }
    }

    /// Allocate the next never-reused pid. Typed refusal at the end
    /// of the counter — the one honest answer to a 4-billion-process
    /// boot.
    pub fn alloc_pid(&mut self) -> Result<u32, ProcError> {
        if self.next_pid == u32::MAX {
            return Err(ProcError::PidExhausted);
        }
        let pid = self.next_pid;
        self.next_pid += 1;
        Ok(pid)
    }

    /// The next pid the allocator would hand out (test visibility).
    #[must_use]
    pub fn peek_pid(&self) -> u32 {
        self.next_pid
    }

    /// Insert a meta; refuses when every slot is held by a living
    /// process or a zombie.
    pub fn insert(&mut self, meta: ProcMeta) -> Result<(), ProcError> {
        for slot in &mut self.metas {
            if slot.is_none() {
                *slot = Some(meta);
                return Ok(());
            }
        }
        Err(ProcError::TooManyProcesses)
    }

    #[must_use]
    pub fn get(&self, pid: u32) -> Option<ProcMeta> {
        self.metas.iter().flatten().find(|m| m.pid == pid).copied()
    }

    /// Remove a meta (a reaped zombie, a supervisor destroy, or a
    /// discarded orphan). Returns what was removed.
    pub fn remove(&mut self, pid: u32) -> Option<ProcMeta> {
        for slot in &mut self.metas {
            if matches!(slot, Some(m) if m.pid == pid) {
                return slot.take();
            }
        }
        None
    }

    /// Mutate a meta in place (reparenting, status recording).
    pub fn get_mut(&mut self, pid: u32) -> Option<&mut ProcMeta> {
        self.metas.iter_mut().flatten().find(|m| m.pid == pid)
    }

    #[must_use]
    pub fn count(&self) -> usize {
        self.metas.iter().flatten().count()
    }

    /// How many children (living + zombie) `parent` holds — the
    /// max_children limit counts both, so an un-reaped zombie still
    /// occupies its parent's budget.
    #[must_use]
    pub fn children_count(&self, parent: u32) -> usize {
        self.metas
            .iter()
            .flatten()
            .filter(|m| m.parent == parent)
            .count()
    }

    /// Every meta whose parent is `parent`, in slot order.
    pub fn children_of(&self, parent: u32) -> impl Iterator<Item = ProcMeta> + '_ {
        self.metas
            .iter()
            .flatten()
            .filter(move |m| m.parent == parent)
            .copied()
    }
}

/// ADR-0022 D5: an executable's declared surface — the init-owned
/// policy table that decides what a binary may keep across execve.
/// ADR-0032 section B: entries are keyed by IMAGE IDENTITY — a 64-bit
/// content hash of the registry image (`image_id`) — never by a path
/// string: aliases of the same bytes resolve to the same entry, and
/// different bytes never inherit a policy they did not declare.
/// Unlisted images get no entry here; the caller inherits its own
/// monitor mode (the exec ratchet) and the app-default surface
/// intersected with its live mask.
#[derive(Clone, Copy)]
pub struct ExecPolicyEntry {
    pub image_id: u64,
    pub mask: SyscallMask,
    pub enforce: Option<bool>,
}

/// ADR-0032 section B: the IMAGE IDENTITY — a 64-bit FNV-1a content
/// hash. Deterministic, no_std, cheap; collisions are a policy-confusion
/// risk bounded by the registry's size (two images, embedded bytes),
/// and the table never widens anything by construction (masks only
/// intersect). NOT a cryptographic identity — recorded in the ADR as
/// a deliberate, environment-honest choice.
#[must_use]
pub fn image_id(bytes: &[u8]) -> u64 {
    // FNV-1a 64-bit offset basis and prime.
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// ADR-0032 section B: lexical path canonicalization for the exec
/// registry lookup — collapse `//`, resolve `.` and `..`, clamp at the
/// root (POSIX), drop trailing slashes. Pure and bounded: the output
/// is written into `out` and the LENGTH returned; `None` refuses
/// (non-absolute input, or output longer than `out`). This is what
/// makes `/bin/x`, `//bin/x`, `/bin/./x`, and `/bin/../bin/x` one
/// registry entry — a path string can no longer dodge a declared
/// policy by spelling the same file differently.
#[must_use]
pub fn canonicalize_path(input: &str, out: &mut [u8]) -> Option<usize> {
    if !input.starts_with('/') {
        return None;
    }
    let mut out_len: usize = 0;
    let mut component_start = true;
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'/' {
            // Collapse runs of slashes; drop trailing ones.
            component_start = true;
            i += 1;
            continue;
        }
        if !component_start {
            // A byte inside the current component: copy verbatim.
            if out_len == out.len() {
                return None;
            }
            out[out_len] = b;
            out_len += 1;
            i += 1;
            continue;
        }
        // A component starts here.
        component_start = false;
        if b == b'.' && (i + 1 == bytes.len() || bytes[i + 1] == b'/') {
            // `.` — contributes nothing.
            i += 1;
            continue;
        }
        if b == b'.'
            && i + 1 < bytes.len()
            && bytes[i + 1] == b'.'
            && (i + 2 == bytes.len() || bytes[i + 2] == b'/')
        {
            // `..` — strip the last component (saturating: at the root
            // it clamps, never escaping upward).
            while out_len > 0 && out[out_len - 1] != b'/' {
                out_len -= 1;
            }
            out_len = out_len.saturating_sub(1); // the separating '/'
            i += 2;
            continue;
        }
        // A real component: the separating '/' first (the root '/' for
        // the first component), then the byte — checked, never
        // truncated.
        if out_len >= out.len() {
            return None;
        }
        out[out_len] = b'/';
        out_len += 1;
        if out_len == out.len() {
            return None;
        }
        out[out_len] = b;
        out_len += 1;
        i += 1;
    }
    // The empty result (the root itself) stays "/".
    if out_len == 0 {
        if out.is_empty() {
            return None;
        }
        out[0] = b'/';
        return Some(1);
    }
    Some(out_len)
}

impl Default for ExecPolicyTable {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone)]
pub struct ExecPolicyTable {
    entries: [Option<ExecPolicyEntry>; MAX_EXEC_ENTRIES],
}

impl ExecPolicyTable {
    pub const fn new() -> Self {
        ExecPolicyTable {
            entries: [None; MAX_EXEC_ENTRIES],
        }
    }

    /// Declare (or overwrite) an IMAGE's surface, keyed by its content
    /// identity (`image_id` of the registry bytes). ADR-0032 section
    /// B: never by a path string — aliases of the same bytes resolve
    /// to the same entry by construction.
    pub fn declare(
        &mut self,
        image_id: u64,
        mask: SyscallMask,
        enforce: Option<bool>,
    ) -> Result<(), ProcError> {
        // Overwrite an existing entry for the same image if present.
        for e in self.entries.iter_mut().flatten() {
            if e.image_id == image_id {
                *e = ExecPolicyEntry {
                    image_id,
                    mask,
                    enforce,
                };
                return Ok(());
            }
        }
        for slot in &mut self.entries {
            if slot.is_none() {
                *slot = Some(ExecPolicyEntry {
                    image_id,
                    mask,
                    enforce,
                });
                return Ok(());
            }
        }
        Err(ProcError::PolicyTableFull)
    }

    /// The declared surface for an IMAGE identity, or None when the
    /// image is unlisted — the caller then inherits its own monitor
    /// mode (the exec ratchet in `exec_replace`) and the app-default
    /// surface intersected with its live mask. The old path-keyed
    /// lookup returned AuditOnly for unlisted paths, silently
    /// downgrading an enforcing domain (the round-A finding).
    #[must_use]
    pub fn declared_for(&self, image_id: u64) -> Option<(SyscallMask, Option<bool>)> {
        for e in self.entries.iter().flatten() {
            if e.image_id == image_id {
                return Some((e.mask, e.enforce));
            }
        }
        None
    }
}

// ── E2-3/ADR-0053: the declarative SERVICE TABLE ─────────────────────
// The E1-2 supervisor's restart policy was a fixed three-run budget
// hardcoded in the blob. This is the follow-up the ADR-0051 residual
// named: a supervisor's services come from a TABLE — ordered, with a
// restart budget each — and the supervisor walks it. The table lives
// in the POLICY CORE (host-testable, no_std, fixed buffers), because
// it is policy: what runs, in what order, how many restarts before
// the supervisor gives up and names the failure.
//
// The shape mirrors every service manager's unit line (SysV init's
// inittab, systemd's [Service] Restart=): a path, a restart budget,
// and an ordering that IS the dependency story at this scale (a
// later service sees an earlier one's files; a full dependency DAG
// is named as the residual — it needs the VFS watcher that does not
// exist yet).

/// The most services one table carries (fixed buffer, no_std).
pub const MAX_SERVICES: usize = 8;
/// The longest service path the table stores — the same bound the
/// kernel-side ABI layer's path reader uses (sysabi::MAX_PATH).
pub const SERVICE_PATH_MAX: usize = 128;
/// The most dependencies one service may name (fixed buffer,
/// no_std). Two is the realistic ceiling at this scale (a mount
/// service depends on the disk driver and maybe the fsck), and the
/// E4-1 encode keeps the record at 130 bytes: budget 1 + path_len 1
/// + path 128 + deps 2×4 — the wire layout is UNCHANGED for
/// dependency-free services (deps default to [u16::MAX; 2]).
pub const MAX_DEPS: usize = 2;

/// One supervised service: the exec path, the restart budget — how
/// many VERIFIED runs (wstatus 0) before the service's line is done
/// — and, since E4-1, up to MAX_DEPS named dependencies (indices
/// into the table, encoded on the wire as little-endian u16). A
/// budget of N with a failing run at k < N names the failure (the
/// supervisor exits with the service's index and wstatus, never
/// silently absorbing a crash — the E1-2 discipline, kept).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServiceSpec {
    /// The exec-registry path (NUL-terminated inside `path`).
    pub path: [u8; SERVICE_PATH_MAX],
    /// The path's byte length (excluding the NUL).
    pub path_len: usize,
    /// The restart budget: runs to complete. Zero is invalid (a
    /// service that never runs is a table typo, not a policy).
    pub budget: u8,
    /// E4-1: the named dependencies — table indices this service
    /// must run AFTER. `[u16::MAX; MAX_DEPS]` (the sentinel) means
    /// "none". Indices are validated by `ServiceTable::push`, not
    /// trusted from the constructor (a forward reference names a
    /// service that does not exist yet — the declarer's typo).
    pub deps: [u16; MAX_DEPS],
}

impl ServiceSpec {
    /// Build a spec from a path string and a budget. Fails on an
    /// empty path, a path longer than the buffer, or a zero budget
    /// (fail-closed: a malformed table entry is a TYPED refusal, not
    /// a skipped line — the supervisor must know its table is broken
    /// before it forks anything).
    pub fn new(path: &str, budget: u8) -> Result<Self, ProcError> {
        if budget == 0 {
            return Err(ProcError::InvalidServiceSpec);
        }
        let bytes = path.as_bytes();
        if bytes.is_empty() || bytes.len() >= SERVICE_PATH_MAX {
            return Err(ProcError::InvalidServiceSpec);
        }
        let mut p = [0u8; SERVICE_PATH_MAX];
        p[..bytes.len()].copy_from_slice(bytes);
        Ok(ServiceSpec {
            path: p,
            path_len: bytes.len(),
            budget,
            deps: [u16::MAX; MAX_DEPS],
        })
    }

    /// E4-1: name this service's dependencies — the table indices it
    /// must run AFTER. Fails typed on an out-of-range index (>=
    /// MAX_SERVICES): a dependency names a service the table can
    /// never hold. FORWARD references (an index >= the current table
    /// length) are the DECLARER's business — `ServiceTable::push`
    /// settles them (the DAG may be declared in any order; only a
    /// CYCLE is a refusal).
    pub fn with_deps(mut self, deps: &[u16]) -> Result<Self, ProcError> {
        if deps.len() > MAX_DEPS {
            return Err(ProcError::InvalidServiceSpec);
        }
        for &d in deps {
            if usize::from(d) >= MAX_SERVICES {
                return Err(ProcError::InvalidServiceSpec);
            }
        }
        self.deps = [u16::MAX; MAX_DEPS];
        self.deps[..deps.len()].copy_from_slice(deps);
        Ok(self)
    }

    /// The path as a &str (NUL-terminated storage, &str view).
    #[must_use]
    pub fn path_str(&self) -> &str {
        // `new` wrote a valid UTF-8 prefix; the rest is NULs.
        core::str::from_utf8(&self.path[..self.path_len]).unwrap_or("")
    }
}

/// The supervisor's table: ordered services, each with its budget.
/// Fixed buffer, Copy, no allocation — the blob and the kernel both
/// carry it in one page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServiceTable {
    specs: [ServiceSpec; MAX_SERVICES],
    count: usize,
}

impl ServiceTable {
    pub const fn new() -> Self {
        ServiceTable {
            specs: [ServiceSpec {
                path: [0u8; SERVICE_PATH_MAX],
                path_len: 0,
                budget: 0,
                deps: [u16::MAX; MAX_DEPS],
            }; MAX_SERVICES],
            count: 0,
        }
    }

    /// Append a service. Fails typed when the table is full.
    pub fn push(&mut self, spec: ServiceSpec) -> Result<(), ProcError> {
        if self.count >= MAX_SERVICES {
            return Err(ProcError::ServiceTableFull);
        }
        self.specs[self.count] = spec;
        self.count += 1;
        Ok(())
    }

    /// E4-1: validate and settle the dependency graph. After every
    /// push, or once at declaration end: every dep index must point
    /// at an EXISTING service (a forward reference the declarer
    /// never filled, or an out-of-range typo, is a typed refusal);
    /// then `reorder_topological` rejects cycles. Call this before
    /// `encode` — the blob walks the table it is handed, and the
    /// kernel hands it the REORDERED table (policy in the core, the
    /// mechanism in the blob — the repo's standing split).
    pub fn settle_deps(&self) -> Result<(), ProcError> {
        for i in 0..self.count {
            for &d in &self.specs[i].deps {
                if d != u16::MAX && usize::from(d) >= self.count {
                    return Err(ProcError::InvalidServiceSpec);
                }
            }
        }
        self.reorder_topological().map(|_| ())
    }

    /// The number of services.
    #[must_use]
    pub fn len(&self) -> usize {
        self.count
    }

    /// True when the table carries no services (a supervisor with an
    /// empty table exits clean — nothing to supervise — but the
    /// DECLARER should have caught that).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// The spec at `i`, in declaration order (the dependency order:
    /// a later service sees an earlier one's files).
    #[must_use]
    pub fn get(&self, i: usize) -> Option<&ServiceSpec> {
        if i < self.count {
            Some(&self.specs[i])
        } else {
            None
        }
    }

    /// The TOTAL budget across the table (the supervisor's for-loop
    /// bound — also the lane's expected fork count).
    #[must_use]
    pub fn total_budget(&self) -> usize {
        self.specs[..self.count]
            .iter()
            .map(|s| usize::from(s.budget))
            .sum()
    }

    /// E4-1: the dependency-order walk order — Kahn's algorithm over
    /// the settled table (no_std, fixed buffers). Returns the
    /// services in an order that runs every service after all of its
    /// deps, TIES BROKEN BY DECLARATION ORDER (a stable walk: with
    /// no deps, the order IS the declaration — the E2-3 lane's
    /// behavior byte-for-byte). A cycle (or a self-dep, which is a
    /// 1-cycle) is a typed refusal: a table that can never run is a
    /// declarer's typo, not a skipped line.
    pub fn reorder_topological(&self) -> Result<ServiceTable, ProcError> {
        let n = self.count;
        // indegree[i] = how many of i's deps are unplaced; deps_of
        // lists, per service, the indices that WAIT on it.
        let mut indegree = [0u8; MAX_SERVICES];
        // dependents[i][*]: services that name i as a dep.
        let mut dependents = [[u16::MAX; MAX_SERVICES]; MAX_SERVICES];
        let mut dep_count = [0usize; MAX_SERVICES];
        for i in 0..n {
            for &d in &self.specs[i].deps {
                if d == u16::MAX {
                    continue;
                }
                let d = usize::from(d);
                if d >= n {
                    return Err(ProcError::InvalidServiceSpec);
                }
                if d == i {
                    // A self-dep can never be satisfied — refuse it
                    // HERE, before the queue loop misreads it.
                    return Err(ProcError::ServiceCycle);
                }
                indegree[i] += 1;
                dependents[d][dep_count[d]] = i as u16;
                dep_count[d] += 1;
            }
        }
        // The ready scan: one placement per pass, in declaration
        // order — Kahn with a sorted scan, so the order is
        // declaration-stable when no deps exist (the E2-3 lane's
        // behavior, kept byte-for-byte).
        let mut out = ServiceTable::new();
        let mut done = [false; MAX_SERVICES];
        let mut placed;
        loop {
            placed = false;
            for i in 0..n {
                if !done[i] && indegree[i] == 0 {
                    out.push(self.specs[i])
                        .map_err(|_| ProcError::ServiceCycle)?;
                    done[i] = true;
                    placed = true;
                    for &w in &dependents[i][..dep_count[i]] {
                        indegree[usize::from(w)] -= 1;
                    }
                    // One placement per pass keeps the order
                    // declaration-stable (Kahn with a sorted scan).
                    break;
                }
            }
            if !placed {
                break;
            }
        }
        if out.count != n {
            return Err(ProcError::ServiceCycle);
        }
        Ok(out)
    }

    /// Encode the table into `out` as the supervisor blob's data-page
    /// layout: count u8, then per service { budget u8, path_len u8,
    /// path bytes NUL-padded to SERVICE_PATH_MAX, deps
    /// little-endian u16 × MAX_DEPS } — the E4-1 wire: 130+4 bytes
    /// per record, the sentinel 0xFFFF meaning "no dep". The
    /// dependency-free image is what the E2-3 blob walked; the
    /// reorder puts the table in dep order BEFORE the encode, so the
    /// blob's walker needs no graph code (policy in the core,
    /// mechanism in the blob). Returns the encoded length. The
    /// layout is the CONTRACT between the policy core (this encoder)
    /// and the blob (the decoder) — one writer, one reader, both
    /// pinned by tests.
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        let per = 2 + SERVICE_PATH_MAX + 2 * MAX_DEPS;
        let need = 1 + self.count * per;
        if out.len() < need {
            return None;
        }
        out[0] = self.count as u8;
        let mut at = 1usize;
        for s in &self.specs[..self.count] {
            out[at] = s.budget;
            out[at + 1] = s.path_len as u8;
            out[at + 2..at + 2 + SERVICE_PATH_MAX].copy_from_slice(&s.path);
            let d0 = at + 2 + SERVICE_PATH_MAX;
            for (k, &d) in s.deps.iter().enumerate() {
                out[d0 + 2 * k] = (d & 0xFF) as u8;
                out[d0 + 2 * k + 1] = (d >> 8) as u8;
            }
            at += per;
        }
        Some(need)
    }

    /// Decode a table from the data-page layout (the blob's reader is
    /// the assembly; THIS decoder serves the host tests and any
    /// kernel-side consumer). Fails typed on a malformed image:
    /// count beyond MAX_SERVICES, a zero budget, an empty path, or a
    /// truncated image.
    pub fn decode(image: &[u8]) -> Result<Self, ProcError> {
        let Some(&count) = image.first() else {
            return Err(ProcError::InvalidServiceSpec);
        };
        if usize::from(count) > MAX_SERVICES {
            return Err(ProcError::InvalidServiceSpec);
        }
        let per = 2 + SERVICE_PATH_MAX + 2 * MAX_DEPS;
        let need = 1 + usize::from(count) * per;
        if image.len() < need {
            return Err(ProcError::InvalidServiceSpec);
        }
        let mut t = ServiceTable::new();
        for i in 0..usize::from(count) {
            let at = 1 + i * per;
            let budget = image[at];
            let path_len = usize::from(image[at + 1]);
            if budget == 0 || path_len == 0 || path_len >= SERVICE_PATH_MAX {
                return Err(ProcError::InvalidServiceSpec);
            }
            let d0 = at + 2 + SERVICE_PATH_MAX;
            let mut deps = [u16::MAX; MAX_DEPS];
            for (k, d) in deps.iter_mut().enumerate() {
                *d = u16::from_le_bytes([image[d0 + 2 * k], image[d0 + 2 * k + 1]]);
                // A tampered dep beyond the table cannot be named —
                // refuse it typed (the walker would chase it off the
                // page otherwise).
                if *d != u16::MAX && usize::from(*d) >= usize::from(count) {
                    return Err(ProcError::InvalidServiceSpec);
                }
            }
            let mut spec = ServiceSpec {
                path: [0u8; SERVICE_PATH_MAX],
                path_len,
                budget,
                deps,
            };
            spec.path
                .copy_from_slice(&image[at + 2..at + 2 + SERVICE_PATH_MAX]);
            // The stored path must be NUL-terminated at path_len (the
            // encoder's contract; a tampered image must not smuggle a
            // longer path).
            if spec.path[path_len] != 0 {
                return Err(ProcError::InvalidServiceSpec);
            }
            // And the prefix must be valid UTF-8 (a path is a &str).
            if core::str::from_utf8(&spec.path[..path_len]).is_err() {
                return Err(ProcError::InvalidServiceSpec);
            }
            t.specs[i] = spec;
            t.count = i + 1;
        }
        Ok(t)
    }
}

impl Default for ServiceTable {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syscall::SYS_READ;

    #[test]
    fn pids_are_monotonic_and_exhaustion_is_typed() {
        let mut t = ProcTable::new();
        let first = t.alloc_pid().unwrap();
        assert_eq!(first, FIRST_DYNAMIC_PID);
        let second = t.alloc_pid().unwrap();
        assert_eq!(second, FIRST_DYNAMIC_PID + 1);
        // Wind the counter to the end: the last allocation is
        // u32::MAX - 1, the next is a typed refusal, never a
        // wraparound.
        t.next_pid = u32::MAX - 1;
        assert_eq!(t.alloc_pid().unwrap(), u32::MAX - 1);
        assert_eq!(t.alloc_pid(), Err(ProcError::PidExhausted));
        assert_eq!(t.alloc_pid(), Err(ProcError::PidExhausted));
    }

    #[test]
    fn meta_slots_fill_refuse_and_free() {
        let mut t = ProcTable::new();
        for i in 0..MAX_PROCS {
            t.insert(ProcMeta {
                pid: u32::try_from(i).unwrap(),
                parent: 0,
                exit: None,
            })
            .unwrap();
        }
        assert_eq!(
            t.insert(ProcMeta {
                pid: 99,
                parent: 0,
                exit: None
            }),
            Err(ProcError::TooManyProcesses)
        );
        assert!(t.remove(5).is_some());
        assert!(t
            .insert(ProcMeta {
                pid: 99,
                parent: 0,
                exit: None
            })
            .is_ok());
        assert_eq!(t.count(), MAX_PROCS);
    }

    #[test]
    fn children_count_includes_zombies() {
        let mut t = ProcTable::new();
        t.insert(ProcMeta {
            pid: 10,
            parent: 3,
            exit: None,
        })
        .unwrap();
        t.insert(ProcMeta {
            pid: 11,
            parent: 3,
            exit: Some(ExitStatus::normal(0)),
        })
        .unwrap();
        t.insert(ProcMeta {
            pid: 12,
            parent: 4,
            exit: None,
        })
        .unwrap();
        assert_eq!(t.children_count(3), 2);
        assert_eq!(t.children_count(4), 1);
        assert_eq!(t.children_count(5), 0);
    }

    #[test]
    fn exec_policy_declare_lookup_overwrite_default() {
        let mut t = ExecPolicyTable::new();
        let m1 = SyscallMask::from_bits(1u64 << SYS_READ);
        let a_id = image_id(b"image a bytes");
        t.declare(a_id, m1, Some(true)).unwrap();
        assert_eq!(t.declared_for(a_id), Some((m1, Some(true))));
        // Overwrite in place, no duplicate rows.
        let m2 = SyscallMask::from_bits(0);
        t.declare(a_id, m2, None).unwrap();
        assert_eq!(t.declared_for(a_id), Some((m2, None)));
        // Unlisted (ADR-0032 §B): None — the caller arm inherits the
        // caller's monitor mode (the exec ratchet) and the
        // app-default surface; a policy for one image never applies to
        // different bytes.
        assert_eq!(t.declared_for(image_id(b"other bytes")), None);
        // The table fills and refuses with a typed error (one slot is
        // already taken by image a above).
        for i in 0..(MAX_EXEC_ENTRIES - 1) {
            let id = image_id(&[
                b'p',
                b'0' + ((i % 10) as u8),
                b'0' + (((i / 10) % 10) as u8),
            ]);
            t.declare(id, m1, None).unwrap();
        }
        assert_eq!(
            t.declare(image_id(b"overflow"), m1, None),
            Err(ProcError::PolicyTableFull)
        );
    }

    /// ADR-0032 section B: aliases collapse to one registry entry —
    /// `//`, `.`, `..`, and trailing slashes never dodge a declared
    /// policy by spelling the same file differently.
    #[test]
    fn path_aliases_canonicalize_to_one_entry() {
        let canon = |input: &str| -> String {
            let mut out = [0u8; 64];
            let n = canonicalize_path(input, &mut out).expect("canonical");
            core::str::from_utf8(&out[..n]).unwrap().to_string()
        };
        assert_eq!(canon("/bin/x"), "/bin/x");
        assert_eq!(canon("//bin/x"), "/bin/x");
        assert_eq!(canon("/bin//x"), "/bin/x");
        assert_eq!(canon("/bin/./x"), "/bin/x");
        assert_eq!(canon("/bin/../bin/x"), "/bin/x");
        assert_eq!(canon("/a/b/../c"), "/a/c");
        assert_eq!(canon("/a/b/../../c"), "/c");
        // .. above the root clamps (POSIX), never escapes upward.
        assert_eq!(canon("/../../bin/x"), "/bin/x");
        // Trailing slashes drop; the root itself stays "/".
        assert_eq!(canon("/bin/"), "/bin");
        assert_eq!(canon("///"), "/");
        assert_eq!(canon("/"), "/");
        assert_eq!(canon("/././."), "/");
        // Relative input is refused (the registry is absolute-only).
        assert!(canonicalize_path("bin/x", &mut [0u8; 64]).is_none());
        // A too-small output buffer refuses, never truncates.
        assert!(canonicalize_path("/bin/exec-target", &mut [0u8; 4]).is_none());
    }

    /// ADR-0032 section B: the image identity is a pure function of
    /// the bytes — same bytes, same id; different bytes, different id.
    #[test]
    fn image_identity_is_content_addressed() {
        assert_eq!(image_id(b"same bytes"), image_id(b"same bytes"));
        assert_ne!(image_id(b"same bytes"), image_id(b"same bytes "));
        // The empty image still has a well-defined identity.
        assert_ne!(image_id(b""), 0);
    }

    #[test]
    fn exit_status_constructors_carry_the_reason() {
        assert_eq!(
            ExitStatus::normal(3),
            ExitStatus {
                code: 3,
                reason: ExitReason::Normal
            }
        );
        assert_eq!(ExitStatus::killed(9).reason, ExitReason::Killed(9));
        assert_eq!(
            ExitStatus::fault(14).reason,
            ExitReason::Fault { vector: 14 }
        );
    }

    /// E2-3/ADR-0053: the service table's own contract — build,
    /// order, budget, and the encode/decode round trip (the layout
    /// the supervisor blob's decoder is pinned against).
    #[test]
    fn service_table_builds_orders_and_budgets() {
        let mut t = ServiceTable::new();
        assert!(t.is_empty());
        let sh = ServiceSpec::new("/bin/sh", 3).expect("valid spec");
        let tgt = ServiceSpec::new("/bin/exec-target", 2).expect("valid spec");
        t.push(sh).expect("room");
        t.push(tgt).expect("room");
        assert_eq!(t.len(), 2);
        assert_eq!(t.total_budget(), 5, "3 + 2 runs across the table");
        // Declaration order IS the walk order.
        assert_eq!(t.get(0).unwrap().path_str(), "/bin/sh");
        assert_eq!(t.get(1).unwrap().path_str(), "/bin/exec-target");
        assert_eq!(t.get(1).unwrap().budget, 2);
        assert!(t.get(2).is_none());
    }

    /// The typed refusals: zero budget, empty path, over-long path,
    /// and the full table.
    #[test]
    fn service_table_refuses_malformed_specs_typed() {
        assert_eq!(
            ServiceSpec::new("/bin/sh", 0),
            Err(ProcError::InvalidServiceSpec),
            "a zero budget is a table typo, not a policy"
        );
        assert_eq!(
            ServiceSpec::new("", 1),
            Err(ProcError::InvalidServiceSpec),
            "an empty path names nothing"
        );
        let long = "/".repeat(SERVICE_PATH_MAX);
        assert_eq!(
            ServiceSpec::new(&long, 1),
            Err(ProcError::InvalidServiceSpec),
            "an over-long path cannot be stored"
        );
        let mut t = ServiceTable::new();
        for i in 0..MAX_SERVICES {
            let spec = ServiceSpec::new("/bin/sh", 1).expect("valid");
            t.push(spec).expect("room");
            let _ = i;
        }
        let one_more = ServiceSpec::new("/bin/sh", 1).expect("valid");
        assert_eq!(t.push(one_more), Err(ProcError::ServiceTableFull));
    }

    /// The data-page round trip: encode then decode is identity (the
    /// blob's decoder contract), and a truncated or tampered image is
    /// a typed refusal — never a silently-shorter table.
    #[test]
    fn service_table_encode_decode_round_trips_and_refuses_tampering() {
        let mut t = ServiceTable::new();
        t.push(ServiceSpec::new("/bin/sh", 3).unwrap()).unwrap();
        t.push(ServiceSpec::new("/bin/exec-target", 1).unwrap())
            .unwrap();
        const PER: usize = 2 + SERVICE_PATH_MAX + 2 * MAX_DEPS;
        let mut image = [0u8; 1 + MAX_SERVICES * PER];
        let n = t.encode(&mut image).expect("fits");
        assert_eq!(n, 1 + 2 * PER);
        assert_eq!(image[0], 2, "the count byte");
        assert_eq!(image[1], 3, "service 0's budget");
        assert_eq!(image[2], 7, "service 0's path len (\"/bin/sh\")");
        let back = ServiceTable::decode(&image[..n]).expect("round trips");
        assert_eq!(back.len(), 2);
        assert_eq!(back.get(0).unwrap().path_str(), "/bin/sh");
        assert_eq!(back.get(0).unwrap().budget, 3);
        assert_eq!(back.get(1).unwrap().path_str(), "/bin/exec-target");
        assert_eq!(back.get(1).unwrap().budget, 1);
        assert_eq!(back.total_budget(), t.total_budget());
        // Truncated: typed refusal.
        assert_eq!(
            ServiceTable::decode(&image[..n - 1]),
            Err(ProcError::InvalidServiceSpec)
        );
        // Tampered: a budget of 0.
        let mut bad = image;
        bad[1] = 0;
        assert_eq!(
            ServiceTable::decode(&bad[..n]),
            Err(ProcError::InvalidServiceSpec)
        );
        // Tampered: a path_len beyond the stored NUL.
        let mut bad = image;
        bad[1 + 1] = SERVICE_PATH_MAX as u8;
        assert_eq!(
            ServiceTable::decode(&bad[..n]),
            Err(ProcError::InvalidServiceSpec)
        );
        // Tampered: path_len says 8 but path[8] is not NUL — the
        // stored "/bin/sh" is 7 bytes with its NUL at [7]; writing
        // 'h' at [8] and claiming len 8 must refuse (the terminator
        // check: a longer path cannot be smuggled in).
        let mut bad = image;
        bad[1 + 2 + 8] = b'h';
        bad[1 + 1] = 8;
        assert_eq!(
            ServiceTable::decode(&bad[..n]),
            Err(ProcError::InvalidServiceSpec)
        );
        // Empty image: typed refusal.
        assert_eq!(
            ServiceTable::decode(&[]),
            Err(ProcError::InvalidServiceSpec)
        );
    }

    /// E3-1b's structural contract: the backoff arithmetic the
    /// mode-2 blob implements. The number of BETWEEN-run backoffs is
    /// Σ(budget − 1) per service — one sleep per gap: after run i of
    /// service s iff another run of s follows, never after a
    /// service's LAST run, never between services. Pinned here so
    /// the blob's pacing (a future budget change) has a host-side
    /// spec to satisfy.
    #[test]
    fn service_table_backoff_count_is_gaps_not_runs() {
        let gaps = |t: &ServiceTable| {
            (0..t.len())
                .map(|i| usize::from(t.get(i).unwrap().budget).saturating_sub(1))
                .sum::<usize>()
        };
        // The E2-3 lane's exact table: /bin/sh budget 2 +
        // /bin/exec-target budget 1 = 3 runs, 1 gap (between sh's
        // two runs) → exactly ONE 50 ms backoff.
        let mut t = ServiceTable::new();
        t.push(ServiceSpec::new("/bin/sh", 2).unwrap()).unwrap();
        t.push(ServiceSpec::new("/bin/exec-target", 1).unwrap())
            .unwrap();
        assert_eq!(t.total_budget(), 3);
        assert_eq!(gaps(&t), 1, "one backoff: between sh's runs only");
        // A single-run-per-service table never sleeps.
        let mut t1 = ServiceTable::new();
        t1.push(ServiceSpec::new("/bin/sh", 1).unwrap()).unwrap();
        t1.push(ServiceSpec::new("/bin/exec-target", 1).unwrap())
            .unwrap();
        assert_eq!(gaps(&t1), 0, "budget-1 services: no gaps, no sleeps");
        // A budget-8 service sleeps 7 times — still bounded by the
        // budget field (ADR-0053's point: the table bounds the walk).
        let mut t8 = ServiceTable::new();
        t8.push(ServiceSpec::new("/bin/sh", 8).unwrap()).unwrap();
        assert_eq!(gaps(&t8), 7);
    }

    /// E4-1: the dependency DAG — reorder, refuse cycles, keep the
    /// declaration order when no deps exist. One test per shape the
    /// walker could meet, because each shape has its own failure
    /// mode (a reversed pair, a 2-cycle, a self-dep, a diamond).
    #[test]
    fn service_table_reorders_by_dependencies() {
        // Declared OUT of dep order: the target comes FIRST but
        // names the shell (a FORWARD reference to index 1) as its
        // dependency. The reorder must run the shell first — this is
        // the case the reorder exists for (the E2-3 declaration
        // order was the dependency story; E4-1 lets the declarer
        // say it instead of encoding it in position).
        let mut t = ServiceTable::new();
        t.push(
            ServiceSpec::new("/bin/exec-target", 1)
                .unwrap()
                .with_deps(&[1])
                .unwrap(),
        )
        .unwrap();
        t.push(ServiceSpec::new("/bin/sh", 2).unwrap()).unwrap();
        let sorted = t.reorder_topological().expect("a DAG");
        assert_eq!(sorted.len(), 2);
        assert_eq!(sorted.get(0).unwrap().path_str(), "/bin/sh");
        assert_eq!(sorted.get(1).unwrap().path_str(), "/bin/exec-target");
        // The budgets ride along untouched.
        assert_eq!(sorted.get(0).unwrap().budget, 2);
        assert_eq!(sorted.get(1).unwrap().budget, 1);
    }

    #[test]
    fn service_table_refuses_cycles_and_self_deps() {
        // A 2-cycle: each names the other.
        let mut t = ServiceTable::new();
        t.push(
            ServiceSpec::new("/bin/a", 1)
                .unwrap()
                .with_deps(&[1])
                .unwrap(),
        )
        .unwrap();
        t.push(
            ServiceSpec::new("/bin/b", 1)
                .unwrap()
                .with_deps(&[0])
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            t.reorder_topological(),
            Err(ProcError::ServiceCycle),
            "a 2-cycle can never run"
        );
        // A self-dep: a 1-cycle, refused before the queue.
        let mut s = ServiceTable::new();
        s.push(
            ServiceSpec::new("/bin/a", 1)
                .unwrap()
                .with_deps(&[0])
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            s.reorder_topological(),
            Err(ProcError::ServiceCycle),
            "a self-dep is a 1-cycle"
        );
        // A longer cycle through a diamond's back edge: a→b→c→a.
        let mut c = ServiceTable::new();
        c.push(
            ServiceSpec::new("/bin/a", 1)
                .unwrap()
                .with_deps(&[2])
                .unwrap(),
        )
        .unwrap();
        c.push(
            ServiceSpec::new("/bin/b", 1)
                .unwrap()
                .with_deps(&[0])
                .unwrap(),
        )
        .unwrap();
        c.push(
            ServiceSpec::new("/bin/c", 1)
                .unwrap()
                .with_deps(&[1])
                .unwrap(),
        )
        .unwrap();
        assert_eq!(c.reorder_topological(), Err(ProcError::ServiceCycle));
    }

    #[test]
    fn service_table_no_deps_is_declaration_order() {
        // The E2-3 lane's table, unchanged: no deps, the reorder is
        // the identity (declaration-stable ties — the E2-3 blob's
        // walk order byte-for-byte).
        let mut t = ServiceTable::new();
        t.push(ServiceSpec::new("/bin/sh", 2).unwrap()).unwrap();
        t.push(ServiceSpec::new("/bin/exec-target", 1).unwrap())
            .unwrap();
        let sorted = t.reorder_topological().expect("no deps, no cycle");
        assert_eq!(sorted.get(0).unwrap().path_str(), "/bin/sh");
        assert_eq!(sorted.get(1).unwrap().path_str(), "/bin/exec-target");
        // And settle_deps agrees (validation pass included).
        assert!(t.settle_deps().is_ok());
    }

    #[test]
    fn service_table_diamond_and_duplicate_deps() {
        // The diamond: d names b and c; b and c each name a. The
        // reorder must place a first and d last, with b/c free to
        // tie in declaration order.
        let mut t = ServiceTable::new();
        t.push(ServiceSpec::new("/bin/a", 1).unwrap()).unwrap();
        t.push(
            ServiceSpec::new("/bin/b", 1)
                .unwrap()
                .with_deps(&[0])
                .unwrap(),
        )
        .unwrap();
        t.push(
            ServiceSpec::new("/bin/c", 1)
                .unwrap()
                .with_deps(&[0])
                .unwrap(),
        )
        .unwrap();
        t.push(
            ServiceSpec::new("/bin/d", 1)
                .unwrap()
                .with_deps(&[1, 2])
                .unwrap(),
        )
        .unwrap();
        let sorted = t.reorder_topological().expect("a diamond is a DAG");
        assert_eq!(sorted.get(0).unwrap().path_str(), "/bin/a");
        assert_eq!(sorted.get(3).unwrap().path_str(), "/bin/d");
        // b and c tie: declaration order (b before c).
        assert_eq!(sorted.get(1).unwrap().path_str(), "/bin/b");
        assert_eq!(sorted.get(2).unwrap().path_str(), "/bin/c");
    }

    #[test]
    fn service_table_dep_bounds_and_settle_refusals() {
        // An out-of-range dep (beyond MAX_SERVICES) is refused at
        // CONSTRUCTION — the table can never hold it.
        assert!(
            ServiceSpec::new("/bin/a", 1)
                .unwrap()
                .with_deps(&[8])
                .is_err(),
            "index 8 can never be named (MAX_SERVICES=8)"
        );
        // A forward dep (a valid index, but the table is short) is
        // the DECLARER's business until settle: with 2 services and a
        // dep on index 5, settle must refuse (nothing will fill it).
        let mut t = ServiceTable::new();
        t.push(
            ServiceSpec::new("/bin/a", 1)
                .unwrap()
                .with_deps(&[5])
                .unwrap(),
        )
        .unwrap();
        t.push(ServiceSpec::new("/bin/b", 1).unwrap()).unwrap();
        assert_eq!(
            t.settle_deps(),
            Err(ProcError::InvalidServiceSpec),
            "a dep on an empty slot never fills"
        );
        // More than MAX_DEPS deps: refused at construction.
        assert!(
            ServiceSpec::new("/bin/a", 1)
                .unwrap()
                .with_deps(&[0, 1, 2])
                .is_err(),
            "MAX_DEPS=2"
        );
    }

    #[test]
    fn service_table_deps_round_trip_the_wire() {
        // The E4-1 wire: deps ride each record as little-endian u16
        // × MAX_DEPS after the path, 0xFFFF = none. Encode → decode
        // is identity, and the sentinel survives.
        let mut t = ServiceTable::new();
        t.push(ServiceSpec::new("/bin/a", 1).unwrap()).unwrap();
        t.push(
            ServiceSpec::new("/bin/b", 2)
                .unwrap()
                .with_deps(&[0])
                .unwrap(),
        )
        .unwrap();
        t.push(
            ServiceSpec::new("/bin/c", 3)
                .unwrap()
                .with_deps(&[0, 1])
                .unwrap(),
        )
        .unwrap();
        const PER: usize = 2 + SERVICE_PATH_MAX + 2 * MAX_DEPS;
        let mut image = [0u8; 1 + MAX_SERVICES * PER];
        let n = t.encode(&mut image).expect("fits");
        let back = ServiceTable::decode(&image[..n]).expect("round trips");
        assert_eq!(back.get(0).unwrap().deps, [u16::MAX; MAX_DEPS]);
        assert_eq!(back.get(1).unwrap().deps, [0, u16::MAX]);
        assert_eq!(back.get(2).unwrap().deps, [0, 1]);
        // A tampered dep (index beyond the count) is a typed refusal.
        let d0 = 1 + PER + 2 + SERVICE_PATH_MAX;
        let mut bad = image;
        bad[d0] = 0x07;
        bad[d0 + 1] = 0x00; // dep = 7, but the table holds 3
        assert_eq!(
            ServiceTable::decode(&bad[..n]),
            Err(ProcError::InvalidServiceSpec)
        );
    }
}
