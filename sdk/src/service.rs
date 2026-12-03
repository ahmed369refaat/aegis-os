//! The service surface: the E4-1 supervisor-table wire, the exact
//! bytes PID 1's mode-4 blob walks.
//!
//! THE WIRE (pinned by kernel host tests in `src/proc.rs`; this
//! module REIMPLEMENTS the writer, and `sdk/tests` pins the two
//! against each other by construction — same constants, same
//! layout, byte-compared in the kernel's own dev-dependency test):
//!
//! ```text
//! count u8
//! per service (130 bytes):
//!   budget u8          — verified runs to complete (0 invalid)
//!   path_len u8        — bytes of path excluding NUL
//!   path [u8; 128]     — NUL-padded
//!   deps [u16 LE; 2]   — table indices, 0xFFFF = none
//! ```
//!
//! THE DISCIPLINE: the table must be DEPENDENCY-ORDERED before it is
//! encoded (the blob has no graph code — policy in the core,
//! mechanism in the blob). [`Table::settle`] validates every dep
//! index and runs the topological reorder (declaration-stable
//! Kahn: equal-rank services keep their declaration order), the
//! same algorithm the kernel's `reorder_topological` runs — the
//! twin test pins the SDK's reorder output to the kernel's on the
//! same declared table.
//!
//! A vendor builds the table HERE, `settle()`s it (a cycle or a
//! dangling dep is a typed BUILD error, not a boot surprise), and
//! `encode()`s the bytes the integrator drops on PID 1's data page
//! (after the mode byte).

/// The longest service path the wire stores (same bound the
/// kernel's `SERVICE_PATH_MAX` and `sysabi::MAX_PATH` use).
pub const SERVICE_PATH_MAX: usize = 128;
/// The most services one supervisor table may carry.
pub const MAX_SERVICES: usize = 8;
/// The most dependencies one service may name on the wire.
pub const MAX_DEPS: usize = 2;
/// The no-dep sentinel on the wire.
pub const NO_DEP: u16 = 0xFFFF;
/// The encoded record size: budget + path_len + path + 2×u16.
pub const RECORD_BYTES: usize = 2 + SERVICE_PATH_MAX + 2 * MAX_DEPS;

/// The typed refusal for a malformed service/table. Each variant
/// names the vendor's mistake exactly (fail-closed: the supervisor
/// must know its table is broken BEFORE it forks anything).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceError {
    /// A zero budget (a service that never runs is a table typo).
    ZeroBudget,
    /// Empty path, or a path longer than the 128-byte bound.
    BadPathLen,
    /// More services than MAX_SERVICES.
    TableFull,
    /// A dep index pointing past the table (a forward reference
    /// the declarer never filled, or a typo).
    DanglingDep,
    /// The dependency graph has a cycle — no topological order
    /// exists and the supervisor could never settle the table.
    Cycle,
}

/// One supervised service: path, restart budget, and up to two
/// named dependencies (table indices it must run AFTER).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Service {
    pub path: &'static str,
    /// Runs to complete: the supervisor asserts each run's wstatus
    /// == 0 before respawning; budget N with a failing run at k < N
    /// exits naming the failing service index — never a silent
    /// crash absorption.
    pub budget: u8,
    /// The indices this service runs AFTER (declaration indices,
    /// BEFORE the reorder — `Table::settle` translates).
    pub deps: [u16; MAX_DEPS],
}

impl Service {
    /// Declare a service with no dependencies.
    pub fn new(path: &'static str, budget: u8) -> CoreResult<Self, ServiceError> {
        Self::with_deps(path, budget, &[])
    }

    /// Declare a service with dependencies (declaration-index
    /// form; at most 2, per the wire).
    pub fn with_deps(
        path: &'static str,
        budget: u8,
        deps: &[u16],
    ) -> CoreResult<Self, ServiceError> {
        if budget == 0 {
            return Err(ServiceError::ZeroBudget);
        }
        if path.is_empty() || path.len() >= SERVICE_PATH_MAX || path.as_bytes().contains(&0) {
            return Err(ServiceError::BadPathLen);
        }
        if deps.len() > MAX_DEPS {
            return Err(ServiceError::DanglingDep);
        }
        let mut d = [NO_DEP; MAX_DEPS];
        d[..deps.len()].copy_from_slice(deps);
        Ok(Service {
            path,
            budget,
            deps: d,
        })
    }
}

/// The supervisor's table under construction. Push in ANY order —
/// `settle()` validates and reorders; only a CYCLE is a refusal.
#[derive(Debug, Clone, Copy)]
pub struct Table {
    services: [Service; MAX_SERVICES],
    count: usize,
}

impl Table {
    /// An empty table (the supervisor's exit-0-with-nothing case is
    /// the DECLARER's choice, not an error the SDK invents).
    pub fn new() -> Self {
        Table {
            services: [Service {
                path: "",
                budget: 0,
                deps: [NO_DEP; MAX_DEPS],
            }; MAX_SERVICES],
            count: 0,
        }
    }

    /// Append a service in declaration order.
    pub fn push(&mut self, s: Service) -> CoreResult<(), ServiceError> {
        if self.count >= MAX_SERVICES {
            return Err(ServiceError::TableFull);
        }
        self.services[self.count] = s;
        self.count += 1;
        Ok(())
    }

    /// The declared count.
    pub fn len(&self) -> usize {
        self.count
    }

    /// True when the table carries no services.
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Validate + topologically reorder into a settled table: every
    /// dep index must name an EXISTING service (a forward reference
    /// the declarer never filled is a typed refusal), then a
    /// declaration-stable Kahn pass puts each service after its
    /// dependencies (equal-rank services keep declaration order —
    /// the kernel's own reorder property, twin-pinned).
    pub fn settle(&self) -> CoreResult<SettledTable, ServiceError> {
        for s in &self.services[..self.count] {
            for &d in &s.deps {
                if d != NO_DEP && usize::from(d) >= self.count {
                    return Err(ServiceError::DanglingDep);
                }
            }
        }
        // Kahn, declaration-stable: repeatedly take the FIRST
        // unscheduled service whose deps are all scheduled.
        let mut out = Table::new();
        let mut placed = [false; MAX_SERVICES];
        let mut n = 0usize;
        while n < self.count {
            let mut advanced = false;
            for i in 0..self.count {
                if placed[i] {
                    continue;
                }
                let ready = self.services[i]
                    .deps
                    .iter()
                    .all(|&d| d == NO_DEP || placed[usize::from(d)]);
                if ready {
                    out.push(self.services[i])
                        .map_err(|_| ServiceError::TableFull)?;
                    placed[i] = true;
                    n += 1;
                    advanced = true;
                }
            }
            if !advanced {
                // Every remaining service waits on a placed-service
                // cycle — no order exists.
                return Err(ServiceError::Cycle);
            }
        }
        Ok(SettledTable(out))
    }
}

impl Default for Table {
    fn default() -> Self {
        Self::new()
    }
}

/// A validated, dependency-ordered table — the only shape that may
/// be encoded.
#[derive(Debug, Clone, Copy)]
pub struct SettledTable(Table);

impl SettledTable {
    /// The settled count.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// True when the settled table is empty.
    pub fn is_empty(&self) -> bool {
        self.0.len() == 0
    }

    /// Encode onto the data page AFTER the mode byte: count u8, then
    /// per service the 130-byte record. Returns the encoded length
    /// (the caller's `n` for the spawn's data slice) or `None`
    /// when `out` is too small — the buffer bound is the caller's,
    /// and a silent truncation would corrupt the blob's walk.
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        let need = 1 + self.0.count * RECORD_BYTES;
        if out.len() < need {
            return None;
        }
        out[0] = self.0.count as u8;
        let mut at = 1usize;
        for s in &self.0.services[..self.0.count] {
            out[at] = s.budget;
            out[at + 1] = s.path.len() as u8;
            let pb = s.path.as_bytes();
            out[at + 2..at + 2 + pb.len()].copy_from_slice(pb);
            out[at + 2 + pb.len()..at + 2 + SERVICE_PATH_MAX].fill(0);
            let d0 = at + 2 + SERVICE_PATH_MAX;
            for (k, &dep) in s.deps.iter().enumerate() {
                out[d0 + 2 * k] = (dep & 0xFF) as u8;
                out[d0 + 2 * k + 1] = (dep >> 8) as u8;
            }
            at += RECORD_BYTES;
        }
        Some(need)
    }
}

// The std-free Result alias (mirrors the other surface modules).
type CoreResult<T, E> = core::result::Result<T, E>;
