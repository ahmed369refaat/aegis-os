//! The GPU/CPU work router (ADR-0013): long repetitive work goes to the
//! GPU, complex irregular work stays on the CPU — a placement policy
//! the same way `sched` is a placement policy, decided per domain from
//! observable behavior, not per-task hints from the workload itself.
//!
//! ## Why behavior, not hints
//!
//! A workload declaring "I am GPU-shaped" would be an attacker's
//! free pass to the accelerator queue (and real kernels have been
//! burned by exactly that: submit-classification attacks on GPU
//! command queues). The router here scores **what the domain did**:
//! how much of its work repeated, how much control flow it exercised.
//! A domain cannot vote itself onto the GPU; it can only behave in a
//! way the score recognizes, and the score's inputs are capped and
//! saturating so no counter floods it.
//!
//! Scoring contract (the `monitor` module's discipline):
//! - Integer math only (deterministic; no FPU on the kernel path).
//! - Saturating arithmetic everywhere: u64::MAX counters cannot wrap.
//! - Ratios are computed against the *sum* of the same counters that
//!   produced them, so they stay in 0..=100 with no division edge.
//!
//! ## The decision rule
//!
//! Per domain the supervisor records two windows of evidence:
//! - **Repetition** — `repeated_ops` (kernels/iterations that were
//!   byte-identical to the previous submission) vs `total_ops`.
//! - **Complexity** — `branch_ops` (divergent control flow, new
//!   syscall kinds, irregular access patterns) in the same window.
//!
//! A window is **GPU-shaped** when repetition is high *and* branching
//! is low: long steady streams of the same work (matrix tiles, scan
//! lines, bulk copies). It is **CPU-shaped** when either branching is
//! high or repetition is low — complex or irregular work a GPU queue
//! would serialize badly, and where the CPU's deep branch
//! speculation is the actual accelerator.
//!
//! Placement uses a *streak* of windows, not one: a single quiet
//! window must not bounce a domain between engines (the same
//! anti-flap reasoning the behavior monitor applies to escalation).
//! The streak is the consecutive count of same-verdict windows, and
//! the verdict flips only after `hysteresis` consecutive windows
//! disagree with the current placement — flip-flopping costs more
//! than a misplaced window, on real hardware and here.
//!
//! ## Security posture
//!
//! - The router is a policy table: no I/O, no memory access, no
//!   capability surface — `#![forbid(unsafe_code)]` covers the whole
//!   crate this lives in, and nothing here is reachable from ring 3
//!   except through whatever supervisor policy feeds the counters.
//! - Quotas are `u32` counts capped at table size (MAX_ROUTED), and
//!   every id lookup is a linear scan that cannot index out of range.
//! - `set_placement` is supervisor-only by construction: it takes no
//!   user input, only a `Placement` value the supervisor chose.
//! - An unknown domain id is an `Err`, never a panic: a hostile
//!   counter-flood or bogus id fails closed (the domain simply is not
//!   routed — it keeps running on the CPU, the default engine, and
//!   the failure is a log line, not a kernel fault).

/// How many domains the router tracks (same order as the scheduler's
/// table; the console and supervisor occupy slots too).
pub const MAX_ROUTED: usize = 8;

/// Repetition score ≥ this (percent) plus complexity below
/// `COMPLEXITY_MAX` marks a window GPU-shaped.
pub const REPETITION_MIN: u8 = 70;
/// Complexity score ≥ this marks a window CPU-shaped regardless of
/// repetition.
pub const COMPLEXITY_MAX: u8 = 40;

/// Consecutive disagreeing windows before the placement flips (the
/// anti-flap hysteresis; 2 = one spiky window never moves a domain).
pub const HYSTERESIS: u8 = 2;

/// Percent scale the scores live on.
pub const PERCENT_SCALE: u64 = 100;

/// Which engine a domain's work is placed on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Placement {
    /// Long repetitive work: the GPU queue (the accelerator).
    Gpu,
    /// Complex or irregular work: the CPU (branch speculation is the
    /// accelerator for divergent code).
    Cpu,
}

impl Default for Placement {
    /// The fail-closed default: unknown work runs on the CPU.
    fn default() -> Self {
        Placement::Cpu
    }
}

/// The per-window evidence one routed domain accumulates. All counters
/// saturate at u64::MAX — the kernel never wraps a counter (the same
/// contract as `DomainStats`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WorkStats {
    /// Total work submissions observed this window.
    pub total_ops: u64,
    /// Submissions byte-identical to the previous one (repetition).
    pub repeated_ops: u64,
    /// Divergent control-flow events (branches, new syscall kinds,
    /// irregular accesses) this window.
    pub branch_ops: u64,
}

impl WorkStats {
    /// Repetition percent (0..=100): repeated over total.
    /// u128 intermediates — `u64::MAX`-scale counters must not wrap
    /// before the division (the monitor's exact discipline). A window
    /// with no ops has no evidence — repetition 0, the conservative
    /// reading (nothing is "highly repetitive" on zero evidence).
    #[must_use]
    pub fn repetition_pct(&self) -> u8 {
        if self.total_ops == 0 {
            return 0;
        }
        let pct =
            (self.repeated_ops as u128 * PERCENT_SCALE as u128 / self.total_ops as u128) as u64;
        pct.min(u8::MAX as u64) as u8
    }

    /// Complexity percent (0..=100): branching over total, u128
    /// intermediates as above.
    #[must_use]
    pub fn complexity_pct(&self) -> u8 {
        if self.total_ops == 0 {
            return 0;
        }
        let pct = (self.branch_ops as u128 * PERCENT_SCALE as u128 / self.total_ops as u128) as u64;
        pct.min(u8::MAX as u64) as u8
    }
}

/// The verdict one window's evidence produces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowVerdict {
    /// High repetition, low complexity: GPU-shaped.
    GpuShaped,
    /// Complex or irregular: CPU-shaped.
    CpuShaped,
}

/// Score one window of evidence into a verdict — the pure rule.
///
/// GPU-shaped: repetition ≥ `REPETITION_MIN` AND complexity <
/// `COMPLEXITY_MAX`. Everything else is CPU-shaped, including the
/// empty window (no evidence → no accelerator).
#[must_use]
pub fn window_verdict(stats: &WorkStats) -> WindowVerdict {
    if stats.repetition_pct() >= REPETITION_MIN && stats.complexity_pct() < COMPLEXITY_MAX {
        WindowVerdict::GpuShaped
    } else {
        WindowVerdict::CpuShaped
    }
}

/// One routed domain's record: evidence, current placement, and the
/// anti-flap streak machinery.
#[derive(Debug, Clone, Copy)]
pub struct RoutedDomain {
    pub domain_id: u32,
    pub stats: WorkStats,
    pub placement: Placement,
    /// Consecutive windows whose verdict disagreed with the current
    /// placement (the flip counter).
    disagree_streak: u8,
    /// Windows observed (telemetry/tests).
    pub windows: u64,
    /// Placement flips survived (telemetry/tests).
    pub flips: u64,
}

/// The router table: a fixed array, supervisor-driven, fail-closed.
#[derive(Debug)]
pub struct GpuRouter {
    domains: [Option<RoutedDomain>; MAX_ROUTED],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouterError {
    /// Table full (MAX_ROUTED domains already routed).
    TableFull,
    /// No such routed domain.
    UnknownDomain(u32),
}

impl Default for GpuRouter {
    fn default() -> Self {
        Self::new()
    }
}

impl GpuRouter {
    /// An empty router: no domains, no placements.
    #[must_use]
    pub const fn new() -> Self {
        GpuRouter {
            domains: [None; MAX_ROUTED],
        }
    }

    /// Register a domain. Placement starts `Cpu` (fail-closed default:
    /// unknown work never starts on the accelerator).
    pub fn register(&mut self, domain_id: u32) -> Result<(), RouterError> {
        if self.slot(domain_id).is_some() {
            // Already routed: idempotent (the supervisor may probe).
            return Ok(());
        }
        let slot = self.domains.iter().position(Option::is_none);
        let Some(i) = slot else {
            return Err(RouterError::TableFull);
        };
        self.domains[i] = Some(RoutedDomain {
            domain_id,
            stats: WorkStats::default(),
            placement: Placement::Cpu,
            disagree_streak: 0,
            windows: 0,
            flips: 0,
        });
        Ok(())
    }

    /// Remove a domain from routing (it keeps its CPU share either way).
    pub fn unregister(&mut self, domain_id: u32) -> Result<(), RouterError> {
        let Some(i) = self.index_of(domain_id) else {
            return Err(RouterError::UnknownDomain(domain_id));
        };
        self.domains[i] = None;
        Ok(())
    }

    fn index_of(&self, domain_id: u32) -> Option<usize> {
        self.domains
            .iter()
            .flatten()
            .position(|d| d.domain_id == domain_id)
    }

    /// The domain's current placement, or `None` if not routed.
    #[must_use]
    pub fn placement(&self, domain_id: u32) -> Option<Placement> {
        self.index_of(domain_id).map(|i| {
            // SAFETY(usize, not unsafe): index_of returns a position of
            // a Some element; flatten position maps 1:1 onto the array
            // scan below (same iteration order).
            self.domains
                .iter()
                .flatten()
                .nth(i)
                .map(|d| d.placement)
                .unwrap_or_default()
        })
    }

    /// Record one window of evidence for a domain and update its
    /// placement: the verdict accumulates a disagree streak, the
    /// streak crossing `HYSTERESIS` flips the placement (and resets
    /// the streak), an agreeing verdict resets it immediately.
    ///
    /// Returns the (possibly new) placement after the window.
    pub fn observe_window(
        &mut self,
        domain_id: u32,
        stats: WorkStats,
    ) -> Result<Placement, RouterError> {
        let Some(i) = self.index_of(domain_id) else {
            return Err(RouterError::UnknownDomain(domain_id));
        };
        let d = self
            .domains
            .iter_mut()
            .flatten()
            .nth(i)
            .expect("index_of returned a Some position");
        d.stats = stats;
        d.windows = d.windows.saturating_add(1);
        let verdict = window_verdict(&stats);
        let agrees = matches!(
            (verdict, d.placement),
            (WindowVerdict::GpuShaped, Placement::Gpu) | (WindowVerdict::CpuShaped, Placement::Cpu)
        );
        if agrees {
            d.disagree_streak = 0;
        } else {
            d.disagree_streak = d.disagree_streak.saturating_add(1);
            if d.disagree_streak >= HYSTERESIS {
                d.placement = match d.placement {
                    Placement::Cpu => Placement::Gpu,
                    Placement::Gpu => Placement::Cpu,
                };
                d.flips = d.flips.saturating_add(1);
                d.disagree_streak = 0;
            }
        }
        Ok(d.placement)
    }

    /// Force a placement (supervisor override — policy, not user API).
    /// Resets the disagree streak: an override is a decision, and the
    /// next window's evidence starts accumulating toward it fresh.
    pub fn set_placement(
        &mut self,
        domain_id: u32,
        placement: Placement,
    ) -> Result<(), RouterError> {
        let Some(i) = self.index_of(domain_id) else {
            return Err(RouterError::UnknownDomain(domain_id));
        };
        if let Some(d) = self.domains.iter_mut().flatten().nth(i) {
            d.placement = placement;
            d.disagree_streak = 0;
        }
        Ok(())
    }

    /// Read one routed record back (telemetry/tests).
    #[must_use]
    pub fn domain(&self, domain_id: u32) -> Option<RoutedDomain> {
        self.index_of(domain_id)
            .and_then(|i| self.domains.iter().flatten().nth(i).copied())
    }

    /// How many domains are routed.
    #[must_use]
    pub fn len(&self) -> usize {
        self.domains.iter().flatten().count()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// A private slot probe used by register's idempotence check.
    fn slot(&self, domain_id: u32) -> Option<()> {
        self.index_of(domain_id).map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Evidence for a pure long-repetitive stream: every op identical,
    /// no branching. The GPU's bread and butter.
    fn repetitive(n: u64) -> WorkStats {
        WorkStats {
            total_ops: n,
            repeated_ops: n,
            branch_ops: 0,
        }
    }

    /// Evidence for complex irregular work: constant fresh control flow.
    fn branching(n: u64) -> WorkStats {
        WorkStats {
            total_ops: n,
            repeated_ops: 0,
            branch_ops: n,
        }
    }

    /// Evidence for a mixed stream: `r` repeated + `b` divergent ops.
    fn mixed(r: u64, b: u64) -> WorkStats {
        WorkStats {
            total_ops: r + b,
            repeated_ops: r,
            branch_ops: b,
        }
    }

    // ── the pure rule ────────────────────────────────────────────────

    /// The rule the whole module exists for: long repetitive → GPU,
    /// complex irregular → CPU. Pinned at the boundary values.
    #[test]
    fn repetitive_long_work_is_gpu_shaped() {
        assert_eq!(
            window_verdict(&repetitive(10_000)),
            WindowVerdict::GpuShaped
        );
        // Length is not the signal — shape is: 6 repetitive ops is as
        // GPU-shaped as 10,000 (the queue costs the same either way).
        assert_eq!(window_verdict(&repetitive(6)), WindowVerdict::GpuShaped);
    }

    #[test]
    fn complex_irregular_work_is_cpu_shaped() {
        assert_eq!(window_verdict(&branching(1_000)), WindowVerdict::CpuShaped);
        // A branch-heavy mix is CPU-shaped even with substantial
        // repetition: 60% repeated with 40% branching (at the
        // complexity ceiling, >= rule) is a serialized mess on a GPU
        // queue and the rule says so.
        assert_eq!(window_verdict(&mixed(60, 40)), WindowVerdict::CpuShaped);
        // One point under the ceiling still refuses — repetition below
        // the floor cannot buy the GPU either way.
        assert_eq!(window_verdict(&mixed(69, 31)), WindowVerdict::CpuShaped);
    }

    /// No evidence (an empty window) is CPU-shaped: fail-closed, the
    /// accelerator is never granted on zero evidence.
    #[test]
    fn empty_window_is_cpu_shaped() {
        assert_eq!(
            window_verdict(&WorkStats::default()),
            WindowVerdict::CpuShaped
        );
        assert_eq!(repetitive(0).repetition_pct(), 0);
        assert_eq!(branching(0).complexity_pct(), 0);
    }

    /// Percentages are exact at the thresholds they gate on.
    #[test]
    fn percentages_are_exact() {
        // 7/10 repeated = 70% — exactly the GPU floor.
        assert_eq!(mixed(7, 3).repetition_pct(), 70);
        // 3/10 branching = 30% < 40 ceiling.
        assert_eq!(mixed(7, 3).complexity_pct(), 30);
        // 70/100: totals that divide evenly carry no rounding at all.
        assert_eq!(mixed(70, 30).repetition_pct(), 70);
        assert_eq!(mixed(70, 30).complexity_pct(), 30);
        // 4/10 = 40% complexity: AT the ceiling is CPU (>= rule).
        assert_eq!(mixed(60, 40).complexity_pct(), 40);
        assert_eq!(window_verdict(&mixed(60, 40)), WindowVerdict::CpuShaped);
        // 69% repetition is one point under the GPU floor: CPU.
        assert_eq!(window_verdict(&mixed(69, 31)), WindowVerdict::CpuShaped);
        // 30% complexity with 70% repetition: the last GPU-shaped step.
        assert_eq!(window_verdict(&mixed(70, 30)), WindowVerdict::GpuShaped);
    }

    /// Saturation: u64::MAX-scale counters compute their true ratios
    /// (u128 intermediates — the multiplication itself cannot wrap).
    #[test]
    fn counters_saturate_instead_of_wrapping() {
        let s = WorkStats {
            total_ops: u64::MAX,
            repeated_ops: u64::MAX,
            branch_ops: 0,
        };
        assert_eq!(s.repetition_pct(), 100);
        assert_eq!(s.complexity_pct(), 0);
        assert_eq!(window_verdict(&s), WindowVerdict::GpuShaped);
        let s2 = WorkStats {
            total_ops: u64::MAX,
            repeated_ops: 0,
            branch_ops: u64::MAX,
        };
        assert_eq!(s2.repetition_pct(), 0);
        assert_eq!(s2.complexity_pct(), 100);
        // An even split at the very top of the counter range: with the
        // total exactly twice the part, the ratio is exactly 50 (a
        // MAX/2-over-MAX split is 49.99 truncated — integer division,
        // the documented floor).
        let half = u64::MAX / 2;
        let s3 = WorkStats {
            total_ops: 2 * half,
            repeated_ops: half,
            branch_ops: half,
        };
        assert_eq!(s3.repetition_pct(), 50);
        assert_eq!(s3.complexity_pct(), 50);
    }

    // ── the router table ────────────────────────────────────────────

    /// Registration: fail-closed default placement, idempotent re-add,
    /// bounded table, unknown-id errors (never panics).
    #[test]
    fn registration_defaults_fail_closed() {
        let mut r = GpuRouter::new();
        assert!(r.is_empty());
        r.register(1).unwrap();
        assert_eq!(r.placement(1), Some(Placement::Cpu));
        // Re-register is idempotent, not a TableFull.
        r.register(1).unwrap();
        assert_eq!(r.len(), 1);
        // Unknown domains Err, not panic.
        assert_eq!(r.placement(99), None);
        assert_eq!(
            r.set_placement(99, Placement::Gpu),
            Err(RouterError::UnknownDomain(99))
        );
        assert_eq!(
            r.observe_window(99, repetitive(100)),
            Err(RouterError::UnknownDomain(99))
        );
    }

    #[test]
    fn table_is_bounded_at_max_routed() {
        let mut r = GpuRouter::new();
        for id in 0..MAX_ROUTED as u32 {
            r.register(id).unwrap();
        }
        assert_eq!(r.len(), MAX_ROUTED);
        assert_eq!(r.register(MAX_ROUTED as u32), Err(RouterError::TableFull));
        // Unregister frees the slot for reuse.
        r.unregister(3).unwrap();
        r.register(MAX_ROUTED as u32).unwrap();
        assert_eq!(r.len(), MAX_ROUTED);
    }

    // ── the placement machinery ─────────────────────────────────────

    /// The headline behavior: a domain whose windows are long
    /// repetitive work migrates to the GPU after the hysteresis, and
    /// a complex domain stays on the CPU forever.
    #[test]
    fn long_repetitive_domain_migrates_to_gpu() {
        let mut r = GpuRouter::new();
        r.register(5).unwrap();
        // Window 1: disagrees (Cpu placement, GpuShaped verdict) —
        // streak 1, no flip (one window is never enough).
        assert_eq!(
            r.observe_window(5, repetitive(4_096)).unwrap(),
            Placement::Cpu
        );
        // Window 2: streak hits HYSTERESIS → the flip.
        assert_eq!(
            r.observe_window(5, repetitive(4_096)).unwrap(),
            Placement::Gpu
        );
        let d = r.domain(5).unwrap();
        assert_eq!(d.windows, 2);
        assert_eq!(d.flips, 1);
    }

    #[test]
    fn complex_domain_never_leaves_the_cpu() {
        let mut r = GpuRouter::new();
        r.register(7).unwrap();
        for _ in 0..10 {
            assert_eq!(r.observe_window(7, branching(512)).unwrap(), Placement::Cpu);
        }
        assert_eq!(r.domain(7).unwrap().flips, 0);
    }

    /// Anti-flap: one spiky GPU-shaped window inside a complex run
    /// does not bounce the domain — the disagree streak resets on the
    /// first agreeing window.
    #[test]
    fn one_spiky_window_does_not_flip() {
        let mut r = GpuRouter::new();
        r.register(9).unwrap();
        // Complex run, then ONE repetitive-looking window, then complex
        // again: the placement must never move.
        for _ in 0..3 {
            r.observe_window(9, branching(256)).unwrap();
        }
        r.observe_window(9, repetitive(2_048)).unwrap();
        for _ in 0..3 {
            r.observe_window(9, branching(256)).unwrap();
        }
        assert_eq!(r.placement(9), Some(Placement::Cpu));
        assert_eq!(r.domain(9).unwrap().flips, 0);
    }

    /// A domain that flips GPU→CPU flips back the same honest way:
    /// hysteresis is symmetric, no engine is sticky.
    #[test]
    fn flips_are_symmetric_and_reset() {
        let mut r = GpuRouter::new();
        r.register(2).unwrap();
        r.observe_window(2, repetitive(1_000)).unwrap();
        r.observe_window(2, repetitive(1_000)).unwrap();
        assert_eq!(r.placement(2), Some(Placement::Gpu));
        // The stream turns complex: two disagreeing windows flip back.
        r.observe_window(2, branching(1_000)).unwrap();
        assert_eq!(
            r.placement(2),
            Some(Placement::Gpu),
            "one window must not flip"
        );
        r.observe_window(2, branching(1_000)).unwrap();
        assert_eq!(r.placement(2), Some(Placement::Cpu));
        assert_eq!(r.domain(2).unwrap().flips, 2);
        // And the streak reset is real: the next complex window is an
        // agreement (no flip), the next repetitive pair flips again.
        r.observe_window(2, branching(1_000)).unwrap();
        assert_eq!(r.domain(2).unwrap().flips, 2);
        r.observe_window(2, repetitive(1_000)).unwrap();
        r.observe_window(2, repetitive(1_000)).unwrap();
        assert_eq!(r.placement(2), Some(Placement::Gpu));
        assert_eq!(r.domain(2).unwrap().flips, 3);
    }

    /// The supervisor override wins immediately and resets the streak:
    /// after a forced GPU placement, one complex window does not
    /// bounce it back (streak 1 < hysteresis).
    #[test]
    fn supervisor_override_is_immediate_and_resets_streak() {
        let mut r = GpuRouter::new();
        r.register(4).unwrap();
        r.set_placement(4, Placement::Gpu).unwrap();
        assert_eq!(r.placement(4), Some(Placement::Gpu));
        // One complex window after the override: streak 1, no flip.
        r.observe_window(4, branching(1_024)).unwrap();
        assert_eq!(r.placement(4), Some(Placement::Gpu));
        // A second one: the evidence wins honestly.
        r.observe_window(4, branching(1_024)).unwrap();
        assert_eq!(r.placement(4), Some(Placement::Cpu));
    }

    /// The mixed-shape case that argues for the whole design: mostly
    /// repetitive with substantial branching sits on the CPU until the
    /// branching fades — the boundary is where it belongs.
    #[test]
    fn mixed_work_migrates_only_when_branching_fades() {
        let mut r = GpuRouter::new();
        r.register(6).unwrap();
        // 90 repeated / 50 branching (total 140): repetition 64% is
        // under the floor, so the branching keeps it on the CPU.
        for _ in 0..4 {
            assert_eq!(r.observe_window(6, mixed(90, 50)).unwrap(), Placement::Cpu);
        }
        // The branching fades (90/30, total 120): repetition 75%,
        // complexity 25% — GPU-shaped, two windows to cross the
        // hysteresis.
        r.observe_window(6, mixed(90, 30)).unwrap();
        assert_eq!(r.placement(6), Some(Placement::Cpu));
        r.observe_window(6, mixed(90, 30)).unwrap();
        assert_eq!(r.placement(6), Some(Placement::Gpu));
    }
}
