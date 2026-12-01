//! Multiboot v1 boot-information parsing (pure functions, host-testable).
//!
//! The raw words are read from the info struct by `kmain` (via `memops`,
//! since the struct sits at a loader-chosen physical address); everything
//! after that is decided here, deterministically, with tests.

/// The value a multiboot v1 loader leaves in EAX at entry.
pub const BOOT_MAGIC: u32 = 0x2BADB002;

/// "mem_lower/mem_upper valid" flag (bit 0 of the info flags word).
pub const FLAG_MEM_INFO: u32 = 1 << 0;

/// The three words of the multiboot info struct M1 cares about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemInfo {
    pub flags: u32,
    pub mem_lower_kb: u32,
    pub mem_upper_kb: u32,
}

impl MemInfo {
    /// Whether the loader provided the memory-size fields at all.
    #[must_use]
    pub fn has_mem(&self) -> bool {
        self.flags & FLAG_MEM_INFO != 0
    }

    /// Highest byte of low memory implied by `mem_upper`
    /// (which counts KiB *above* the 1 MiB mark).
    #[must_use]
    pub fn top_of_low_mem(&self) -> u64 {
        1024 * 1024 + self.mem_upper_kb as u64 * 1024
    }

    /// Whether `[base, base+len)` lies fully inside reported low RAM
    /// (and above the kernel load area). This is the gate for claiming
    /// the M1 frame pool.
    #[must_use]
    pub fn contains(&self, base: u64, len: u64) -> bool {
        self.has_mem()
            && base >= 1024 * 1024
            && base
                .checked_add(len)
                .is_some_and(|end| end <= self.top_of_low_mem())
    }
}

/// Parse the raw words into a `MemInfo`.
#[must_use]
pub fn parse(flags: u32, mem_lower: u32, mem_upper: u32) -> MemInfo {
    MemInfo {
        flags,
        mem_lower_kb: mem_lower,
        mem_upper_kb: mem_upper,
    }
}

/// P4-1b (ADR-0043): the multiboot v1 MODULE list — GRUB's initrd.
///
/// With FLAG_MODS set, the info struct's words at +20/+24 hold
/// mods_count and mods_addr (physical). Each module is one 16-byte
/// descriptor: mod_start (u32), mod_end (u32), cmdline (u32),
/// pad (u32). GRUB page-aligns modules (the stub's MB_FLAGS asks it
/// to) and leaves them in low RAM — the same region the direct map
/// already reaches. Everything here is PURE over the raw words kmain
/// reads; the geometry checks are the discipline the rest of this
/// file already follows (nothing trusts the loader beyond what is
/// validated).
pub const FLAG_MODS: u32 = 1 << 3;

/// R1-1 (the product-runtime round): bit 2 of the multiboot info
/// flags — "the `cmdline` field (info+16) is valid". QEMU's
/// `-kernel ... -append` and GRUB's `kernel ... -- ...` both set it;
/// a bare boot leaves it clear. The kernel treats an absent cmdline
/// as the PROOF boot (the default, every existing lane unchanged).
pub const FLAG_CMDLINE: u32 = 1 << 2;

/// The longest cmdline the kernel will parse (bytes). A longer line
/// is truncated at the token boundary, never trusted past its end —
/// the same bounded-copy discipline every user string already
/// follows (SYS_EXEC's path marshal, for one).
pub const MAX_CMDLINE: usize = 128;

/// R1-1: does the parsed cmdline carry the product-mode token? The
/// scan is over the BOUNDED, kernel-owned copy (the caller read it
/// out of the direct map first); the token must be whole —
/// `aegis.product=1` as its own whitespace-delimited word, never a
/// substring accident (`xaegis.product=1` does not count). PURE,
/// host-testable: `read` is the same injected accessor the module
/// parser uses.
#[must_use]
pub fn cmdline_has_product_token(line: &[u8]) -> bool {
    const TOKEN: &[u8] = b"aegis.product=1";
    let n = line.len();
    let mut i = 0usize;
    while i < n {
        // Skip separators (space, tab, anything non-printable).
        while i < n && !(line[i].is_ascii_graphic()) {
            i += 1;
        }
        let start = i;
        while i < n && line[i].is_ascii_graphic() {
            i += 1;
        }
        if &line[start..i] == TOKEN {
            return true;
        }
    }
    false
}

/// One parsed module descriptor (start/end are PHYSICAL addresses).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModInfo {
    pub start: u64,
    pub end: u64,
}

impl ModInfo {
    /// The module's byte length (checked: end < start decays to 0 —
    /// a hostile descriptor claims nothing).
    #[must_use]
    pub fn len(&self) -> u64 {
        self.end.saturating_sub(self.start)
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Whether the module lies fully inside `[lo, hi)` — the caller's
    /// RAM bounds (e.g. below the frame pool, above 1 MiB).
    #[must_use]
    pub fn inside(&self, lo: u64, hi: u64) -> bool {
        self.start >= lo && self.end.checked_add(1).is_some_and(|e| e <= hi)
    }
}

/// Parse module `idx` out of a mods array whose raw words kmain read
/// (4 words per descriptor, in order start/end/cmdline/pad). Returns
/// None when the flag is clear, the index is out of range, or the
/// words fail the geometry checks — same refusal discipline as
/// `MemInfo::contains`.
#[must_use]
pub fn parse_mod(
    flags: u32,
    mods_count: u32,
    _mods_addr: u64,
    idx: usize,
    words: [u32; 4],
) -> Option<ModInfo> {
    if flags & FLAG_MODS == 0 {
        return None;
    }
    if idx >= usize::try_from(mods_count).unwrap_or(usize::MAX) {
        return None;
    }
    let m = ModInfo {
        start: u64::from(words[0]),
        end: u64::from(words[1]),
    };
    // A module that wraps or sits below the 1 MiB line is not RAM the
    // kernel may read: refuse it wholesale (GRUB's own contract keeps
    // modules above the loader's load base, but hostile or exotic
    // loaders get no trust).
    if m.end < m.start || m.start < 1024 * 1024 {
        return None;
    }
    Some(m)
}

/// How many words of the mods array to read for `count` modules
/// (each descriptor is 4 words). Bounded by the same count kmain
/// will iterate — the caller allocates the scratch.
#[must_use]
pub fn mods_words(count: u32) -> usize {
    4 * usize::try_from(count).unwrap_or(usize::MAX / 4).min(16)
}

#[cfg(test)]
mod tests {
    use super::*;

    // QEMU `-m 128M -machine pc` typically reports ~126 MiB upper.
    fn qemu_like() -> MemInfo {
        parse(FLAG_MEM_INFO, 639, 129_000)
    }

    // R1-1 (the product-runtime round): the cmdline token scan.
    // Four shapes: the token alone, the token among neighbors, the
    // SUBSTRING accident (must NOT count — a whole-word scan, not a
    // strstr), and the absent/empty line. The scan is pure and
    // bounded; these pin the discipline the kmain gate reads.
    #[test]
    fn cmdline_product_token_shapes() {
        assert!(cmdline_has_product_token(b"aegis.product=1"));
        assert!(cmdline_has_product_token(
            b"console=ttyS0 aegis.product=1 quiet"
        ));
        // Whole-word only: a longer token containing it does not
        // count (the substring accident), nor a different value.
        assert!(!cmdline_has_product_token(b"xaegis.product=1"));
        assert!(!cmdline_has_product_token(b"aegis.product=0"));
        assert!(!cmdline_has_product_token(b"aegis.product=12"));
        // Absent / empty / separators-only.
        assert!(!cmdline_has_product_token(b""));
        assert!(!cmdline_has_product_token(b"console=ttyS0"));
        assert!(!cmdline_has_product_token(b"   "));
        // The token at the very end of a full-width line (the
        // boundary the bounded copy must not clip into a false
        // positive).
        let mut full = [b'x'; MAX_CMDLINE];
        let tok = b" aegis.product=1";
        full[MAX_CMDLINE - tok.len()..].copy_from_slice(tok);
        assert!(cmdline_has_product_token(&full));
    }

    #[test]
    fn magic_value_is_the_multiboot_one() {
        assert_eq!(BOOT_MAGIC, 0x2BADB002);
    }

    #[test]
    fn has_mem_follows_flag_bit() {
        assert!(parse(1, 0, 0).has_mem());
        assert!(!parse(0, 639, 129_000).has_mem());
        assert!(parse(0x7, 639, 129_000).has_mem(), "bit 0 set among others");
    }

    #[test]
    fn top_of_low_mem_counts_above_one_mib() {
        let mi = parse(FLAG_MEM_INFO, 639, 1);
        assert_eq!(mi.top_of_low_mem(), 1024 * 1024 + 1024);
    }

    #[test]
    fn contains_accepts_pool_inside_low_memory() {
        let mi = qemu_like();
        // The M1 pool: 16..17 MiB.
        assert!(mi.contains(16 * 1024 * 1024, 1024 * 1024));
    }

    #[test]
    fn contains_rejects_out_of_range_and_below_kernel() {
        let mi = qemu_like();
        // Above the reported top.
        assert!(!mi.contains(mi.top_of_low_mem(), 4096));
        // End exactly at the top is fine; one byte more is not.
        assert!(mi.contains(mi.top_of_low_mem() - 4096, 4096));
        assert!(!mi.contains(mi.top_of_low_mem() - 4096, 4097));
        // Below the 1 MiB kernel area (kernel image / loader data).
        assert!(!mi.contains(0, 4096));
        assert!(!mi.contains(512 * 1024, 4096));
        // Without the mem-info flag nothing may be claimed.
        let blind = parse(0, 639, 129_000);
        assert!(!blind.contains(16 * 1024 * 1024, 1024 * 1024));
    }

    #[test]
    fn contains_handles_wraparound_safely() {
        let mi = qemu_like();
        assert!(
            !mi.contains(u64::MAX, 1),
            "base+len must not wrap into 'fits'"
        );
        assert!(!mi.contains(u64::MAX - 100, 4096));
    }

    // ── P4-1b: the module list ─────────────────────────────────────

    #[test]
    fn parse_mod_requires_the_flag() {
        // Words that WOULD parse — but the flag is clear.
        assert!(parse_mod(0, 1, 0x10000, 0, [0x200000, 0x300000, 0, 0]).is_none());
        // Set among others: fine.
        assert!(parse_mod(FLAG_MODS | 1, 1, 0x10000, 0, [0x200000, 0x300000, 0, 0]).is_some());
    }

    #[test]
    fn parse_mod_bounds_the_index() {
        let f = FLAG_MODS;
        assert!(parse_mod(f, 2, 0x10000, 0, [0x200000, 0x300000, 0, 0]).is_some());
        assert!(parse_mod(f, 2, 0x10000, 1, [0x300000, 0x400000, 0, 0]).is_some());
        assert!(
            parse_mod(f, 2, 0x10000, 2, [0, 0, 0, 0]).is_none(),
            "out of range"
        );
        // A huge count cannot panic the usize conversion.
        assert!(parse_mod(f, u32::MAX, 0x10000, 5, [0x200000, 0x300000, 0, 0]).is_some());
    }

    #[test]
    fn parse_mod_refuses_wrap_and_low_memory() {
        let f = FLAG_MODS;
        // end < start: hostile wrap.
        assert!(parse_mod(f, 1, 0, 0, [0x300000, 0x200000, 0, 0]).is_none());
        // Below the 1 MiB line (loader/kernel area — not module RAM).
        assert!(parse_mod(f, 1, 0, 0, [0x80000, 0x90000, 0, 0]).is_none());
        // Empty module (start == end, above 1 MiB): parses, len 0.
        let m = parse_mod(f, 1, 0, 0, [0x200000, 0x200000, 0, 0]).unwrap();
        assert_eq!(m.len(), 0);
        assert!(m.is_empty());
    }

    #[test]
    fn mod_len_and_inside_are_checked() {
        let m = ModInfo {
            start: 0x200000,
            end: 0x300000,
        };
        assert_eq!(m.len(), 0x100000);
        assert!(!m.is_empty());
        // Fully inside a generous window.
        assert!(m.inside(0x100000, 0x8000000));
        // Outside on either side.
        assert!(!m.inside(0x250000, 0x8000000), "start below lo");
        assert!(!m.inside(0x100000, 0x280000), "end above hi");
        // end = u64::MAX itself: end+1 overflows, checked_add yields
        // None, and the module is refused instead of wrapping inside.
        let mw = ModInfo {
            start: 0x200000,
            end: u64::MAX,
        };
        assert!(!mw.inside(0x100000, u64::MAX), "end+1 would wrap");
        // A normal end+1 == hi is still inside.
        let m2 = ModInfo {
            start: 0x200000,
            end: 0x2FFFFF,
        };
        assert!(m2.inside(0x100000, 0x300000), "end+1 == hi is inside");
    }

    #[test]
    fn mods_words_scales_with_count_and_caps_at_sixteen() {
        assert_eq!(mods_words(0), 0);
        assert_eq!(mods_words(1), 4);
        assert_eq!(mods_words(3), 12);
        // The scratch is capped at 16 descriptors worth of words.
        assert_eq!(mods_words(99), 64);
        assert_eq!(mods_words(u32::MAX), 64, "no panic on a hostile count");
    }
}
