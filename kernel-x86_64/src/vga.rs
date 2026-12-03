//! VGA text-mode console driver (ADR-0013): a real screen beside the
//! serial line.
//!
//! Design, in one breath: the console engine (grid logic — bounds,
//! newline/tab handling, scrolling, attributes) is a PURE structure
//! the host tests exercise exhaustively; the `console` module is the
//! kernel's one screen instance — its state lives in atomics (one
//! `AtomicU16` per cell, so a cell is never torn), guarded by a
//! one-writer ticket that keeps multi-cell operations (scroll, clear)
//! coherent as units. Screen updates write each cell to the VGA RAM at
//! physical 0xB8000 through `memops::write_u16` (the allowlisted
//! volatile layer — one 2-byte device transaction per cell, ADR-0013),
//! and the hardware cursor follows through CRT controller ports
//! 0x3D4/0x3D5 via `hw::outb`. **Zero `unsafe` in this module** — the
//! same discipline the LAPIC driver proved works (identical
//! `memops`/`hw` primitives, ADR-0012).
//!
//! ## Security posture (reviewed like everything else here)
//!
//! - **Bounds before every cell write.** The driver is a
//!   fixed-capacity device (80×25 = 2000 cells); every write path
//!   (`put_cell`, `clear`, `write`, `scroll`) computes the cell index
//!   from cursor coordinates and the index must satisfy
//!   `index < CELLS`, or the write is refused. A cursor that walks
//!   past the last cell wraps through the scroll path — it can never
//!   reach the byte after the framebuffer, unlike a naive
//!   `vram[row*80+col]` that trusts its inputs.
//! - **No ring-3 surface.** Nothing here is reachable from user code:
//!   no syscall, no capability, no shared memory. The console is
//!   kernel-write-only; the screen is an output device, and the
//!   driver treats it that way (a hostile domain cannot forge
//!   cursor coordinates, because it can never call in).
//! - **MMIO width discipline.** Cell writes are exactly 2 bytes
//!   (ADR-0013: character + attribute in one transaction); CRT
//!   registers go out as paired single-byte port writes (index, then
//!   data) the way the 6845 requires.
//! - **Integer-only, saturating arithmetic.** No FPU, no unwrap, no
//!   panic path in the write loop: a kernel console that can panic
//!   would be a denial-of-service lever against the very audit trail
//!   a security incident needs.
//!
//! ## Layering (why the engine and the screen are separate)
//!
//! The `Console` engine never touches hardware: its grid is an array
//! it owns, its methods are pure grid logic, and the host tests run
//! them against ordinary memory. The `console` module is the only
//! place MMIO happens — view (load atomics) → run engine → store
//! (atomics + MMIO) — so the device-facing code is one small, fully
//! reviewed surface instead of being smeared across the engine.

/// Physical base of the VGA text-mode framebuffer (MMIO via the direct
/// map, ADR-0002: PA 0xB8000 is inside the stub's 1 GiB window).
pub const VRAM_BASE: u64 = 0xB8000;

/// Text grid geometry: 80 columns × 25 rows.
pub const COLS: usize = 80;
pub const ROWS: usize = 25;
/// Total cells in the grid — the capacity every bounds check is against.
pub const CELLS: usize = COLS * ROWS;

/// CRT controller ports (color text mode = 0x3D4/0x3D5 pair).
#[cfg(not(test))]
const CRTC_INDEX: u16 = 0x3D4;
#[cfg(not(test))]
const CRTC_DATA: u16 = 0x3D5;
/// CRTC registers for the hardware cursor position (a 16-bit split).
#[cfg(not(test))]
const CRTC_CURSOR_HI: u8 = 0x0E;
#[cfg(not(test))]
const CRTC_CURSOR_LO: u8 = 0x0F;

/// Foreground/background attribute nibbles → one cell's attribute byte.
#[must_use]
pub const fn attr(fg: u8, bg: u8) -> u8 {
    (bg << 4) | (fg & 0x0F)
}

/// The default palette entry used at boot: light-grey on black.
pub const ATTR_DEFAULT: u8 = attr(7, 0);
/// The heading palette entry: white on black.
pub const ATTR_HEAD: u8 = attr(15, 0);
/// The verdict/security palette entry: light-green on black.
pub const ATTR_OK: u8 = attr(10, 0);
/// The error palette entry: light-red on black.
pub const ATTR_ERR: u8 = attr(12, 0);
/// The domain/monitor palette entry: light-cyan on black.
pub const ATTR_INFO: u8 = attr(11, 0);
/// The scheduler palette entry: light-brown on black.
pub const ATTR_SCHED: u8 = attr(14, 0);

/// One text cell: a code page 437 byte plus its attribute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cell(u16);

impl Cell {
    /// Build a cell from a byte and its attribute.
    #[must_use]
    pub const fn new(ch: u8, attribute: u8) -> Self {
        Cell((attribute as u16) << 8 | ch as u16)
    }
    /// The character byte.
    #[must_use]
    pub const fn ch(self) -> u8 {
        (self.0 & 0xFF) as u8
    }
    /// The attribute byte.
    #[must_use]
    pub const fn attribute(self) -> u8 {
        (self.0 >> 8) as u8
    }
    /// The raw 16-bit cell (the single MMIO transaction).
    #[must_use]
    pub const fn raw(self) -> u16 {
        self.0
    }
    /// Rebuild a cell from its raw 16-bit form (the atomic cell's
    /// load twin).
    #[must_use]
    pub const fn from_raw(raw: u16) -> Self {
        Cell(raw)
    }
}

/// The console ENGINE: pure grid logic, no hardware. The host tests
/// run this directly; the kernel's screen instance (the `console`
/// module) drives the same engine over atomic cells.
#[derive(Debug, Clone, Copy)]
pub struct Console {
    cells: [Cell; CELLS],
    cursor: usize,
    attribute: u8,
}

impl Default for Console {
    fn default() -> Self {
        Self::new(ATTR_DEFAULT)
    }
}

impl Console {
    /// A fresh console: blank grid (spaces carrying the active
    /// attribute), cursor home, that attribute for new text.
    #[must_use]
    pub const fn new(attribute: u8) -> Self {
        Console {
            cells: [Cell::new(b' ', attribute); CELLS],
            cursor: 0,
            attribute,
        }
    }

    /// Rebuild a console from stored state (the `console` module's
    /// atomic words): grid cells, cursor, attribute.
    #[must_use]
    pub const fn restore(cells: [Cell; CELLS], cursor: usize, attribute: u8) -> Self {
        Console {
            cells,
            cursor,
            attribute,
        }
    }

    /// The attribute new characters currently arrive with.
    #[must_use]
    pub const fn attribute_now(&self) -> u8 {
        self.attribute
    }

    /// Change the attribute subsequent characters carry.
    pub fn set_attribute(&mut self, attribute: u8) {
        self.attribute = attribute;
    }

    /// Read one cell (pure — host tests read the grid through this).
    #[must_use]
    pub fn cell(&self, index: usize) -> Option<Cell> {
        self.cells.get(index).copied()
    }

    /// Current linear cursor position (0..CELLS).
    #[must_use]
    pub const fn cursor(&self) -> usize {
        self.cursor
    }

    /// (row, col) of the cursor, or `None` only if the cursor itself is
    /// out of bounds — which `write_byte`'s clamps make impossible.
    #[must_use]
    pub fn cursor_pos(&self) -> Option<(usize, usize)> {
        if self.cursor < CELLS {
            Some((self.cursor / COLS, self.cursor % COLS))
        } else {
            None
        }
    }

    /// Write one cell at `index` — the single choke point every write
    /// path goes through. Out-of-range indices are REFUSED, not
    /// wrapped: the framebuffer is exactly CELLS long, and this check
    /// is the whole reason a runaway cursor cannot write past it.
    /// (MMIO is deliberately NOT here: the grid engine is pure — the
    /// `console` module owns the screen writes, one cell per 2-byte
    /// MMIO transaction, ADR-0013.)
    fn put_cell(&mut self, index: usize, cell: Cell) {
        if let Some(slot) = self.cells.get_mut(index) {
            *slot = cell;
        }
    }

    /// Clear the whole grid to blank cells (attribute kept) and send
    /// the cursor home. The whole grid is rewritten through `put_cell`
    /// — same bounds-checked path, no bulk raw pointer sweep.
    pub fn clear(&mut self) {
        let blank = Cell::new(b' ', self.attribute);
        for i in 0..CELLS {
            self.put_cell(i, blank);
        }
        self.cursor = 0;
    }

    /// Scroll one row up: rows 1..ROWS move to 0..ROWS-1, the last row
    /// becomes blank, and the cursor moves up one row (the text that
    /// reached the bottom is preserved on screen). Every copied cell
    /// re-enters through `put_cell` — the destination index is bounds
    /// checked by the same rule, and the source reads are plain array
    /// accesses that cannot leave the grid.
    pub fn scroll(&mut self) {
        for row in 1..ROWS {
            for col in 0..COLS {
                let src = row * COLS + col;
                let dst = src - COLS;
                let cell = self.cells[src];
                self.put_cell(dst, cell);
            }
        }
        let blank = Cell::new(b' ', self.attribute);
        let last = (ROWS - 1) * COLS;
        for col in 0..COLS {
            self.put_cell(last + col, blank);
        }
        // Cursor: one row up, clamped at the home row.
        self.cursor = self.cursor.saturating_sub(COLS);
    }

    /// Write one byte at the cursor and advance: newlines jump to the
    /// next row start, carriage return to the current row start, tabs
    /// advance to the next 8-column stop, and printable bytes land in
    /// their cell. A cursor at the end of the last row scrolls first —
    /// the two growth directions (past EOL, past last row) are the
    /// only ones that can push past CELLS, and both are intercepted.
    pub fn write_byte(&mut self, ch: u8) {
        match ch {
            b'\n' => {
                let (_, col) = self.cursor_pos().unwrap_or((ROWS - 1, COLS - 1));
                self.cursor += COLS - col;
                if self.cursor >= CELLS {
                    self.scroll();
                    self.cursor = (ROWS - 1) * COLS;
                }
            }
            b'\r' => {
                let (_, col) = self.cursor_pos().unwrap_or((ROWS - 1, COLS - 1));
                self.cursor -= col;
            }
            b'\t' => {
                // Advance to the next 8-column stop, never backward
                // (a tab at or past the stop stays put — the terminal
                // convention a screen grid needs so the cursor math
                // stays monotone).
                let next_stop = (self.cursor / 8 + 1) * 8;
                self.cursor = self.cursor.max(next_stop);
                if self.cursor >= CELLS {
                    self.cursor = CELLS - 1;
                }
            }
            ch => {
                if self.cursor >= CELLS {
                    // Defensive: the invariant is already impossible
                    // (every arm above clamps), but the screen is the
                    // audit trail — clamp rather than trust it. No
                    // panic path: a kernel console that can panic is a
                    // denial-of-service lever against its own audit
                    // trail, and a no_std test build cannot unwind.
                    self.cursor = CELLS - 1;
                }
                self.put_cell(self.cursor, Cell::new(ch, self.attribute));
                self.cursor += 1;
                if self.cursor >= CELLS {
                    self.scroll();
                    self.cursor = (ROWS - 1) * COLS;
                }
            }
        }
    }

    /// Write a string byte slice verbatim.
    pub fn write_bytes(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.write_byte(b);
        }
    }

    /// Write a string verbatim (no newline appended — callers decide,
    /// the serial line's exact convention).
    pub fn write_str(&mut self, s: &str) {
        self.write_bytes(s.as_bytes());
    }
}

/// The kernel's one screen: the console engine over atomics, with the
/// device writes (VGA RAM cell stores, CRT cursor ports) and the
/// one-writer ticket. Boot is single-threaded and kmain's `line()`
/// mirror is the only writer, so the ticket is uncontended in
/// practice; it exists to keep the multi-cell operations (scroll,
/// clear) coherent as units if a second writer ever appears. A lost
/// race drops the screen line: the serial log is the source of
/// truth, the screen its mirror — a dropped line is a cosmetic
/// artifact, never a kernel fault.
///
/// No ring-3 code ever reaches this path: the console is not a
/// syscall surface, and the screen is an output device.
#[cfg(not(test))]
pub mod console {
    use super::{Cell, Console, ATTR_DEFAULT};
    use super::{CRTC_CURSOR_HI, CRTC_CURSOR_LO, CRTC_DATA, CRTC_INDEX};
    use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU8, Ordering};

    /// The one-writer ticket (see the module doc).
    static WRITER_HELD: AtomicBool = AtomicBool::new(false);

    /// The grid: one atomic per cell — a cell is never torn (its
    /// character and attribute travel together in one 16-bit word).
    /// `[AtomicU16::new(..); N]` needs `Copy` (it isn't), so the
    /// const-block repeat (stable 1.79) is the one honest initializer.
    static GRID: [AtomicU16; super::CELLS] =
        [const { AtomicU16::new(Cell::new(b' ', ATTR_DEFAULT).raw()) }; super::CELLS];
    /// The cursor (a cell index; u16 covers 2000 cells with room).
    static CURSOR: AtomicU16 = AtomicU16::new(0);
    /// The attribute new characters arrive with.
    static ATTRIBUTE: AtomicU8 = AtomicU8::new(ATTR_DEFAULT);

    /// Take the writer ticket; `true` means the caller holds it (and
    /// must release with `release()`), `false` means the line is
    /// dropped (the serial log still carries it).
    fn take() -> bool {
        WRITER_HELD
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
    }

    /// Release the writer ticket.
    fn release() {
        WRITER_HELD.store(false, Ordering::Release);
    }

    /// Load the atomics into an engine view.
    fn view() -> Console {
        let mut cells = [Cell::new(b' ', ATTR_DEFAULT); super::CELLS];
        for (c, a) in cells.iter_mut().zip(GRID.iter()) {
            *c = Cell::from_raw(a.load(Ordering::Relaxed));
        }
        Console::restore(
            cells,
            CURSOR.load(Ordering::Relaxed) as usize,
            ATTRIBUTE.load(Ordering::Relaxed),
        )
    }

    /// Store an engine view back: atomics first (whole cells), then
    /// the device writes — each cell's MMIO store is one 2-byte
    /// transaction at PA `VRAM_BASE + 2*index` (2-byte aligned by
    /// construction), then the CRT cursor pair.
    fn store(view: &Console) {
        for (i, a) in GRID.iter().enumerate() {
            let cell = view.cell(i).map_or(0, Cell::raw);
            a.store(cell, Ordering::Relaxed);
            crate::memops::write_u16(super::VRAM_BASE + (i as u64) * 2, cell);
        }
        CURSOR.store(view.cursor() as u16, Ordering::Relaxed);
        ATTRIBUTE.store(view.attribute_now(), Ordering::Relaxed);
        // The hardware cursor: CRT index/data port pair, 16-bit
        // position split into two register writes (the 6845's rule).
        let pos = (view.cursor().min(super::CELLS - 1)) as u16;
        crate::hw::outb(CRTC_INDEX, CRTC_CURSOR_HI);
        crate::hw::outb(CRTC_DATA, (pos >> 8) as u8);
        crate::hw::outb(CRTC_INDEX, CRTC_CURSOR_LO);
        crate::hw::outb(CRTC_DATA, (pos & 0xFF) as u8);
    }

    /// Entry point kmain's `line()` mirror uses: write one string to
    /// the screen under the writer ticket.
    pub fn write_str(s: &str) {
        if !take() {
            return; // Lost the ticket: drop the screen line.
        }
        let mut view = view();
        view.write_str(s);
        store(&view);
        release();
    }

    /// One-shot styled write for the boot banner: attribute set,
    /// string written, attribute restored — under the ticket.
    pub fn write_head(s: &str, attribute: u8) {
        if !take() {
            return;
        }
        let mut view = view();
        view.set_attribute(attribute);
        view.write_str(s);
        view.set_attribute(ATTR_DEFAULT);
        store(&view);
        release();
    }
}

#[cfg(test)]
#[allow(clippy::assertions_on_constants)]
mod tests {
    // The geometry/attribute tests are deliberate constant pins: their
    // value IS that they fail if the constants ever drift. clippy's
    // assertions_on_constants lint is allowed here for that reason.
    use super::*;

    /// The grid starts blank, cursor home, attribute carried in.
    #[test]
    fn new_console_is_blank_and_home() {
        let c = Console::new(ATTR_DEFAULT);
        assert_eq!(c.cursor(), 0);
        assert_eq!(c.cell(0), Some(Cell::new(b' ', ATTR_DEFAULT)));
        // Every cell is a space carrying the active attribute — the
        // blanks are visible cells of the console's palette.
        for i in 0..CELLS {
            assert_eq!(c.cell(i), Some(Cell::new(b' ', ATTR_DEFAULT)), "cell {i}");
        }
    }

    /// Straight-line text lands left to right and the cursor follows.
    #[test]
    fn write_advances_cursor_and_stores_cells() {
        let mut c = Console::new(ATTR_DEFAULT);
        c.write_str("AEGIS");
        assert_eq!(c.cursor(), 5);
        assert_eq!(c.cell(0).unwrap().ch(), b'A');
        assert_eq!(c.cell(4).unwrap().ch(), b'S');
        assert_eq!(c.cell(5).unwrap().ch(), b' ');
    }

    /// A newline lands the cursor at the next row start, not just +1.
    #[test]
    fn newline_moves_to_next_row_start() {
        let mut c = Console::new(ATTR_DEFAULT);
        c.write_str("ab\ncd");
        assert_eq!(c.cursor_pos(), Some((1, 2)));
        assert_eq!(c.cell(COLS).unwrap().ch(), b'c');
        assert_eq!(c.cell(COLS + 1).unwrap().ch(), b'd');
    }

    /// Carriage return returns within the row; tab stops at 8.
    #[test]
    fn carriage_return_and_tab_alignment() {
        let mut c = Console::new(ATTR_DEFAULT);
        c.write_str("12345\rX");
        assert_eq!(c.cell(0).unwrap().ch(), b'X');
        assert_eq!(c.cursor(), 1);
        // Tab from column 1 lands on the next 8-column stop.
        c.write_str("\t");
        assert_eq!(c.cursor(), 8);
    }

    /// Attribute changes apply only to subsequently written cells.
    #[test]
    fn set_attribute_applies_to_new_writes() {
        let mut c = Console::new(ATTR_DEFAULT);
        c.write_str("aa");
        c.set_attribute(ATTR_ERR);
        c.write_str("bb");
        assert_eq!(c.cell(0).unwrap().attribute(), ATTR_DEFAULT);
        assert_eq!(c.cell(2).unwrap().attribute(), ATTR_ERR);
        assert_eq!(c.cell(0).unwrap().ch(), b'a');
        assert_eq!(c.cell(2).unwrap().ch(), b'b');
    }

    /// Writing past the end of the last row scrolls once and keeps the
    /// scrolled content on screen.
    #[test]
    fn overflow_past_last_row_scrolls_once() {
        let mut c = Console::new(ATTR_DEFAULT);
        // Row 0, a marker line.
        c.write_str("MARK");
        // Fill every remaining row completely.
        for row in 1..ROWS {
            for _col in 0..COLS {
                let ch = b'a' + (row as u8 % 26);
                c.write_byte(ch);
            }
            // End of row: a newline that lands on the next row start.
            // (Only when not already at a row start.)
            if c.cursor_pos().unwrap().1 != 0 {
                c.write_byte(b'\n');
            }
        }
        // Now one more byte lands at the last row start.
        assert_eq!(c.cursor_pos().unwrap().0, ROWS - 1);
        assert_eq!(c.cursor_pos().unwrap().1, 0);
        c.write_byte(b'Z');
        // "MARK" scrolled away; row 0 now starts with the 'b' run of row 1.
        assert_eq!(c.cell(0).unwrap().ch(), b'b');
        // The marker byte is the first cell of the last row; the last
        // cell of the last row is blank: the 80th 'y' of row 24 hit the
        // grid end and scrolled mid-fill, so the fresh last row starts
        // empty and 'Z' is its first occupant — the exact off-by-one
        // the bounds clamp exists to survive.
        assert_eq!(c.cell((ROWS - 1) * COLS).unwrap().ch(), b'Z');
        assert_eq!(c.cell(CELLS - 1).unwrap().ch(), b' ');
        assert_eq!(c.cursor_pos(), Some((ROWS - 1, 1)));
    }

    /// A dedicated scroll() keeps rows in order and blanks the last row.
    #[test]
    fn scroll_moves_rows_up_and_blanks_last() {
        let mut c = Console::new(ATTR_DEFAULT);
        // Two marker lines: row0 "line-one", row1 "line-two", cursor row2.
        c.write_str("line-one\nline-two\n");
        assert_eq!(c.cursor_pos(), Some((2, 0)));
        c.scroll();
        // Row 1 moved to row 0: "line-two" now leads the screen.
        assert_eq!(c.cell(0).unwrap().ch(), b'l');
        assert_eq!(c.cell(4).unwrap().ch(), b'-');
        assert_eq!(c.cell(5).unwrap().ch(), b't');
        // The old cursor row (2) moved to row 1 and is blank.
        for col in 0..COLS {
            assert_eq!(c.cell(COLS + col).unwrap().ch(), b' ');
        }
        // The last row is blank.
        for col in 0..COLS {
            assert_eq!(c.cell((ROWS - 1) * COLS + col).unwrap().ch(), b' ');
        }
        // The cursor moved up exactly one row, same column.
        assert_eq!(c.cursor_pos(), Some((1, 0)));
    }

    /// clear() blanks the grid and homes the cursor, carrying the
    /// active attribute into the blank cells.
    #[test]
    fn clear_blanks_and_homes() {
        let mut c = Console::new(ATTR_DEFAULT);
        c.write_str("junk");
        c.clear();
        assert_eq!(c.cursor(), 0);
        assert_eq!(c.cell(2), Some(Cell::new(b' ', ATTR_DEFAULT)));
    }

    /// The cell pack/unpack round-trips exactly: 8+8 bits, no loss.
    #[test]
    fn cell_packing_round_trips() {
        let cell = Cell::new(0xFF, 0xA5);
        assert_eq!(cell.ch(), 0xFF);
        assert_eq!(cell.attribute(), 0xA5);
        assert_eq!(cell.raw(), 0xA5FF);
        assert_eq!(Cell::new(cell.ch(), cell.attribute()), cell);
        assert_eq!(Cell::from_raw(cell.raw()), cell);
    }

    /// The attribute builder is the documented nibble packing.
    #[test]
    fn attr_packs_nibbles() {
        assert_eq!(attr(7, 0), 0x07);
        assert_eq!(attr(15, 1), 0x1F);
        assert_eq!(attr(10, 0), 0x0A);
        // The fg nibble masks: attr(0x1F, 0) keeps only the low nibble.
        assert_eq!(attr(0x1F, 0), 0x0F);
    }

    /// The geometry constants the bounds checks lean on.
    #[test]
    fn geometry_constants() {
        assert_eq!(CELLS, 2000);
        assert_eq!(ROWS * COLS, CELLS);
        assert_eq!(VRAM_BASE % 2, 0, "VRAM base must be 2-byte aligned");
    }

    /// write_str over a huge input stays inside the grid: the last
    /// written cell is the last cell, the cursor never leaves it.
    #[test]
    fn long_input_never_escapes_the_grid() {
        let mut c = Console::new(ATTR_DEFAULT);
        // 25 rows × 80 chars + slack: well past one screen.
        let chunk = [b'x'; 128];
        for _ in 0..32 {
            c.write_bytes(&chunk);
        }
        assert!(c.cursor() < CELLS, "cursor must stay in-grid");
        assert_eq!(c.cursor_pos().map(|(r, _)| r), Some(ROWS - 1));
    }

    /// put_cell's bounds rule is the load-bearing check: this is the
    /// regression pin for it (out-of-range writes are dropped, the
    /// neighbors untouched).
    #[test]
    fn out_of_range_cell_writes_are_dropped() {
        let mut c = Console::new(ATTR_DEFAULT);
        c.put_cell(CELLS, Cell::new(b'!', ATTR_ERR));
        c.put_cell(usize::MAX / 2, Cell::new(b'!', ATTR_ERR));
        // No cell was written by either out-of-range call.
        assert_eq!(c.cell(0), Some(Cell::new(b' ', ATTR_DEFAULT)));
        c.put_cell(0, Cell::new(b'V', ATTR_ERR));
        assert_eq!(c.cell(0).unwrap().ch(), b'V');
    }

    /// restore() rebuilds exactly the state handed to it — the
    /// console-module round-trip contract.
    #[test]
    fn restore_rebuilds_exact_state() {
        let mut c = Console::new(ATTR_DEFAULT);
        c.write_str("round-trip\n");
        let snapshot = Console::restore(c.cells, c.cursor, c.attribute_now());
        assert_eq!(snapshot.cursor(), c.cursor());
        assert_eq!(snapshot.cell(0), c.cell(0));
        assert_eq!(snapshot.cell(80), c.cell(80));
        assert_eq!(snapshot.attribute_now(), c.attribute_now());
    }
}
