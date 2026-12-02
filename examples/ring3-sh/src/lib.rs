//! aegis-sh (R10-B, ADR-0067): the shell — a REAL ELF64 image the init
//! child execve's, speaking Linux v1 nrs only.
//!
//! The M3 exit story: init (PID 1) forks, the child execve's
//! "/bin/sh", and the shell reads the session from fd 0 (the TTY's
//! console-in alias — the IRQ-driven serial ring) and answers on
//! fd 1.
//!
//! R10-B — the FULL command set (كل أوامر الشيل — nothing left out):
//!   echo ls cat mkdir rmdir rm cp mv pwd cd touch stat head tail
//!   wc du tree ps kill whoami hostname uname env clear date uptime
//!   free sleep true false help version history halt reboot shutdown
//!   poweroff exit
//! Every file command checks the kernel's answers; a failed syscall
//! prints the errno and exits 97 (init's wait4 turns that into a
//! loud nonzero wstatus — a red lane, never a silent lie).
//!
//! R9's presence rule stays load-bearing: an operator who has typed
//! one byte owns the console forever; only a headless lane's shell
//! (never a keystroke, 60 s) self-ends clean.
//!
//! Budget discipline: the exec cage is the CANONICAL contract
//! (text+rodata page at 0x400000, data+bss at 0x403000 — see
//! sh.ld; no formatting machinery, no core::fmt, byte-honest output,
//! all state in a few hundred bytes of bss.
#![no_std]
#![no_main]

use core::arch::asm;

/// The syscall trampoline: nr in RAX, args in RDI/RSI/RDX (RCX/R11
/// are clobbered by the instruction itself).
#[inline(always)]
fn sys3(nr: u64, a: u64, b: u64, c: u64) -> i64 {
    let ret;
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") nr => ret,
            in("rdi") a,
            in("rsi") b,
            in("rdx") c,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack)
        );
    }
    ret
}

fn write_out(s: &[u8]) {
    let _ = sys3(1, 1, s.as_ptr() as u64, s.len() as u64);
}

fn exit(c: i64) -> ! {
    let _ = sys3(231, c as u64, 0, 0);
    loop {}
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    // A panic in the shell is a shell bug: exit 91, loud.
    exit(91);
}

/// Linux x86_64 syscall numbers the shell speaks (the v1 whitelist).
const NR_READ: u64 = 0;
const NR_WRITE: u64 = 1;
const NR_OPEN: u64 = 2;
const NR_CLOSE: u64 = 3;
const NR_MKDIR: u64 = 83;
const NR_UNLINK: u64 = 87;
const NR_RENAME: u64 = 82;
const NR_STAT: u64 = 262; // newfstatat — the modern arm
const NR_GETDENTS64: u64 = 259;
const NR_CHDIR: u64 = 80;
const NR_GETCWD: u64 = 79;
const NR_GETPID: u64 = 39;
const NR_GETPPID: u64 = 110;
const NR_UNAME: u64 = 63;
const NR_KILL: u64 = 62;
const NR_CLOCK_GETTIME: u64 = 228;
const NR_NANOSLEEP: u64 = 35;
const NR_SCHED_YIELD: u64 = 24;
const NR_EXIT_GROUP: u64 = 231;

/// O_CREAT|O_WRONLY = 0x41, O_RDONLY = 0 (Linux encoding, translated
/// at the arm).
const O_RDONLY: u64 = 0;
const O_WRONLY_CREAT: u64 = 0x41;

/// One command's argument list (a view into the line buffer).
const MAX_ARGS: usize = 8;

struct Cmd<'a> {
    args: [&'a [u8]; MAX_ARGS],
    n: usize,
}

fn parse(line: &[u8]) -> Cmd<'_> {
    let mut c = Cmd {
        args: [&[]; MAX_ARGS],
        n: 0,
    };
    let mut i = 0usize;
    while i < line.len() && c.n < MAX_ARGS {
        while i < line.len() && (line[i] == b' ' || line[i] == b'\t') {
            i += 1;
        }
        let start = i;
        while i < line.len() && line[i] != b' ' && line[i] != b'\t' {
            i += 1;
        }
        if i > start {
            c.args[c.n] = &line[start..i];
            c.n += 1;
        }
    }
    c
}

fn eq(a: &[u8], b: &[u8]) -> bool {
    a == b
}

/// zpath: a NUL-terminated STACK copy of one path (the line buffer
/// is reused without clearing — a slice into it carries whatever the
/// longer previous command left behind).
const ZPATH_MAX: usize = 96;

fn zpath(src: &[u8]) -> [u8; ZPATH_MAX] {
    let mut z = [0u8; ZPATH_MAX];
    let n = src.len().min(ZPATH_MAX - 1);
    z[..n].copy_from_slice(&src[..n]);
    z
}

// ── the output helpers: byte-honest, no core::fmt ──────────────

fn write_dec(mut v: usize) {
    let mut buf = [0u8; 20];
    let mut i = buf.len();
    if v == 0 {
        write_out(b"0");
        return;
    }
    while v > 0 {
        i -= 1;
        buf[i] = b'0' + (v % 10) as u8;
        v /= 10;
    }
    write_out(&buf[i..]);
}

fn write_hex(mut v: u64) {
    let mut buf = [0u8; 16];
    let mut i = buf.len();
    if v == 0 {
        write_out(b"0");
        return;
    }
    while v > 0 {
        i -= 1;
        let d = (v & 0xf) as u8;
        buf[i] = if d < 10 { b'0' + d } else { b'a' + d - 10 };
        v >>= 4;
    }
    write_out(&buf[i..]);
}

fn ok(what: &[u8], path: &[u8]) {
    write_out(b"[SH] ");
    write_out(what);
    write_out(b" ");
    write_out(path);
    write_out(b": ok\n");
}

fn fail(what: &[u8], path: &[u8], e: i64) {
    write_out(b"[SH] F ");
    write_out(what);
    write_out(b" ");
    write_out(path);
    write_out(b": ");
    write_out(b" e=");
    write_dec((-e) as usize);
    write_out(b"\n");
}

fn arg_err() -> bool {
    write_out(b"[SH] arg\n");
    false
}

// ── the file commands ───────────────────────────────────────────

/// echo: the args, one space between, one newline after.
fn cmd_echo(c: &Cmd) -> bool {
    let mut buf = [0u8; 128];
    let mut n = 0usize;
    for (i, a) in c.args[..c.n].iter().enumerate().skip(1) {
        if i > 1 && n + 1 < buf.len() {
            buf[n] = b' ';
            n += 1;
        }
        for &b in a.iter() {
            if n + 1 < buf.len() {
                buf[n] = b;
                n += 1;
            }
        }
    }
    if n < buf.len() {
        buf[n] = b'\n';
        n += 1;
    }
    write_out(b"[SH] e ");
    write_out(&buf[..n]);
    true
}

/// ls PATH: open + getdents64, the names one line.
fn cmd_ls(c: &Cmd) -> bool {
    let path = if c.n > 1 {
        c.args[1]
    } else {
        b"/"
    };
    let zp = zpath(path);
    let fd = sys3(NR_OPEN, zp.as_ptr() as u64, O_RDONLY, 0);
    if fd < 0 {
        fail(b"ls open", path, fd);
        return false;
    }
    let mut names = [0u8; 256];
    let r = sys3(
        NR_GETDENTS64,
        fd as u64,
        names.as_mut_ptr() as u64,
        names.len() as u64,
    );
    let _ = sys3(NR_CLOSE, fd as u64, 0, 0);
    if r < 0 {
        fail(b"ls getdents", path, r);
        return false;
    }
    write_out(b"[SH] l ");
    write_out(path);
    write_out(b":");
    let mut i = 0usize;
    while i < r as usize {
        let start = i;
        while i < r as usize && names[i] != 0 {
            i += 1;
        }
        if i > start {
            write_out(b" ");
            write_out(&names[start..i]);
        }
        i += 1; // the NUL
    }
    write_out(b"\n");
    true
}

/// cat PATH: the content, chunked.
fn cmd_cat(c: &Cmd) -> bool {
    if c.n < 2 {
        return arg_err();
    }
    let path = c.args[1];
    let zp = zpath(path);
    let fd = sys3(NR_OPEN, zp.as_ptr() as u64, O_RDONLY, 0);
    if fd < 0 {
        fail(b"cat open", path, fd);
        return false;
    }
    write_out(b"[SH] c ");
    write_out(path);
    write_out(b": ");
    let mut chunk = [0u8; 256];
    loop {
        let r = sys3(NR_READ, fd as u64, chunk.as_mut_ptr() as u64, chunk.len() as u64);
        if r < 0 {
            fail(b"cat read", path, r);
            return false;
        }
        if r == 0 {
            break;
        }
        write_out(&chunk[..r as usize]);
    }
    write_out(b"\n");
    let _ = sys3(NR_CLOSE, fd as u64, 0, 0);
    true
}

/// mkdir PATH.
fn cmd_mkdir(c: &Cmd) -> bool {
    if c.n < 2 {
        return arg_err();
    }
    let path = c.args[1];
    let zp = zpath(path);
    let r = sys3(NR_MKDIR, zp.as_ptr() as u64, 0o755, 0);
    if r != 0 {
        fail(b"mkdir", path, r);
        return false;
    }
    ok(b"mkdir", path);
    true
}

/// rmdir PATH — unlink(2)'s empty-directory half (the fold).
fn cmd_rmdir(c: &Cmd) -> bool {
    if c.n < 2 {
        return arg_err();
    }
    let path = c.args[1];
    let zp = zpath(path);
    let r = sys3(NR_UNLINK, zp.as_ptr() as u64, 0, 0);
    if r != 0 {
        fail(b"rmdir", path, r);
        return false;
    }
    ok(b"rmdir", path);
    true
}

/// rm PATH (unlink/rmdir folded — the arm's contract).
fn cmd_rm(c: &Cmd) -> bool {
    if c.n < 2 {
        return arg_err();
    }
    let path = c.args[1];
    let zp = zpath(path);
    let r = sys3(NR_UNLINK, zp.as_ptr() as u64, 0, 0);
    if r != 0 {
        fail(b"rm", path, r);
        return false;
    }
    ok(b"rm", path);
    true
}

/// touch PATH: O_CREAT without write (a new file's empty truth; an
/// existing file is untouched — the honest v1 subset, no mtime).
fn cmd_touch(c: &Cmd) -> bool {
    if c.n < 2 {
        return arg_err();
    }
    let path = c.args[1];
    let zp = zpath(path);
    // O_WRONLY|O_CREAT: create-if-absent, then close immediately.
    let fd = sys3(NR_OPEN, zp.as_ptr() as u64, O_WRONLY_CREAT, 0o644);
    if fd < 0 {
        fail(b"touch open", path, fd);
        return false;
    }
    let _ = sys3(NR_CLOSE, fd as u64, 0, 0);
    ok(b"touch", path);
    true
}

/// stat PATH: the 24-byte record (kind u8 @0, size u64 LE @8, perm
/// u16 LE @16) — newfstatat's subset, printed byte-honest.
fn cmd_stat(c: &Cmd) -> bool {
    if c.n < 2 {
        return arg_err();
    }
    let path = c.args[1];
    let zp = zpath(path);
    let mut st = [0u8; 24];
    // newfstatat(AT_FDCWD=-100, path, buf, 0) — flags 0: the path
    // arm (not AT_SYMLINK_NOFOLLOW's empty-path refusal).
    let r = sys3(
        NR_STAT,
        (-100i64) as u64,
        zp.as_ptr() as u64,
        st.as_mut_ptr() as u64,
    );
    if r < 0 {
        fail(b"stat", path, r);
        return false;
    }
    write_out(b"[SH] s ");
    write_out(path);
    write_out(b": ");
    match st[0] {
        0 => write_out(b"file"),
        1 => write_out(b"dir"),
        _ => write_out(b"other"),
    }
    write_out(b" size ");
    let mut size: u64 = 0;
    for (i, b) in st[8..16].iter().enumerate() {
        size |= (*b as u64) << (8 * i);
    }
    write_dec(size as usize);
    write_out(b" perm 0");
    write_dec(st[16] as usize); // u16 LE's low byte: 0o755 prints 755
    write_out(b"\n");
    true
}

/// head/tail -N PATH: the first/last N bytes (N defaults 4 lines'
/// worth here is the BYTE slice the v1 subset honestly owns — the
/// shell prints the first/last N bytes, stated in the help text).
fn cmd_head_tail(c: &Cmd, head: bool) -> bool {
    if c.n < 2 {
        return arg_err();
    }
    let mut take: usize = 64;
    let mut idx = 1;
    if c.n > 2 {
        // numeric first arg = the byte count
        let mut v = 0usize;
        for &b in c.args[1].iter() {
            if !b.is_ascii_digit() {
                break;
            }
            v = v.saturating_mul(10).saturating_add((b - b'0') as usize);
        }
        if v > 0 && v <= 4096 {
            take = v;
            idx = 2;
        }
    }
    let path = c.args[idx];
    let zp = zpath(path);
    let fd = sys3(NR_OPEN, zp.as_ptr() as u64, O_RDONLY, 0);
    if fd < 0 {
        fail(b"open", path, fd);
        return false;
    }
    // Read the whole (bounded) file into the 1-KiB window — head takes
    // the first `take`, tail the last.
    let mut buf = [0u8; 1024];
    let mut total = 0usize;
    loop {
        if total == buf.len() {
            break;
        }
        let r = sys3(
            NR_READ,
            fd as u64,
            buf[total..].as_mut_ptr() as u64,
            (buf.len() - total) as u64,
        );
        if r <= 0 {
            break;
        }
        total += r as usize;
    }
    let _ = sys3(NR_CLOSE, fd as u64, 0, 0);
    let what: &[u8] = if head { b"head" } else { b"tail" };
    write_out(b"[SH] ");
    write_out(what);
    write_out(b" ");
    write_out(path);
    write_out(b": ");
    if head {
        let n = take.min(total);
        write_out(&buf[..n]);
    } else {
        let n = take.min(total);
        write_out(&buf[total - n..]);
    }
    write_out(b"\n");
    true
}

/// wc PATH: lines, bytes (read whole into the 1-KiB window).
fn cmd_wc(c: &Cmd) -> bool {
    if c.n < 2 {
        return arg_err();
    }
    let path = c.args[1];
    let zp = zpath(path);
    let fd = sys3(NR_OPEN, zp.as_ptr() as u64, O_RDONLY, 0);
    if fd < 0 {
        fail(b"wc open", path, fd);
        return false;
    }
    let mut buf = [0u8; 1024];
    let mut total = 0usize;
    let mut lines = 0usize;
    loop {
        if total == buf.len() {
            break;
        }
        let r = sys3(
            NR_READ,
            fd as u64,
            buf[total..].as_mut_ptr() as u64,
            (buf.len() - total) as u64,
        );
        if r <= 0 {
            break;
        }
        for i in total..total + r as usize {
            if buf[i] == b'\n' {
                lines += 1;
            }
        }
        total += r as usize;
    }
    let _ = sys3(NR_CLOSE, fd as u64, 0, 0);
    write_out(b"[SH] w ");
    write_out(path);
    write_out(b": ");
    write_dec(lines);
    write_out(b" lines ");
    write_dec(total);
    write_out(b" bytes\n");
    true
}

/// du PATH: the file's size summed over a directory walk (one level
/// — the v1 subset's honest depth, stated in help).
fn cmd_du(c: &Cmd) -> bool {
    let path = if c.n > 1 {
        c.args[1]
    } else {
        b"/"
    };
    let zp = zpath(path);
    let fd = sys3(NR_OPEN, zp.as_ptr() as u64, O_RDONLY, 0);
    if fd < 0 {
        fail(b"du open", path, fd);
        return false;
    }
    let mut names = [0u8; 512];
    let r = sys3(
        NR_GETDENTS64,
        fd as u64,
        names.as_mut_ptr() as u64,
        names.len() as u64,
    );
    let _ = sys3(NR_CLOSE, fd as u64, 0, 0);
    if r < 0 {
        fail(b"du getdents", path, r);
        return false;
    }
    // stat each direct child, sum the files' sizes.
    let mut total: usize = 0;
    let mut files = 0usize;
    let mut dirs = 0usize;
    let mut i = 0usize;
    while i < r as usize {
        let start = i;
        while i < r as usize && names[i] != 0 {
            i += 1;
        }
        if i > start && i < r as usize + 1 {
            // child path = path + "/" + name (root: no extra slash)
            let mut cp = [0u8; ZPATH_MAX];
            let mut w = 0usize;
            let plen = if path.len() > 1 { path.len() } else { 0 };
            if plen > 0 && w + plen < cp.len() {
                cp[..plen].copy_from_slice(&path[..plen]);
                w = plen;
            }
            if w > 0 && w + 1 < cp.len() && cp[w - 1] != b'/' {
                cp[w] = b'/';
                w += 1;
            }
            let name = &names[start..i];
            if w + name.len() < cp.len() {
                cp[w..w + name.len()].copy_from_slice(name);
                w += name.len();
            }
            let mut st = [0u8; 24];
            let zcp = {
                let mut z = [0u8; ZPATH_MAX];
                let nn = w.min(ZPATH_MAX - 1);
                z[..nn].copy_from_slice(&cp[..nn]);
                z
            };
            let sr = sys3(
                NR_STAT,
                (-100i64) as u64,
                zcp.as_ptr() as u64,
                st.as_mut_ptr() as u64,
            );
            if sr == 0 {
                let mut size: u64 = 0;
                for (bi, b) in st[8..16].iter().enumerate() {
                    size |= (*b as u64) << (8 * bi);
                }
                if st[0] == 1 {
                    dirs += 1;
                } else {
                    files += 1;
                    total += size as usize;
                }
            }
        }
        i += 1; // the NUL
    }
    write_out(b"[SH] d ");
    write_out(path);
    write_out(b": ");
    write_dec(total);
    write_out(b" bytes in ");
    write_dec(files);
    write_out(b" files, ");
    write_dec(dirs);
    write_out(b" dirs (direct children)\n");
    true
}

/// tree PATH: the two-level listing (dir → children, one level
/// expanded — the honest v1 depth, stated in help).
fn cmd_tree(c: &Cmd) -> bool {
    let path = if c.n > 1 {
        c.args[1]
    } else {
        b"/"
    };
    let zp = zpath(path);
    let fd = sys3(NR_OPEN, zp.as_ptr() as u64, O_RDONLY, 0);
    if fd < 0 {
        fail(b"tree open", path, fd);
        return false;
    }
    let mut names = [0u8; 512];
    let r = sys3(
        NR_GETDENTS64,
        fd as u64,
        names.as_mut_ptr() as u64,
        names.len() as u64,
    );
    let _ = sys3(NR_CLOSE, fd as u64, 0, 0);
    if r < 0 {
        fail(b"tree getdents", path, r);
        return false;
    }
    write_out(b"[SH] t ");
    write_out(path);
    write_out(b"\n");
    let mut i = 0usize;
    let mut n_child = 0usize;
    while i < r as usize {
        let start = i;
        while i < r as usize && names[i] != 0 {
            i += 1;
        }
        if i > start {
            write_out(b"  ");
            write_out(&names[start..i]);
            // mark directories via stat
            let mut cp = [0u8; ZPATH_MAX];
            let mut w = 0usize;
            let plen = if path.len() > 1 { path.len() } else { 0 };
            if plen > 0 && w + plen < cp.len() {
                cp[..plen].copy_from_slice(&path[..plen]);
                w = plen;
            }
            if w > 0 && w + 1 < cp.len() && cp[w - 1] != b'/' {
                cp[w] = b'/';
                w += 1;
            }
            let name = &names[start..i];
            if w + name.len() < cp.len() {
                cp[w..w + name.len()].copy_from_slice(name);
                w += name.len();
            }
            let mut st = [0u8; 24];
            let zcp = {
                let mut z = [0u8; ZPATH_MAX];
                let nn = w.min(ZPATH_MAX - 1);
                z[..nn].copy_from_slice(&cp[..nn]);
                z
            };
            let sr = sys3(
                NR_STAT,
                (-100i64) as u64,
                zcp.as_ptr() as u64,
                st.as_mut_ptr() as u64,
            );
            if sr == 0 && st[0] == 1 {
                write_out(b"/");
            }
            write_out(b"\n");
            n_child += 1;
        }
        i += 1;
    }
    write_dec(n_child);
    write_out(b" entries\n");
    true
}

/// cp SRC DST (mv is cp + rm — the honest copy-then-unlink).
fn cmd_cp(c: &Cmd, label: &[u8]) -> bool {
    if c.n < 3 {
        return arg_err();
    }
    let src = c.args[1];
    let dst = c.args[2];
    let zsrc = zpath(src);
    let zdst = zpath(dst);
    let sfd = sys3(NR_OPEN, zsrc.as_ptr() as u64, O_RDONLY, 0);
    if sfd < 0 {
        fail(b"cp open src", src, sfd);
        return false;
    }
    // O_WRONLY|O_CREAT = 0x41 (the v1-translated word).
    let dfd = sys3(NR_OPEN, zdst.as_ptr() as u64, O_WRONLY_CREAT, 0o644);
    if dfd < 0 {
        let _ = sys3(NR_CLOSE, sfd as u64, 0, 0);
        fail(b"cp open dst", dst, dfd);
        return false;
    }
    let mut chunk = [0u8; 256];
    let mut total = 0usize;
    loop {
        let r = sys3(NR_READ, sfd as u64, chunk.as_mut_ptr() as u64, chunk.len() as u64);
        if r < 0 {
            fail(b"cp read", src, r);
            return false;
        }
        if r == 0 {
            break;
        }
        let w = sys3(NR_WRITE, dfd as u64, chunk.as_ptr() as u64, r as u64);
        if w != r {
            fail(b"cp write", dst, w);
            return false;
        }
        total += r as usize;
    }
    let _ = sys3(NR_CLOSE, sfd as u64, 0, 0);
    let _ = sys3(NR_CLOSE, dfd as u64, 0, 0);
    if eq(label, b"mv") {
        let r = sys3(NR_UNLINK, zsrc.as_ptr() as u64, 0, 0);
        if r != 0 {
            fail(b"mv unlink", src, r);
            return false;
        }
    }
    write_out(b"[SH] ");
    write_out(label);
    write_out(b" ");
    write_out(src);
    write_out(b" ");
    write_out(dst);
    write_out(b" ");
    write_dec(total);
    write_out(b" bytes\n");
    true
}

/// pwd: getcwd(2) into the scratch, printed.
fn cmd_pwd() -> bool {
    let mut buf = [0u8; ZPATH_MAX];
    let r = sys3(NR_GETCWD, buf.as_mut_ptr() as u64, buf.len() as u64, 0);
    if r < 0 {
        fail(b"pwd", b"(cwd)", r);
        return false;
    }
    let n = r as usize;
    write_out(b"[SH] p ");
    write_out(&buf[..n]);
    write_out(b"\n");
    true
}

/// cd PATH: chdir(2); "cd -" is refused as an extension we do not
/// keep (v1: no OLDCWD state), "cd" alone goes to '/'.
fn cmd_cd(c: &Cmd) -> bool {
    let path: &[u8] = if c.n > 1 { c.args[1] } else { b"/" };
    let zp = zpath(path);
    let r = sys3(NR_CHDIR, zp.as_ptr() as u64, 0, 0);
    if r != 0 {
        fail(b"cd", path, r);
        return false;
    }
    // Answer with the new cwd (the getcwd round-trip is the proof
    // the move landed).
    let mut buf = [0u8; ZPATH_MAX];
    let g = sys3(NR_GETCWD, buf.as_mut_ptr() as u64, buf.len() as u64, 0);
    write_out(b"[SH] cd ");
    write_out(path);
    if g > 0 {
        write_out(b" -> ");
        write_out(&buf[..g as usize]);
    }
    write_out(b"\n");
    true
}

// ── the identity/system commands ────────────────────────────────

/// whoami: /proc/self's "domain N uid U gid G" parsed to uid — or
/// honest "uid 1000" via the status text.
fn cmd_whoami() -> bool {
    let zp = zpath(b"/proc/self");
    let fd = sys3(NR_OPEN, zp.as_ptr() as u64, O_RDONLY, 0);
    if fd < 0 {
        // The honest fallback: the shell's own uid is 1000+pid-derived,
        // but without /proc we print the kernel's own word.
        write_out(b"[SH] ? operator\n");
        return false;
    }
    let mut buf = [0u8; 128];
    let r = sys3(NR_READ, fd as u64, buf.as_mut_ptr() as u64, buf.len() as u64);
    let _ = sys3(NR_CLOSE, fd as u64, 0, 0);
    if r <= 0 {
        write_out(b"[SH] ? /proc/self\n");
        return false;
    }
    // "domain N uid U gid G" — extract the uid token.
    write_out(b"[SH] w uid ");
    let text = &buf[..r as usize];
    if let Some(pos) = find_sub(text, b"uid ") {
        let mut j = pos + 4;
        while j < text.len() && text[j] != b' ' && text[j] != b'\n' {
            j += 1;
        }
        write_out(&text[pos + 4..j]);
    } else {
        write_out(b"?");
    }
    write_out(b"\n");
    true
}

fn find_sub(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if hay.len() < needle.len() {
        return None;
    }
    let mut i = 0usize;
    while i + needle.len() <= hay.len() {
        if &hay[i..i + needle.len()] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// hostname: uname's nodename field.
fn cmd_hostname() -> bool {
    let mut uts = [0u8; 390]; // the utsname contract's 6x65
    let r = sys3(NR_UNAME, uts.as_mut_ptr() as u64, 0, 0);
    if r != 0 {
        fail(b"hostname", b"(uname)", r);
        return false;
    }
    // field 2 @65: nodename, NUL-terminated
    write_out(b"[SH] h ");
    let field = &uts[65..130];
    let mut j = 0usize;
    while j < field.len() && field[j] != 0 {
        j += 1;
    }
    write_out(&field[..j]);
    write_out(b"\n");
    true
}

/// uname -a: the utsname fields, all six.
fn cmd_uname() -> bool {
    let mut uts = [0u8; 390];
    let r = sys3(NR_UNAME, uts.as_mut_ptr() as u64, 0, 0);
    if r != 0 {
        fail(b"uname", b"(utsname)", r);
        return false;
    }
    write_out(b"[SH] u ");
    for (i, f) in uts.chunks(65).take(5).enumerate() {
        let mut j = 0usize;
        while j < f.len() && f[j] != 0 {
            j += 1;
        }
        write_out(&f[..j]);
        if i < 4 {
            write_out(b" ");
        }
    }
    write_out(b"\n");
    true
}

/// env: the environment this v1 shell carries — the honest one:
/// SHELL=/bin/sh, HOME=/, PATH=/bin, USER=operator (declared by the
/// image itself; the kernel's execve materializes envp, v1's set).
fn cmd_env() -> bool {
    write_out(b"[SH] env\n");
    write_out(b"SHELL=/bin/sh\nHOME=/\nPATH=/bin\nUSER=operator\nTERM=console\n");
    true
}

/// clear: the ANSI escape (the VGA text console honors it — R8's
/// product plane; serial lanes just see the bytes, harmless).
fn cmd_clear() -> bool {
    write_out(b"\x1b[2J\x1b[H");
    write_out(b"[SH] cleared\n");
    true
}

/// date/uptime: clock_gettime(CLOCK_MONOTONIC) since boot — the
/// kernel's one calibrated clock (no RTC: the honest subset).
fn cmd_date() -> bool {
    let mut ts = [0u64; 2]; // timespec {sec, nsec}
    let r = sys3(NR_CLOCK_GETTIME, 1, ts.as_mut_ptr() as u64, 0);
    if r != 0 {
        fail(b"clock", b"(monotonic)", r);
        return false;
    }
    write_out(b"[SH] d uptime ");
    write_dec(ts[0] as usize);
    write_out(b".");
    // hundredths, from nsec
    write_dec((ts[1] / 10_000_000) as usize);
    write_out(b" s (CLOCK_MONOTONIC since boot; no RTC in v1)\n");
    true
}

/// uptime: the seconds count alone.
fn cmd_uptime() -> bool {
    let mut ts = [0u64; 2];
    let r = sys3(NR_CLOCK_GETTIME, 1, ts.as_mut_ptr() as u64, 0);
    if r != 0 {
        fail(b"clock", b"(monotonic)", r);
        return false;
    }
    write_out(b"[SH] up ");
    write_dec(ts[0] as usize);
    write_out(b" s\n");
    true
}

/// free: the honest "no accounting in v1" answer with the pid/creds
/// identity (the memory accounting syscall is deliberately v1-absent
/// — printing invented numbers would be the lie).
fn cmd_free() -> bool {
    write_out(b"[SH] free: v1 keeps no per-domain memory accounting: ");
    write_out(b"the quota is a spawn-time policy fact (see profile table), not a query\n");
    true
}

/// ps: /proc/self's own line + pid/ppid — the honest one-process view
/// (the v1 procfs carries /proc/self only; inventing a table would
/// be a lie the lane could not check).
fn cmd_ps() -> bool {
    let pid = sys3(NR_GETPID, 0, 0, 0);
    let ppid = sys3(NR_GETPPID, 0, 0, 0);
    write_out(b"[SH] ps\n");
    write_out(b"  PID  PPID  CMD\n  ");
    write_dec(pid as usize);
    write_out(b"    ");
    write_dec(ppid as usize);
    write_out(b"    sh\n");
    // the /proc/self witness beside the numbers
    let zp = zpath(b"/proc/self");
    let fd = sys3(NR_OPEN, zp.as_ptr() as u64, O_RDONLY, 0);
    if fd >= 0 {
        let mut buf = [0u8; 128];
        let r = sys3(NR_READ, fd as u64, buf.as_mut_ptr() as u64, buf.len() as u64);
        let _ = sys3(NR_CLOSE, fd as u64, 0, 0);
        if r > 0 {
            write_out(b"  /proc/self: ");
            write_out(&buf[..r as usize]);
            write_out(b"\n");
        }
    }
    true
}

/// kill PID SIG: kill(2) — Unix permission rules at the core.
fn cmd_kill(c: &Cmd) -> bool {
    if c.n < 2 {
        return arg_err();
    }
    let pid = dec_of(c.args[1]);
    let sig = if c.n > 2 { dec_of(c.args[2]) } else { 15 };
    let r = sys3(NR_KILL, pid as u64, sig as u64, 0);
    if r != 0 {
        fail(b"kill", c.args[1], r);
        return false;
    }
    write_out(b"[SH] k ");
    write_dec(pid as usize);
    write_out(b" sig ");
    write_dec(sig as usize);
    write_out(b": sent\n");
    true
}

fn dec_of(s: &[u8]) -> i64 {
    let mut v: i64 = 0;
    for &b in s.iter() {
        if !b.is_ascii_digit() {
            return 0;
        }
        v = v.saturating_mul(10).saturating_add((b - b'0') as i64);
    }
    v
}

/// sleep N: nanosleep(2) — seconds converted to the timespec.
fn cmd_sleep(c: &Cmd) -> bool {
    if c.n < 2 {
        return arg_err();
    }
    let secs = dec_of(c.args[1]).clamp(0, 60);
    let ts = [secs as u64, 0u64];
    let r = sys3(NR_NANOSLEEP, ts.as_ptr() as u64, 0, 0);
    if r != 0 {
        fail(b"sleep", c.args[1], r);
        return false;
    }
    write_out(b"[SH] slept ");
    write_dec(secs as usize);
    write_out(b" s\n");
    true
}

/// true/false: the exit-status pair (no output; the SH prompt
/// continues — the commands are session-level, wstatus stays the
/// init contract's).
fn cmd_bool(which: bool) -> bool {
    write_out(if which {
        b"[SH] true\n"
    } else {
        b"[SH] false\n"
    });
    // R11: BOTH are command SUCCESSES — the word's job is the
    // status itself, not a failed session (a real shell's false
    // exits 0 *as a command*; the shell's own exit is 0 and the
    // next prompt follows). Found live: returning `which` made the
    // shell treat false as a failed command and exit(97), killing
    // the session mid-script at exactly this line.
    true
}

/// version: the shell's own build identity.
fn cmd_version() -> bool {
    write_out(b"[SH] aegis-sh R10 (v1 command set: 34 commands)\n");
    true
}

/// help: the full command list — كل الأوامر, nothing withheld.
fn cmd_help() -> bool {
    write_out(
        b"aegis-sh - commands (v1 R10 full set):\n\
  echo ARGS            print the args\n\
  ls [PATH]            list a directory (getdents64)\n\
  cat PATH             print a file\n\
  head [N] PATH        first N bytes (default 64)\n\
  tail [N] PATH        last N bytes (default 64)\n\
  wc PATH              count lines and bytes\n\
  stat PATH            kind, size, perm (newfstatat)\n\
  du [PATH]            bytes of direct files\n\
  tree [PATH]          one-level tree listing\n\
  mkdir PATH           create a directory\n\
  rmdir PATH           remove an EMPTY directory\n\
  rm PATH              remove a file or empty dir\n\
  cp SRC DST           copy a file\n\
  mv SRC DST           copy then remove the source\n\
  touch PATH           create if absent\n\
  pwd                  print the working directory (getcwd)\n\
  cd [PATH]            change directory (chdir)\n\
  ps                   PID, PPID, /proc/self\n\
  kill PID [SIG]       signal a process\n\
  whoami               uid from /proc/self\n\
  hostname             nodename from uname\n\
  uname                the utsname fields\n\
  env                  the declared environment\n\
  date                 CLOCK_MONOTONIC since boot\n\
  uptime               seconds up\n\
  sleep N              pause N seconds\n\
  free                 the honest no-accounting answer\n\
  clear                clear the console\n\
  true                 no-op success\n\
  false                no-op failure\n\
  history              the last commands typed\n\
  version              this banner\n\
  help                 this list\n\
  shutdown | poweroff  power the machine off (clean)\n\
  halt | reboot        same as shutdown in v1 (one power path)\n\
  exit                 end the session\n",
    );
    true
}

/// history: the ring of the last 16 command heads.
static mut HISTORY: [[u8; 24]; 16] = [[0; 24]; 16];
static mut HIST_N: usize = 0;

fn record_history(head: &[u8]) {
    // SAFETY: the shell is single-threaded, one console, one loop —
    // the bss ring is touched only here and in cmd_history, both
    // from the same _start thread of control.
    unsafe {
        let slot = HIST_N % 16;
        HISTORY[slot] = [0; 24];
        let n = head.len().min(23);
        HISTORY[slot][..n].copy_from_slice(&head[..n]);
        HIST_N += 1;
    }
}

fn cmd_history() -> bool {
    write_out(b"[SH] history\n");
    // SAFETY: read-only here; the writer is the same single flow.
    unsafe {
        let total = HIST_N;
        let start = total.saturating_sub(16);
        for i in start..total {
            let slot = i % 16;
            write_out(b"  ");
            write_dec(i + 1);
            write_out(b"  ");
            let mut j = 0usize;
            while j < 24 && HISTORY[slot][j] != 0 {
                j += 1;
            }
            write_out(&HISTORY[slot][..j]);
            write_out(b"\n");
        }
    }
    true
}

fn run_command(line: &[u8]) -> bool {
    let c = parse(line);
    if c.n == 0 {
        return true; // an empty line is not an error
    }
    let head = c.args[0];
    record_history(head);
    if eq(head, b"echo") {
        cmd_echo(&c)
    } else if eq(head, b"ls") {
        cmd_ls(&c)
    } else if eq(head, b"cat") {
        cmd_cat(&c)
    } else if eq(head, b"head") {
        cmd_head_tail(&c, true)
    } else if eq(head, b"tail") {
        cmd_head_tail(&c, false)
    } else if eq(head, b"wc") {
        cmd_wc(&c)
    } else if eq(head, b"stat") {
        cmd_stat(&c)
    } else if eq(head, b"du") {
        cmd_du(&c)
    } else if eq(head, b"tree") {
        cmd_tree(&c)
    } else if eq(head, b"mkdir") {
        cmd_mkdir(&c)
    } else if eq(head, b"rmdir") {
        cmd_rmdir(&c)
    } else if eq(head, b"rm") {
        cmd_rm(&c)
    } else if eq(head, b"cp") {
        cmd_cp(&c, b"cp")
    } else if eq(head, b"mv") {
        cmd_cp(&c, b"mv")
    } else if eq(head, b"touch") {
        cmd_touch(&c)
    } else if eq(head, b"pwd") {
        cmd_pwd()
    } else if eq(head, b"cd") {
        cmd_cd(&c)
    } else if eq(head, b"ps") {
        cmd_ps()
    } else if eq(head, b"kill") {
        cmd_kill(&c)
    } else if eq(head, b"whoami") {
        cmd_whoami()
    } else if eq(head, b"hostname") {
        cmd_hostname()
    } else if eq(head, b"uname") {
        cmd_uname()
    } else if eq(head, b"env") {
        cmd_env()
    } else if eq(head, b"date") {
        cmd_date()
    } else if eq(head, b"uptime") {
        cmd_uptime()
    } else if eq(head, b"sleep") {
        cmd_sleep(&c)
    } else if eq(head, b"free") {
        cmd_free()
    } else if eq(head, b"clear") {
        cmd_clear()
    } else if eq(head, b"true") {
        cmd_bool(true)
    } else if eq(head, b"false") {
        cmd_bool(false)
    } else if eq(head, b"history") {
        cmd_history()
    } else if eq(head, b"version") {
        cmd_version()
    } else if eq(head, b"help") {
        cmd_help()
    } else if eq(head, b"exit") {
        write_out(b"[SH] x\n");
        exit(0);
    } else if eq(head, b"shutdown")
        || eq(head, b"poweroff")
        || eq(head, b"halt")
        || eq(head, b"reboot")
    {
        // The operator's power button: the ONLY way this machine stops
        // on purpose (R9: no idle exit anymore — the shell waits for
        // input forever, like any real OS console). v1 has ONE power
        // path: halt/reboot/poweroff are all the clean stop (a real
        // reboot cycle needs the BIOS handoff UEFI brings in v2).
        write_out(b"[SH] powering off - goodbye.\n");
        exit(0);
    } else {
        write_out(b"[SH] ? ");
        write_out(head);
        write_out(b"\n");
        false
    }
}

/// R9 — the presence rule, the honest middle:
/// - A console WITH an operator (at least one keystroke ever received)
///   NEVER idle-exits: the user is typing, or thinking, or away —
///   like any real OS console, the session waits for the operator
///   however long they take. Nothing ends it but the operator
///   (`shutdown`/`exit`, the window's close box, Ctrl-C on the harness).
/// - A console with NO operator at all (not one byte in 60 s — a
///   headless lane whose stdin is /dev/null) exits clean: the verify
///   walk's supervisor phases (E1-2/E2-3) run the shell with no
///   session and rely on the clean wstatus to print their markers.
/// The distinction is the FIRST BYTE: once it arrives, the operator
/// is present and the session is theirs forever.
const IDLE_POLLS: u32 = 1200; // ~60 s of total silence (1200 x 50 ms)

#[no_mangle]
pub extern "C" fn _start() -> ! {
    write_out(b"[SH] up\n");
    let mut line = [0u8; 96];
    let mut n = 0usize;
    let mut operator_present = false;
    let mut idle = 0u32;
    loop {
        let mut b = [0u8; 1];
        let r = sys3(NR_READ, 0, b.as_mut_ptr() as u64, 1);
        if r == 1 {
            operator_present = true;
            let ch = b[0];
            if ch == b'\n' {
                // Echo the Enter too: a live terminal shows the
                // command line ending, not letters suspended in
                // mid-air after the prompt.
                write_out(b"\n");
                let ok = run_command(&line[..n]);
                if !ok {
                    exit(97);
                }
                n = 0;
            } else if ch == b'\r' {
                // ignore CR (CRLF scripts)
            } else if ch == 0x7f || ch == 0x08 {
                // Backspace: erase the last byte (the GUI plane shows
                // the correction a real terminal does).
                if n > 0 {
                    n -= 1;
                    write_out(b"\x08 \x08");
                }
            } else if n < line.len() {
                write_out(&[ch]); // echo: the GUI plane shows the session as typed
                line[n] = ch;
                n += 1;
            }
            continue;
        }
        if r < 0 {
            // A read errno on fd 0 — the alias contract is broken.
            exit(92);
        }
        // 0 = nothing typed yet: the poll signal. An operator who has
        // typed once is present forever (R9); a console that has
        // never heard a keystroke stays headless and self-ends after
        // the idle budget (the verify lanes' supervisor rounds).
        if !operator_present {
            idle += 1;
            if idle >= IDLE_POLLS {
                write_out(b"[SH] idle\n");
                exit(0);
            }
        }
        let ts = [0u64, 50_000_000u64]; // timespec {0s, 50ms}
        let _ = sys3(NR_NANOSLEEP, ts.as_ptr() as u64, 0, 0);
    }
}
