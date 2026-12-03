//! Read-only ext2 over AHCI (ADR-0014): superblock -> dirent -> file data.

// Host-test builds (round 5, Phase B) compile this module WITHOUT its
// boot-only step functions, so their imports and helpers look unused
// there — they are used by the boot build. The host tests drive the
// pure logic that stays.
#![cfg_attr(test, allow(unused_imports, unused_mut, dead_code))]
// SAFETY discipline (module-level): the one static-mut slot below
// (the vendor /etc store) is written once at boot — driver stack,
// IF=0, before any domain that could read /etc exists — and read
// only afterwards; every access is documented at the site.
#![allow(unsafe_code)]

use crate::strutil;
use crate::strutil::line;

/// The pool owner tag for the ext2 slice's AHCI frames.
pub const EXT2_OWNER: u32 = 49;

/// ── R10-C (ADR-0068): the VENDOR layer's /etc read ──
/// The distro-construction protocol's kernel half: read
/// /etc/os-release off the SAME filesystem every other boot file
/// rode (root dir → `etc` → `os-release` → inode → the direct
/// blocks), and hand the VERBATIM bytes to the caller (kmain's
/// product path installs them through `install_vendor_file` —
/// THE VFS node's bytes are whatever the VENDOR supplied, never
/// kernel-compiled identity). One shared walk, both transports (AHCI
/// and ramdisk) call it with their own `load`. The /etc tree is
/// OPTIONAL on the image (a lane without a vendor layer skips
/// honestly); a malformed walk is the same refusal every other file
/// read prints. Returns the bytes (None = absent/refused — the
/// marker says which).
pub(crate) fn etc_os_release_read(
    out: &mut dyn FnMut(&str),
    load: &dyn Fn(u64, &mut [u8; 512]) -> bool,
    base: u64,
    sb: &aegis_os::ext2::Superblock,
    itable: u32,
    root: &aegis_os::ext2::Inode,
    mut sec: &mut [u8; 512],
) -> Option<&'static [u8]> {
    // R10-C (ADR-0068/0069): the VENDOR layer's /etc read — FLAT on
    // purpose: the AHCI step's frame was 88 bytes from the guard page
    // (found live: driver_stack_step faulted writing __stack_guard+0x58
    // when this walk held Inode::parse/dir_lookup frames and a stack
    // result). The walk is find_dirent + manual inode fields (mode@0,
    // size@4, block0@40 — the same offsets Inode::parse reads), one
    // sector buffer, one static scratch: ~zero new stack under a call
    // that already runs at the deepest point of the boot.
    // Root dir → `etc` (the root inode's block).
    if root.block0 >= sb.blocks_count || !load(base + u64::from(root.block0) * 2, sec) {
        line(out, &["[ETC ] root-dir re-read failed — no vendor /etc"]);
        return None;
    }
    let etc_ino = match aegis_os::ext2::find_dirent(sec, root.size, b"etc") {
        Ok(Some(i)) => i,
        Ok(None) => {
            // The HONEST absent case: this image carries no vendor
            // layer (a lane's own fixture; a vendor's disk always has it).
            line(
                out,
                &["[ETC ] no /etc directory on this image — no vendor layer mounted"],
            );
            return None;
        }
        Err(e) => {
            line(
                out,
                &[
                    "[ETC ] root-dir walk refused (hostile dirent): ",
                    err_name(&e),
                ],
            );
            return None;
        }
    };
    // `etc`'s inode fields off the inode table's sector.
    let e_byte = match sb.inode_byte(itable, etc_ino) {
        Ok(b) => b,
        Err(_) => {
            line(out, &["[ETC ] etc inode geometry refused — refusing"]);
            return None;
        }
    };
    if !load(base + e_byte / 512, sec) {
        line(out, &["[ETC ] etc inode read failed — refusing"]);
        return None;
    }
    let (e_off, e_rem) = ((e_byte % 512) as usize, sb.inode_size as usize);
    if sec.len() < e_off + e_rem {
        line(out, &["[ETC ] etc inode parse refused — refusing"]);
        return None;
    }
    let e_mode = u16::from_le_bytes([sec[e_off], sec[e_off + 1]]);
    let e_size = u32::from_le_bytes([
        sec[e_off + 4],
        sec[e_off + 5],
        sec[e_off + 6],
        sec[e_off + 7],
    ]);
    let e_blk0 = u32::from_le_bytes([
        sec[e_off + 40],
        sec[e_off + 41],
        sec[e_off + 42],
        sec[e_off + 43],
    ]);
    if e_mode & 0xF000 != 0x4000 {
        line(out, &["[ETC ] /etc is not a directory — refusing"]);
        return None;
    }
    if e_blk0 >= sb.blocks_count || !load(base + u64::from(e_blk0) * 2, sec) {
        line(out, &["[ETC ] etc directory read failed — refusing"]);
        return None;
    }
    // `etc` dir → `os-release` (bounded by the dir's declared size).
    let osr_ino = match aegis_os::ext2::find_dirent(sec, e_size, b"os-release") {
        Ok(Some(i)) => i,
        Ok(None) => {
            line(
                out,
                &["[ETC ] /etc carries no os-release — no vendor layer mounted"],
            );
            return None;
        }
        Err(e) => {
            line(
                out,
                &["[ETC ] etc walk refused (hostile dirent): ", err_name(&e)],
            );
            return None;
        }
    };
    // os-release's inode fields.
    let o_byte = match sb.inode_byte(itable, osr_ino) {
        Ok(b) => b,
        Err(_) => {
            line(
                out,
                &["[ETC ] os-release inode geometry refused — refusing"],
            );
            return None;
        }
    };
    if !load(base + o_byte / 512, sec) {
        line(out, &["[ETC ] os-release inode read failed — refusing"]);
        return None;
    }
    let (o_off, _) = ((o_byte % 512) as usize, sb.inode_size as usize);
    let n = u32::from_le_bytes([
        sec[o_off + 4],
        sec[o_off + 5],
        sec[o_off + 6],
        sec[o_off + 7],
    ]) as usize;
    let o_blk0 = u32::from_le_bytes([
        sec[o_off + 40],
        sec[o_off + 41],
        sec[o_off + 42],
        sec[o_off + 43],
    ]);
    // 186 bytes is the fixture's bound (a one-block file: every real
    // os-release is; a vendor needing more gets the typed refusal).
    if n == 0 || n > OS_RELEASE_MAX {
        line(
            out,
            &["[ETC ] os-release size outside the mount bound — refusing"],
        );
        return None;
    }
    if o_blk0 >= sb.blocks_count || !load(base + u64::from(o_blk0) * 2, sec) {
        line(out, &["[ETC ] os-release data read failed — refusing"]);
        return None;
    }
    // SAFETY: boot-time, IF=0, single-threaded — the static scratch
    // is written here once and read by the caller immediately.
    unsafe {
        OS_RELEASE_READ = [0; OS_RELEASE_MAX];
        OS_RELEASE_READ[..n].copy_from_slice(&sec[..n]);
    }
    line(
        out,
        &[
            "[ETC ] /etc/os-release: ",
            strutil::dec(n as u64, &mut [0u8; 20]),
            " vendor bytes read off the disk — the distro layer's identity",
        ],
    );
    // SAFETY: as above — the slice borrows the static read scratch.
    Some(unsafe { &OS_RELEASE_READ[..n] })
}

// ── R10-C (ADR-0068): the vendor /etc layer's boot-time store ──
// /etc/os-release bytes, read once at boot by either transport
// (AHCI or ramdisk — whoever gets there first; write-once after),
// held for kmain's product path to install through
// `install_vendor_file`. 186 bytes is the fixture's own bound.
pub(crate) const OS_RELEASE_MAX: usize = 186;
static mut OS_RELEASE: [u8; OS_RELEASE_MAX] = [0; OS_RELEASE_MAX];
// ADR-0069: the read's scratch — a static, not a stack local: the
// AHCI step's frame was 88 bytes from the guard page when this walk
// held its 186-byte result on the stack (found live:
// driver_stack_step faulted writing __stack_guard+0x58). The walk
// is boot-time, IF=0, single-threaded — the static is the same
// discipline the store below already carries.
static mut OS_RELEASE_READ: [u8; OS_RELEASE_MAX] = [0; OS_RELEASE_MAX];
static OS_RELEASE_LEN: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Store the vendor bytes (write-once; a second caller is refused).
// SAFETY: called once per boot, at IF=0 in the driver stack, before
// any domain that could read /etc exists; every later access reads.
pub(crate) fn os_release_store(bytes: &[u8]) -> bool {
    use core::sync::atomic::Ordering;
    if bytes.is_empty() || bytes.len() > OS_RELEASE_MAX {
        return false;
    }
    if OS_RELEASE_LEN
        .compare_exchange(0, bytes.len(), Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return false; // one registration, ever
    }
    // SAFETY: the sole write, before any reader exists (see above).
    unsafe {
        OS_RELEASE[..bytes.len()].copy_from_slice(bytes);
    }
    true
}

/// The vendor bytes, if a boot read them (None = no vendor layer).
#[must_use]
pub(crate) fn os_release_bytes() -> Option<&'static [u8]> {
    use core::sync::atomic::Ordering;
    let n = OS_RELEASE_LEN.load(Ordering::Acquire);
    if n == 0 {
        return None;
    }
    // SAFETY: written once at boot before this first read; read-only after.
    Some(unsafe { &core::slice::from_raw_parts(core::ptr::addr_of!(OS_RELEASE) as *const u8, n) })
}

/// One-line names for the policy refusals (the markers stay honest).
fn err_name(e: &aegis_os::ext2::Ext2Error) -> &'static str {
    use aegis_os::ext2::Ext2Error as E;
    match e {
        E::BadMagic(_) => "bad magic",
        E::BadInodeSize(_) => "bad inode size",
        E::BlockOutOfRange { .. } => "block out of range",
        E::InodeOutOfRange { .. } => "inode out of range",
        E::BadDirent { .. } => "malformed dirent",
        E::NotADirectory { .. } => "not a directory",
        E::Truncated { .. } => "truncated",
    }
}

/// The partition layer's error names (the marker vocabulary).
pub(crate) fn part_err_name(e: &aegis_os::part::PartError) -> &'static str {
    match e {
        aegis_os::part::PartError::Short => "short read",
        aegis_os::part::PartError::BadMbrSignature => "bad MBR signature",
        aegis_os::part::PartError::BadGptSignature => "bad GPT signature",
        aegis_os::part::PartError::BadHeaderSize(_) => "bad header size",
        aegis_os::part::PartError::BadHeaderCrc => "header CRC mismatch",
        aegis_os::part::PartError::BadEntriesCrc => "entries CRC mismatch",
        aegis_os::part::PartError::BadEntrySize(_) => "bad entry size",
        aegis_os::part::PartError::TooManyEntries(_) => "too many entries",
        aegis_os::part::PartError::BadGeometry => "bad geometry",
        aegis_os::part::PartError::Overlap => "overlapping partitions",
    }
}

/// ext2 first slice: mount the SATA disk's superblock, walk the root
/// directory, read hello.txt through AHCI READ DMA.
#[cfg(not(test))]
pub(crate) fn ext2_over_ahci(
    out: &mut dyn FnMut(&str),
    bus: &crate::mmio::BarMmio,
    clb: u64,
    ctba: u64,
    fis: u64,
    data: u64,
) {
    // Runs on the LIVE port ahci_step owns — no restart, no second
    // frame set (the restart path was measured broken: even with the
    // FRE=0 rule honored, the re-issued commands complete with no
    // data on this QEMU build).
    let port = 0x100u64; // window-relative (the bus carries the ABAR base)
    let mut h = [0u8; 18];
    // F13: the on-disk bytes are hostile until the policy core
    // validates them — the transport stays here, every structure and
    // bound moves to aegis_os::ext2 (and aegis_os::part for the
    // partition layer). One sector at a time is copied into a stack
    // buffer the parser can slice.
    let mut sec = [0u8; 512];
    let load = |lba: u64, sec: &mut [u8; 512]| -> bool {
        if !super::ahci::ahci_read_dma(bus, clb, ctba, data, lba) {
            return false;
        }
        for (i, b) in sec.iter_mut().enumerate() {
            *b = crate::virtio::read_u8_pa(data + i as u64);
        }
        true
    };

    // ── the partition layer (G9): GPT first, the honest raw fallback ──
    // The disk image carries a protective MBR + a GPT with one
    // partition; the filesystem LBAs ride its base. A disk without a
    // GPT degrades to base 0 — loudly marked, never silently.
    let mut base = 0u64;
    if load(0, &mut sec) && aegis_os::part::is_protective_mbr(&sec) {
        // The header sector stays whole: the entries CRC lives at +88
        // of IT, while the entry array is its own sector.
        let mut hsec = [0u8; 512];
        if load(1, &mut hsec) {
            match aegis_os::part::parse_gpt_header(&hsec) {
                Ok(hdr) => {
                    let stored_crc = u32::from_le_bytes([hsec[88], hsec[89], hsec[90], hsec[91]]);
                    if load(hdr.entries_lba, &mut sec) {
                        match aegis_os::part::parse_gpt_entries(&sec, &hdr, stored_crc) {
                            Ok(gpt) if gpt.count >= 1 => {
                                let p = gpt.parts[0].expect("count checked");
                                base = p.first_lba;
                                let mut b1 = [0u8; 20];
                                let mut b2 = [0u8; 20];
                                line(
                                    out,
                                    &[
                                        "[GPT ] partition 1 '",
                                        p.name_str(),
                                        "' LBA ",
                                        strutil::dec(p.first_lba, &mut b1),
                                        // The lane markers expect the
                                        // inclusive range (first..=last,
                                        // the GPT span). Round 6 wrote
                                        // the greps with "..=" while the
                                        // print had ".." — every lane ran
                                        // red on that marker since.
                                        "..=",
                                        strutil::dec(p.last_lba, &mut b2),
                                        " — ext2 mounts at the partition base",
                                    ],
                                );
                            }
                            Ok(_) => {
                                line(out, &["[GPT ] table valid but empty — ext2 at LBA 0 (raw fallback)"]);
                            }
                            Err(e) => {
                                line(
                                    out,
                                    &[
                                        "[GPT ] entries refused (hostile table): ",
                                        part_err_name(&e),
                                        " — ext2 at LBA 0 (raw fallback)",
                                    ],
                                );
                            }
                        }
                    } else {
                        line(
                            out,
                            &["[GPT ] entries sector did not read — ext2 at LBA 0 (raw fallback)"],
                        );
                    }
                }
                Err(e) => {
                    line(
                        out,
                        &[
                            "[GPT ] header refused: ",
                            part_err_name(&e),
                            " — ext2 at LBA 0 (raw fallback)",
                        ],
                    );
                }
            }
        } else {
            line(
                out,
                &["[GPT ] header sector did not read — ext2 at LBA 0 (raw fallback)"],
            );
        }
    } else {
        line(
            out,
            &["[GPT ] no GPT on this disk — ext2 at LBA 0 (raw fallback)"],
        );
    }

    // Superblock: LBA 2 within the filesystem (byte 1024, 1KiB
    // blocks), at the partition base.
    if !load(base + 2, &mut sec) {
        line(out, &["[EXT2] superblock read did not complete — refusing"]);
        return;
    }
    let sb = match aegis_os::ext2::Superblock::parse(&sec) {
        Ok(sb) => sb,
        Err(aegis_os::ext2::Ext2Error::BadMagic(magic)) => {
            // ADR-0016: the TFD debug read goes through the same window as
            // every other register access; a refusal is printed, never a
            // silent 0 without a note.
            use crate::mmio::MmioBus;
            let tfd = bus.read32(port + 0x20);
            let d0 = crate::memops::read_u64(data);
            let f0 = crate::memops::read_u64(fis);
            let mut hd = [0u8; 18];
            let mut hd2 = [0u8; 18];
            let mut hd3 = [0u8; 18];
            line(
            out,
            &[
                "[EXT2] superblock read failed: the sector did not land (the ADR-0014 forensics line below carries the command-table state; the historical stale-FIS reading was three driver bugs — see drivers.md)",
            ],
        );
            line(
                out,
                &[
                    "[EXT2] dbg read LBA2: TFD=",
                    strutil::hex(u64::from(tfd.unwrap_or(0)), &mut h),
                    if tfd.is_none() {
                        " (read refused by the register window)"
                    } else {
                        ""
                    },
                    " data[0]=",
                    strutil::hex(d0, &mut hd),
                    " d2h_fis[0]=",
                    strutil::hex(f0, &mut hd2),
                    " — magic ",
                    strutil::hex(u64::from(magic), &mut hd3),
                    " != 0xef53 — refusing",
                ],
            );
            // ADR-0014 step 5 forensics: what did the driver actually leave
            // in the header and the command table?
            let mut hc = [0u8; 18];
            let mut ht = [0u8; 18];
            let mut t0 = [0u8; 18];
            let mut t1 = [0u8; 18];
            let mut t2 = [0u8; 18];
            let mut pd = [0u8; 18];
            let mut pc = [0u8; 18];
            line(
                out,
                &[
                    "[EXT2] dbg cmdtbl: hdr0=",
                    strutil::hex(u64::from(crate::memops::read_u32(clb)), &mut hc),
                    " hdr_ctba=",
                    strutil::hex(u64::from(crate::memops::read_u32(clb + 8)), &mut ht),
                    " fis_d0=",
                    strutil::hex(u64::from(crate::memops::read_u32(ctba)), &mut t0),
                    " fis_d1=",
                    strutil::hex(u64::from(crate::memops::read_u32(ctba + 4)), &mut t1),
                    " fis_d2=",
                    strutil::hex(u64::from(crate::memops::read_u32(ctba + 8)), &mut t2),
                    " prdt_dba=",
                    strutil::hex(crate::memops::read_u64(ctba + 0x80), &mut pd),
                    " prdt_dbc=",
                    strutil::hex(u64::from(crate::memops::read_u32(ctba + 0x88)), &mut pc),
                ],
            );
            return;
        }
        Err(e) => {
            line(
                out,
                &[
                    "[EXT2] superblock refused by the policy core (hostile fields) — refusing: ",
                    err_name(&e),
                ],
            );
            return;
        }
    };
    line(
        out,
        &[
            "[EXT2] superblock ok (magic 0xef53, inode_size=",
            strutil::dec(u64::from(sb.inode_size), &mut [0u8; 20]),
            "); ",
        ],
    );
    // Group descriptor: LBA 4 (block 2), bg_inode_table u32 @+8.
    if !load(base + 4, &mut sec) {
        line(out, &["[EXT2] group-descriptor read failed — refusing"]);
        return;
    }
    let itable = u32::from_le_bytes([sec[8], sec[9], sec[10], sec[11]]);
    // Root inode (2): the policy core owns the geometry math.
    let root_byte = match sb.inode_byte(itable, aegis_os::ext2::ROOT_INO) {
        Ok(b) => b,
        Err(e) => {
            line(
                out,
                &[
                    "[EXT2] root-inode geometry refused (hostile table) — refusing: ",
                    err_name(&e),
                ],
            );
            return;
        }
    };
    if !load(base + root_byte / 512, &mut sec) {
        line(out, &["[EXT2] root-inode read failed — refusing"]);
        return;
    }
    let root = match aegis_os::ext2::Inode::parse(&sec, (root_byte % 512) as usize, sb.inode_size) {
        Ok(i) => i,
        Err(e) => {
            line(
                out,
                &["[EXT2] root-inode parse refused — refusing: ", err_name(&e)],
            );
            return;
        }
    };
    if !root.is_dir() {
        let mut hm = [0u8; 18];
        line(
            out,
            &[
                "[EXT2] root inode mode ",
                strutil::hex(u64::from(root.mode), &mut hm),
                " not a directory — refusing",
            ],
        );
        return;
    }
    // Directory block: walk dirents, find "hello.txt" (the policy
    // core validates every record — hostile rec_len/name_len is a
    // refusal, never a skipped record).
    if root.block0 >= sb.blocks_count || !load(base + u64::from(root.block0) * 2, &mut sec) {
        line(
            out,
            &["[EXT2] root-dir read failed (or block out of range) — refusing"],
        );
        return;
    }
    let hello_ino = match aegis_os::ext2::find_dirent(&sec, root.size, b"hello.txt") {
        Ok(Some(ino)) => ino,
        Ok(None) => {
            line(
                out,
                &["[EXT2] hello.txt not found in the root directory — refusing"],
            );
            return;
        }
        Err(e) => {
            line(
                out,
                &[
                    "[EXT2] root directory malformed (hostile dirent) — refusing: ",
                    err_name(&e),
                ],
            );
            return;
        }
    };
    // hello.txt's inode.
    let f_byte = match sb.inode_byte(itable, hello_ino) {
        Ok(b) => b,
        Err(e) => {
            line(
                out,
                &[
                    "[EXT2] file-inode geometry refused — refusing: ",
                    err_name(&e),
                ],
            );
            return;
        }
    };
    if !load(base + f_byte / 512, &mut sec) {
        line(out, &["[EXT2] file-inode read failed — refusing"]);
        return;
    }
    let fnode = match aegis_os::ext2::Inode::parse(&sec, (f_byte % 512) as usize, sb.inode_size) {
        Ok(i) => i,
        Err(e) => {
            line(
                out,
                &["[EXT2] file-inode parse refused — refusing: ", err_name(&e)],
            );
            return;
        }
    };
    let fsize = fnode.size;
    if fnode.block0 >= sb.blocks_count || !load(base + u64::from(fnode.block0) * 2, &mut sec) {
        line(
            out,
            &["[EXT2] file-data read failed (or block out of range) — refusing"],
        );
        return;
    }
    let n = u64::from(fsize).min(24);
    let mut content = [0u8; 24];
    for i in 0..n {
        let b = sec[i as usize];
        content[i as usize] = if (0x20..0x7F).contains(&b) { b } else { b'.' };
    }
    let mut hn = [0u8; 20];
    line(
        out,
        &[
            "[EXT2] hello.txt (inode ",
            strutil::dec(u64::from(hello_ino), &mut hn),
            ", ",
            strutil::dec(u64::from(fsize), &mut [0u8; 20]),
            " bytes): \"",
            core::str::from_utf8(&content[..n as usize]).unwrap_or("?"),
            "\" ← read-only ext2 over AHCI",
        ],
    );

    // ── K20 (P0-3): the gcc userland image comes OFF THE DISK ──
    // "hello" is the gcc-14.2 -ffreestanding -nostdlib ELF boot.sh
    // put on this image (scripts/mkext2.py); the boot reads ALL its
    // direct blocks (the multi-KiB read the hello.txt path never
    // needed) and registers the bytes as the execve image
    // /bin/hello — the kernel binary is no longer the only root.
    if root.block0 >= sb.blocks_count || !load(base + u64::from(root.block0) * 2, &mut sec) {
        line(
            out,
            &["[EXT2] /bin/hello: root-dir re-read failed — skipping"],
        );
        return;
    }
    let elf_ino = match aegis_os::ext2::find_dirent(&sec, root.size, b"hello") {
        Ok(Some(ino)) if ino != hello_ino => ino,
        Ok(Some(_)) => {
            line(
                out,
                &["[EXT2] /bin/hello: dirent resolved to hello.txt's inode — refusing"],
            );
            return;
        }
        Ok(None) => {
            line(
                out,
                &["[EXT2] /bin/hello: no 'hello' file on this image — skipping"],
            );
            return;
        }
        Err(_) => {
            line(out, &["[EXT2] /bin/hello: dirent walk refused — skipping"]);
            return;
        }
    };
    let h_byte = match sb.inode_byte(itable, elf_ino) {
        Ok(b) => b,
        Err(_) => {
            line(
                out,
                &["[EXT2] /bin/hello: inode geometry refused — skipping"],
            );
            return;
        }
    };
    if !load(base + h_byte / 512, &mut sec) {
        line(out, &["[EXT2] /bin/hello: inode read failed — skipping"]);
        return;
    }
    let hnode = match aegis_os::ext2::Inode::parse(&sec, (h_byte % 512) as usize, sb.inode_size) {
        Ok(i) => i,
        Err(_) => {
            line(out, &["[EXT2] /bin/hello: inode parse refused — skipping"]);
            return;
        }
    };
    let hsize = hnode.size as usize;
    if hsize == 0 || hsize > crate::exec_registry::DISK_IMAGE_MAX {
        line(
            out,
            &["[EXT2] /bin/hello: size outside the slot's bounds — refusing"],
        );
        return;
    }
    let blocks_needed = hsize.div_ceil(1024);
    if blocks_needed > 12 {
        line(
            out,
            &["[EXT2] /bin/hello: needs an indirect chain — refusing (direct only)"],
        );
        return;
    }
    let mut image = [0u8; crate::exec_registry::DISK_IMAGE_MAX];
    let mut off = 0usize;
    for b in hnode.direct.iter().take(blocks_needed) {
        // One 1KiB ext2 block = two 512-byte sectors through the
        // same AHCI read path every other file used.
        let lba = base + u64::from(*b) * 2;
        if *b >= sb.blocks_count || !load(lba, &mut sec) {
            line(
                out,
                &["[EXT2] /bin/hello: data block read failed — refusing"],
            );
            return;
        }
        // The first half of the block (a full sector, or the file's
        // tail when it ends here).
        let take1 = 512.min(hsize - off);
        image[off..off + take1].copy_from_slice(&sec[..take1]);
        off += take1;
        if off >= hsize {
            continue;
        }
        if !load(lba + 1, &mut sec) {
            line(
                out,
                &["[EXT2] /bin/hello: data block read failed — refusing"],
            );
            return;
        }
        let take2 = 512.min(hsize - off);
        image[off..off + take2].copy_from_slice(&sec[..take2]);
        off += take2;
    }
    if off != hsize {
        line(out, &["[EXT2] /bin/hello: short read — refusing"]);
        return;
    }
    if !crate::exec_registry::register_disk_image(&image[..hsize]) {
        line(
            out,
            &["[EXT2] /bin/hello: registry refused the image (already registered?)"],
        );
        return;
    }
    line(
        out,
        &[
            "[EXT2] /bin/hello: ",
            strutil::dec(hsize as u64, &mut hn),
            "-byte gcc ELF read off the disk (",
            strutil::dec(blocks_needed as u64, &mut [0u8; 20]),
            " direct blocks) → the exec registry's disk slot",
        ],
    );

    // ── K23: the repo fixture comes OFF THE DISK ──
    // /pkgsrc (scripts/mkext2.py) carries the K22 lane's five
    // provisioning files — the pkg-mkrepo outputs the kernel image
    // used to embed. The walk is the same two steps the hello path
    // hand-rolled, now through the policy core's `dir_lookup`: root
    // → pkgsrc → each file, then the proven direct-block read loop
    // into the pkgsrc store's write-once slots. Failures print and
    // SKIP — this is the driver stack; the K22 lane fails LOUDLY at
    // provisioning time when the store is incomplete.
    if root.block0 >= sb.blocks_count || !load(base + u64::from(root.block0) * 2, &mut sec) {
        line(
            out,
            &["[PKGSRC] root-dir re-read failed — skipping the repo source"],
        );
        return;
    }
    let pkg_ino = match aegis_os::ext2::dir_lookup(&root, &sec, sb.blocks_count, b"pkgsrc") {
        Ok(Some(ino)) => ino,
        Ok(None) => {
            line(
                out,
                &["[PKGSRC] no /pkgsrc directory on this image — skipping (the K22 provisioning fails loudly on an empty store)"],
            );
            return;
        }
        Err(e) => {
            line(
                out,
                &[
                    "[PKGSRC] root directory walk refused — skipping: ",
                    err_name(&e),
                ],
            );
            return;
        }
    };
    let p_byte = match sb.inode_byte(itable, pkg_ino) {
        Ok(b) => b,
        Err(e) => {
            line(
                out,
                &[
                    "[PKGSRC] pkgsrc inode geometry refused — skipping: ",
                    err_name(&e),
                ],
            );
            return;
        }
    };
    if !load(base + p_byte / 512, &mut sec) {
        line(out, &["[PKGSRC] pkgsrc inode read failed — skipping"]);
        return;
    }
    let pkgdir = match aegis_os::ext2::Inode::parse(&sec, (p_byte % 512) as usize, sb.inode_size) {
        Ok(i) => i,
        Err(e) => {
            line(
                out,
                &[
                    "[PKGSRC] pkgsrc inode parse refused — skipping: ",
                    err_name(&e),
                ],
            );
            return;
        }
    };
    if !pkgdir.is_dir() {
        line(out, &["[PKGSRC] pkgsrc is not a directory — skipping"]);
        return;
    }
    // The store's slot set and this walk's file order are ONE const
    // pair (crate::pkgsrc::FILE_ORDER) — a later fixture file joins
    // both, never a redesign here.
    for (idx, name) in crate::pkgsrc::FILE_ORDER.iter().enumerate() {
        // The file reads below clobber `sec`, so the directory block's
        // first sector is re-read per step (the walk's own rule).
        if pkgdir.block0 >= sb.blocks_count || !load(base + u64::from(pkgdir.block0) * 2, &mut sec)
        {
            line(
                out,
                &["[PKGSRC] pkgsrc directory re-read failed — skipping"],
            );
            return;
        }
        let ino = match aegis_os::ext2::dir_lookup(&pkgdir, &sec, sb.blocks_count, name.as_bytes())
        {
            Ok(Some(ino)) => ino,
            Ok(None) => {
                line(
                    out,
                    &["[PKGSRC] ", name, ": not found in /pkgsrc — skipping"],
                );
                continue;
            }
            Err(e) => {
                line(
                    out,
                    &[
                        "[PKGSRC] ",
                        name,
                        ": pkgsrc walk refused — skipping: ",
                        err_name(&e),
                    ],
                );
                continue;
            }
        };
        let f_byte = match sb.inode_byte(itable, ino) {
            Ok(b) => b,
            Err(_) => {
                line(
                    out,
                    &["[PKGSRC] ", name, ": inode geometry refused — skipping"],
                );
                continue;
            }
        };
        if !load(base + f_byte / 512, &mut sec) {
            line(out, &["[PKGSRC] ", name, ": inode read failed — skipping"]);
            continue;
        }
        let fnode = match aegis_os::ext2::Inode::parse(&sec, (f_byte % 512) as usize, sb.inode_size)
        {
            Ok(i) => i,
            Err(_) => {
                line(
                    out,
                    &["[PKGSRC] ", name, ": inode parse refused — skipping"],
                );
                continue;
            }
        };
        let fsize = fnode.size as usize;
        if fsize == 0 || fsize > crate::pkgsrc::SLOT_MAX {
            line(
                out,
                &[
                    "[PKGSRC] ",
                    name,
                    ": size outside the slot's bounds — skipping",
                ],
            );
            continue;
        }
        let blocks_needed = fsize.div_ceil(1024);
        if blocks_needed > 12 {
            line(
                out,
                &[
                    "[PKGSRC] ",
                    name,
                    ": needs an indirect chain — refusing (direct only)",
                ],
            );
            continue;
        }
        // The same buffer /bin/hello just vacated (the registry
        // copied its bytes out) — reused rather than a second
        // multi-KiB stack array in this already-deep frame.
        let mut off = 0usize;
        let mut read_ok = true;
        for b in fnode.direct.iter().take(blocks_needed) {
            let lba = base + u64::from(*b) * 2;
            if *b >= sb.blocks_count || !load(lba, &mut sec) {
                read_ok = false;
                break;
            }
            let take1 = 512.min(fsize - off);
            image[off..off + take1].copy_from_slice(&sec[..take1]);
            off += take1;
            if off >= fsize {
                continue;
            }
            if !load(lba + 1, &mut sec) {
                read_ok = false;
                break;
            }
            let take2 = 512.min(fsize - off);
            image[off..off + take2].copy_from_slice(&sec[..take2]);
            off += take2;
        }
        if !read_ok || off != fsize {
            line(
                out,
                &["[PKGSRC] ", name, ": data read failed or short — skipping"],
            );
            continue;
        }
        if !crate::pkgsrc::install(idx, &image[..fsize]) {
            line(
                out,
                &[
                    "[PKGSRC] ",
                    name,
                    ": the store refused the install (slot already written?) — skipping",
                ],
            );
            continue;
        }
        line(
            out,
            &[
                "[PKGSRC] repo source: ",
                name,
                ", ",
                strutil::dec(fsize as u64, &mut [0u8; 20]),
                " bytes → store slot ",
                strutil::dec(idx as u64, &mut [0u8; 20]),
            ],
        );
    }

    // ── R10-C (ADR-0068): the VENDOR layer's /etc read ──
    // /etc/os-release off the same filesystem: the bytes a COMPANY
    // building atop AegisOS supplied with its image. Read here,
    // stored once; kmain's product path installs them as the VFS's
    // own /etc/os-release — the machine's upper construction is
    // whatever the vendor shipped, never kernel-compiled identity.
    if let Some(bytes) = etc_os_release_read(out, &load, base, &sb, itable, &root, &mut sec) {
        if !os_release_store(&bytes) {
            line(
                out,
                &["[ETC ] store refused the vendor bytes (already written?)"],
            );
        }
    }
}

// ── xHCI TRB machinery (item 12, second slice): event ring + the
// No-Op command — the command-ring doorbell, CRCR advance, and the
// completion event are exactly what device enumeration rides on ──

// ── P4-1b (ADR-0043): the RAMDISK root — the bare-metal module path ──
// On the ISO lane there is no AHCI disk (a real machine's CD boot has
// none either): GRUB loads the ext2 image as a MULTIBOOT MODULE (the
// initrd discipline — same file scripts/mkext2.py builds for the AHCI
// lanes), kmain hands its [start,end) physical range here, and the
// SAME policy-core parsers (part::, ext2::) run over the bytes in
// RAM. No second implementation of any structure: only the transport
// changed — `load` is a bounds-checked memcpy through the direct map
// instead of an AHCI READ DMA. The markers carry [RD] so the lane
// can grep the path that actually served it.

/// Serve one 512-byte sector of the ramdisk at `lba` through the
/// direct map (the module's physical range was validated at parse
/// time: `start >= 1 MiB`, end >= start, both page-aligned by GRUB's
/// own module contract — re-checked here per sector anyway).
fn rd_load(disk_start: u64, disk_len: u64, lba: u64, sec: &mut [u8; 512]) -> bool {
    let byte = lba.checked_mul(512);
    let Some(byte) = byte else { return false };
    let Some(end) = byte.checked_add(512) else {
        return false;
    };
    if end > disk_len {
        return false;
    }
    for (i, b) in sec.iter_mut().enumerate() {
        *b = crate::virtio::read_u8_pa(disk_start + byte + i as u64);
    }
    true
}

/// The ramdisk twin of `ext2_over_ahci`: same walk, memory transport.
#[cfg(not(test))]
pub(crate) fn ext2_over_ramdisk(out: &mut dyn FnMut(&str), disk_start: u64, disk_len: u64) {
    if disk_len < 1024 {
        line(
            out,
            &["[RD] module too small to carry a filesystem — skipping"],
        );
        return;
    }
    let load = |lba: u64, sec: &mut [u8; 512]| rd_load(disk_start, disk_len, lba, sec);

    // ── the partition layer: same GPT-first, raw fallback ──
    let mut base = 0u64;
    let mut sec = [0u8; 512];
    if load(0, &mut sec) && aegis_os::part::is_protective_mbr(&sec) {
        let mut hsec = [0u8; 512];
        if load(1, &mut hsec) {
            if let Ok(hdr) = aegis_os::part::parse_gpt_header(&hsec) {
                let stored_crc = u32::from_le_bytes([hsec[88], hsec[89], hsec[90], hsec[91]]);
                if load(hdr.entries_lba, &mut sec) {
                    if let Ok(gpt) = aegis_os::part::parse_gpt_entries(&sec, &hdr, stored_crc) {
                        if gpt.count >= 1 {
                            let p = gpt.parts[0].expect("count checked");
                            base = p.first_lba;
                            line(
                                out,
                                &[
                                    "[RD] GPT partition 1 '",
                                    p.name_str(),
                                    "' — ext2 mounts at the partition base",
                                ],
                            );
                        }
                    }
                }
            }
        }
    } else {
        line(
            out,
            &["[RD] no GPT on this module — ext2 at LBA 0 (raw fallback)"],
        );
    }

    // Superblock.
    if !load(base + 2, &mut sec) {
        line(out, &["[RD] superblock read failed — refusing"]);
        return;
    }
    let sb = match aegis_os::ext2::Superblock::parse(&sec) {
        Ok(sb) => sb,
        Err(e) => {
            line(
                out,
                &[
                    "[RD] superblock refused by the policy core — refusing: ",
                    err_name(&e),
                ],
            );
            return;
        }
    };
    line(out, &["[RD] ext2 superblock ok (magic 0xef53)"]);
    // Group descriptor → inode table.
    if !load(base + 4, &mut sec) {
        line(out, &["[RD] group-descriptor read failed — refusing"]);
        return;
    }
    let itable = u32::from_le_bytes([sec[8], sec[9], sec[10], sec[11]]);
    let root_byte = match sb.inode_byte(itable, aegis_os::ext2::ROOT_INO) {
        Ok(b) => b,
        Err(e) => {
            line(
                out,
                &[
                    "[RD] root-inode geometry refused — refusing: ",
                    err_name(&e),
                ],
            );
            return;
        }
    };
    if !load(base + root_byte / 512, &mut sec) {
        line(out, &["[RD] root-inode read failed — refusing"]);
        return;
    }
    let root = match aegis_os::ext2::Inode::parse(&sec, (root_byte % 512) as usize, sb.inode_size) {
        Ok(i) => i,
        Err(e) => {
            line(
                out,
                &["[RD] root-inode parse refused — refusing: ", err_name(&e)],
            );
            return;
        }
    };
    if !root.is_dir() {
        line(out, &["[RD] root is not a directory — refusing"]);
        return;
    }
    if root.block0 >= sb.blocks_count || !load(base + u64::from(root.block0) * 2, &mut sec) {
        line(out, &["[RD] root-dir read failed — refusing"]);
        return;
    }
    // hello.txt: the ADR-0014 acceptance file.
    let hello_ino = match aegis_os::ext2::find_dirent(&sec, root.size, b"hello.txt") {
        Ok(Some(ino)) => ino,
        _ => {
            line(out, &["[RD] hello.txt not found — skipping the read"]);
            return;
        }
    };
    let f_byte = match sb.inode_byte(itable, hello_ino) {
        Ok(b) => b,
        Err(_) => {
            line(out, &["[RD] hello-inode geometry refused — skipping"]);
            return;
        }
    };
    if !load(base + f_byte / 512, &mut sec) {
        line(out, &["[RD] hello-inode read failed — skipping"]);
        return;
    }
    let fnode = match aegis_os::ext2::Inode::parse(&sec, (f_byte % 512) as usize, sb.inode_size) {
        Ok(i) => i,
        Err(_) => {
            line(out, &["[RD] hello-inode parse refused — skipping"]);
            return;
        }
    };
    if fnode.block0 >= sb.blocks_count || !load(base + u64::from(fnode.block0) * 2, &mut sec) {
        line(out, &["[RD] hello data read failed — skipping"]);
        return;
    }
    let n = u64::from(fnode.size).min(24);
    let mut content = [0u8; 24];
    for i in 0..n {
        let b = sec[i as usize];
        content[i as usize] = if (0x20..0x7F).contains(&b) { b } else { b'.' };
    }
    line(
        out,
        &[
            "[RD] hello.txt: \"",
            core::str::from_utf8(&content[..n as usize]).unwrap_or("?"),
            "\" ← read-only ext2 over the MULTIBOOT MODULE",
        ],
    );

    // ── /bin/hello → the exec registry's disk slot ──
    // The root-dir block must be RE-READ here: `sec` currently holds
    // hello.txt's INODE sector (the shared-buffer rule the pkgsrc walk
    // below follows too).
    if root.block0 >= sb.blocks_count || !load(base + u64::from(root.block0) * 2, &mut sec) {
        line(
            out,
            &["[RD] root-dir re-read failed — skipping the registry load"],
        );
        return;
    }
    let elf_ino = match aegis_os::ext2::find_dirent(&sec, root.size, b"hello") {
        Ok(Some(ino)) if ino != hello_ino => ino,
        _ => {
            line(
                out,
                &["[RD] /bin/hello not found — skipping the registry load"],
            );
            return;
        }
    };
    let h_byte = match sb.inode_byte(itable, elf_ino) {
        Ok(b) => b,
        Err(_) => {
            line(out, &["[RD] /bin/hello inode geometry refused — skipping"]);
            return;
        }
    };
    if !load(base + h_byte / 512, &mut sec) {
        line(out, &["[RD] /bin/hello inode read failed — skipping"]);
        return;
    }
    let hnode = match aegis_os::ext2::Inode::parse(&sec, (h_byte % 512) as usize, sb.inode_size) {
        Ok(i) => i,
        Err(_) => {
            line(out, &["[RD] /bin/hello parse refused — skipping"]);
            return;
        }
    };
    let hsize = hnode.size as usize;
    if hsize == 0 || hsize > crate::exec_registry::DISK_IMAGE_MAX {
        line(
            out,
            &["[RD] /bin/hello size outside the slot's bounds — skipping"],
        );
        return;
    }
    let blocks_needed = hsize.div_ceil(1024);
    if blocks_needed > 12 {
        line(out, &["[RD] /bin/hello needs an indirect chain — refusing"]);
        return;
    }
    let mut image = [0u8; crate::exec_registry::DISK_IMAGE_MAX];
    let mut off = 0usize;
    'outer: for b in hnode.direct.iter().take(blocks_needed) {
        let lba = base + u64::from(*b) * 2;
        if *b >= sb.blocks_count || !load(lba, &mut sec) {
            line(out, &["[RD] /bin/hello data read failed — refusing"]);
            return;
        }
        let take1 = 512.min(hsize - off);
        image[off..off + take1].copy_from_slice(&sec[..take1]);
        off += take1;
        if off >= hsize {
            continue 'outer;
        }
        if !load(lba + 1, &mut sec) {
            line(out, &["[RD] /bin/hello second-half read failed — refusing"]);
            return;
        }
        let take2 = 512.min(hsize - off);
        image[off..off + take2].copy_from_slice(&sec[..take2]);
        off += take2;
    }
    if off != hsize {
        line(out, &["[RD] /bin/hello short read — refusing"]);
        return;
    }
    if !crate::exec_registry::register_disk_image(&image[..hsize]) {
        line(out, &["[RD] registry refused the image — skipping"]);
        return;
    }
    line(
        out,
        &[
            "[RD] /bin/hello: ",
            strutil::dec(hsize as u64, &mut [0u8; 20]),
            "-byte gcc ELF read off the MODULE → the exec registry's disk slot",
        ],
    );

    // ── /pkgsrc → the store (the K22 provisioning) ──
    // Re-read the root-dir block AGAIN: `sec` holds /bin/hello's data
    // at this point (the shared-buffer rule, third application).
    if root.block0 >= sb.blocks_count || !load(base + u64::from(root.block0) * 2, &mut sec) {
        line(
            out,
            &["[RD] root-dir re-read (pkgsrc) failed — skipping the repo source"],
        );
        return;
    }
    let pkg_ino = match aegis_os::ext2::dir_lookup(&root, &sec, sb.blocks_count, b"pkgsrc") {
        Ok(Some(ino)) => ino,
        _ => {
            line(
                out,
                &["[RD] no /pkgsrc directory on this module — skipping the repo source"],
            );
            return;
        }
    };
    let p_byte = match sb.inode_byte(itable, pkg_ino) {
        Ok(b) => b,
        Err(_) => {
            line(out, &["[RD] pkgsrc inode geometry refused — skipping"]);
            return;
        }
    };
    if !load(base + p_byte / 512, &mut sec) {
        line(out, &["[RD] pkgsrc inode read failed — skipping"]);
        return;
    }
    let pkgdir = match aegis_os::ext2::Inode::parse(&sec, (p_byte % 512) as usize, sb.inode_size) {
        Ok(i) => i,
        Err(_) => {
            line(out, &["[RD] pkgsrc parse refused — skipping"]);
            return;
        }
    };
    if !pkgdir.is_dir() {
        line(out, &["[RD] pkgsrc is not a directory — skipping"]);
        return;
    }
    for (idx, name) in crate::pkgsrc::FILE_ORDER.iter().enumerate() {
        if pkgdir.block0 >= sb.blocks_count || !load(base + u64::from(pkgdir.block0) * 2, &mut sec)
        {
            line(out, &["[RD] pkgsrc directory re-read failed — skipping"]);
            return;
        }
        let ino = match aegis_os::ext2::dir_lookup(&pkgdir, &sec, sb.blocks_count, name.as_bytes())
        {
            Ok(Some(ino)) => ino,
            _ => {
                line(out, &["[RD] ", name, ": not found in /pkgsrc — skipping"]);
                continue;
            }
        };
        let f_byte = match sb.inode_byte(itable, ino) {
            Ok(b) => b,
            Err(_) => {
                line(out, &["[RD] ", name, ": inode geometry refused — skipping"]);
                continue;
            }
        };
        if !load(base + f_byte / 512, &mut sec) {
            line(out, &["[RD] ", name, ": inode read failed — skipping"]);
            continue;
        }
        let fnode = match aegis_os::ext2::Inode::parse(&sec, (f_byte % 512) as usize, sb.inode_size)
        {
            Ok(i) => i,
            Err(_) => {
                line(out, &["[RD] ", name, ": inode parse refused — skipping"]);
                continue;
            }
        };
        let fsize = fnode.size as usize;
        if fsize == 0 || fsize > crate::pkgsrc::SLOT_MAX {
            line(
                out,
                &["[RD] ", name, ": size outside the slot's bounds — skipping"],
            );
            continue;
        }
        let blocks_needed = fsize.div_ceil(1024);
        if blocks_needed > 12 {
            line(
                out,
                &["[RD] ", name, ": needs an indirect chain — refusing"],
            );
            continue;
        }
        let mut off = 0usize;
        let mut read_ok = true;
        for b in fnode.direct.iter().take(blocks_needed) {
            let lba = base + u64::from(*b) * 2;
            if *b >= sb.blocks_count || !load(lba, &mut sec) {
                read_ok = false;
                break;
            }
            let take1 = 512.min(fsize - off);
            image[off..off + take1].copy_from_slice(&sec[..take1]);
            off += take1;
            if off >= fsize {
                continue;
            }
            if !load(lba + 1, &mut sec) {
                read_ok = false;
                break;
            }
            let take2 = 512.min(fsize - off);
            image[off..off + take2].copy_from_slice(&sec[..take2]);
            off += take2;
        }
        if !read_ok || off != fsize {
            line(
                out,
                &["[RD] ", name, ": data read failed or short — skipping"],
            );
            continue;
        }
        if !crate::pkgsrc::install(idx, &image[..fsize]) {
            line(
                out,
                &["[RD] ", name, ": the store refused the install — skipping"],
            );
            continue;
        }
        line(
            out,
            &[
                "[RD] ",
                name,
                ": ",
                strutil::dec(fsize as u64, &mut [0u8; 20]),
                " bytes installed into the repo store",
            ],
        );
    }
    // R10-C (ADR-0068): the vendor /etc read, the ramdisk twin —
    // the ISO lane's /etc/os-release ride the same store.
    if let Some(bytes) = etc_os_release_read(out, &load, base, &sb, itable, &root, &mut sec) {
        if !os_release_store(&bytes) {
            line(
                out,
                &["[ETC ] store refused the vendor bytes (already written?)"],
            );
        }
    }
    line(
        out,
        &["[RD] ramdisk provisioning complete — the bare-metal root served from the module"],
    );
}
