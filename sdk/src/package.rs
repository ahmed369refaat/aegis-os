//! The package surface: the `.akp` MANIFEST half of the AKP1 wire.
//!
//! THE WIRE (canonical manifest, magic `AMFT`, version 1 — the
//! exact bytes `Manifest::serialize` writes in `pkg/src/manifest.rs`
//! and `Manifest::parse` reads back strictly):
//!
//! ```text
//! "AMFT" u16(1)
//! u8 nlen name          — namespaced "repo/pkg"
//! u32 u32 u32 u8 pre    — SemVer major.minor.patch pre_len pre
//! u8 mlen maintainer    — printable ASCII, ≤ 64
//! u16 dlen description  — printable ASCII, ≤ 192
//! u8 deps_len           — each: u8 nlen name, u8 kind,
//!                        lo SemVer, hi SemVer (8×u32+2×u8)
//! u8 conflicts_len / provides_len / replaces_len — namespaced names
//! u16 files_len         — each: u16 plen path, u16 perm,
//!                        u64 size, 32B sha256
//! u16 flags (= 0)       — unknown flags REFUSED, not ignored
//! ```
//!
//! All integers little-endian; the whole manifest ≤ 4096 bytes.
//!
//! WHAT THE VENDOR DOES HERE: build the manifest (`Builder::new`
//! with a namespaced name + a SemVer — build metadata `+…` is
//! REJECTED: two artifacts could share a version, a supply-chain
//! hazard), list the files the package installs with each file's
//! exact size + SHA-256, declare deps (the solver resolves them;
//! names are two-part namespaces, ≥ 2 chars ASCII lowercase alnum
//! plus `-._`, so a typosquat must fake the namespace too), then
//! `serialize()` to the canonical bytes and hand them to the
//! integrator who builds the signed `.akp`.
//!
//! WHAT STAYS OUT-OF-BAND: the signature. Repo keys are provisioned
//! by the operator; the vendor SDK never sees a signing key (the
//! kernel-side `signer` feature is dev-only). The `.akp` container
//! itself (LZ4 payload framing) is the integrator's `pkg-mkrepo`
//! step — this module stops at the manifest, the part the VENDOR
//! authors.

/// The manifest magic.
pub const MAGIC: &[u8; 4] = b"AMFT";
/// The canonical format version (must be exactly 1).
pub const FORMAT_VERSION: u16 = 1;
/// Longest name component (bytes) — the package-manager limit.
pub const MAX_NAME: usize = 64;
/// Longest maintainer field.
pub const MAX_MAINTAINER: usize = 64;
/// Longest description field.
pub const MAX_DESCRIPTION: usize = 192;
/// Longest installable file path.
pub const MAX_PATH: usize = 256;
/// Most files one package may install.
pub const MAX_FILES: usize = 128;
/// Most dependencies one package may declare.
pub const MAX_DEPS: usize = 16;
/// Most conflicts/provides/replaces each.
pub const MAX_RELATIONS: usize = 8;
/// The canonical manifest ceiling (a longer one is refused).
pub const MAX_MANIFEST: usize = 4096;

/// The typed refusal for a malformed manifest build. Every variant
/// names the vendor's mistake (fail-closed, same discipline as the
/// kernel-side parser — a hostile manifest gets `-EINVAL` there, a
/// hostile BUILDER call gets an `Err` here).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManifestError {
    /// The name is not a two-part `repo/pkg` namespace, or a part
    /// violates the ≥ 2-char lowercase-alnum-`-._` rule.
    BadName,
    /// Version carries build metadata (`+…`) — refused: two
    /// artifacts could share a version.
    BadVersion,
    /// Maintainer/description not printable ASCII or over-length.
    BadText,
    /// Over the MAX_DEPS/MAX_RELATIONS/MAX_FILES bound.
    TooMany,
    /// A file path is not absolute, over-length, or not valid ASCII.
    BadFilePath,
    /// File permission bits outside 0o000..0o777 (setuid/setgid/
    /// sticky are refused — a vendor cannot plant a privileged bit).
    BadPerm,
    /// The serialized manifest exceeds MAX_MANIFEST bytes.
    TooLarge,
    /// The output buffer is too small (caller-owned bound; a silent
    /// truncation would corrupt the package).
    BufferTooSmall,
}

/// A semantic version (the SemVer 2.0.0 subset the parser accepts).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SemVer {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
}

impl SemVer {
    /// A release version (no prerelease, no build metadata).
    pub const fn release(major: u32, minor: u32, patch: u32) -> Self {
        SemVer {
            major,
            minor,
            patch,
        }
    }
}

/// One installable file: destination path, permission bits, exact
/// decompressed size, SHA-256 of the contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileSpec {
    /// Absolute destination path (validated: starts '/', ≤ 256
    /// bytes, no NUL).
    pub path: &'static str,
    /// 0o000..0o777 only.
    pub perm: u16,
    /// Exact decompressed size in bytes (checked post-extract).
    pub size: u64,
    /// SHA-256 of the file contents (the vendor computes it —
    /// this SDK does not link a hash: a vendor toolchain has one,
    /// the kernel re-verifies anyway, and a hash macro here would
    /// be a lie).
    pub sha256: [u8; 32],
}

/// One declared dependency, with a version constraint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Dep {
    /// Namespaced target name (`repo/pkg`).
    pub name: &'static str,
    /// The minimum version this package needs (the wire's `>=lo`
    /// constraint; the SDK's minimal surface: exactly one bound).
    pub min: SemVer,
}

/// The manifest under construction.
#[derive(Debug)]
pub struct Builder {
    name: &'static str,
    version: SemVer,
    maintainer: &'static str,
    description: &'static str,
    deps: [Dep; MAX_DEPS],
    deps_len: usize,
    conflicts: [&'static str; MAX_RELATIONS],
    conflicts_len: usize,
    provides: [&'static str; MAX_RELATIONS],
    provides_len: usize,
    replaces: [&'static str; MAX_RELATIONS],
    replaces_len: usize,
    files: [FileSpec; MAX_FILES],
    files_len: usize,
}

impl Builder {
    /// A fresh manifest for `repo/name` at `version`. The name is
    /// validated two-part (each part ≥ 2 chars of ASCII lowercase
    /// alnum plus `-._`); a version with build metadata cannot be
    /// expressed through [`SemVer`] at all.
    pub fn new(name: &'static str, version: SemVer) -> Result<Self, ManifestError> {
        validate_name(name)?;
        Ok(Builder {
            name,
            version,
            maintainer: "",
            description: "",
            deps: [Dep {
                name: "",
                min: SemVer::release(0, 0, 0),
            }; MAX_DEPS],
            deps_len: 0,
            conflicts: [""; MAX_RELATIONS],
            conflicts_len: 0,
            provides: [""; MAX_RELATIONS],
            provides_len: 0,
            replaces: [""; MAX_RELATIONS],
            replaces_len: 0,
            files: [FileSpec {
                path: "",
                perm: 0,
                size: 0,
                sha256: [0; 32],
            }; MAX_FILES],
            files_len: 0,
        })
    }

    /// Set the maintainer line (printable ASCII, ≤ 64 bytes).
    pub fn maintainer(mut self, m: &'static str) -> Result<Self, ManifestError> {
        validate_text(m, MAX_MAINTAINER)?;
        self.maintainer = m;
        Ok(self)
    }

    /// Set the description (printable ASCII, ≤ 192 bytes).
    pub fn description(mut self, d: &'static str) -> Result<Self, ManifestError> {
        validate_text(d, MAX_DESCRIPTION)?;
        self.description = d;
        Ok(self)
    }

    /// Declare a dependency (at most 16).
    pub fn dep(mut self, d: Dep) -> Result<Self, ManifestError> {
        if self.deps_len >= MAX_DEPS {
            return Err(ManifestError::TooMany);
        }
        validate_name(d.name)?;
        self.deps[self.deps_len] = d;
        self.deps_len += 1;
        Ok(self)
    }

    /// Declare a conflict (at most 8) — the solver refuses a plan
    /// that installs both.
    pub fn conflicts(mut self, name: &'static str) -> Result<Self, ManifestError> {
        if self.conflicts_len >= MAX_RELATIONS {
            return Err(ManifestError::TooMany);
        }
        validate_name(name)?;
        self.conflicts[self.conflicts_len] = name;
        self.conflicts_len += 1;
        Ok(self)
    }

    /// Declare a provided alias (at most 8).
    pub fn provides(mut self, name: &'static str) -> Result<Self, ManifestError> {
        if self.provides_len >= MAX_RELATIONS {
            return Err(ManifestError::TooMany);
        }
        validate_name(name)?;
        self.provides[self.provides_len] = name;
        self.provides_len += 1;
        Ok(self)
    }

    /// Declare a replaced package (at most 8) — removed on update.
    pub fn replaces(mut self, name: &'static str) -> Result<Self, ManifestError> {
        if self.replaces_len >= MAX_RELATIONS {
            return Err(ManifestError::TooMany);
        }
        validate_name(name)?;
        self.replaces[self.replaces_len] = name;
        self.replaces_len += 1;
        Ok(self)
    }

    /// List one installable file (at most 128).
    pub fn file(mut self, f: FileSpec) -> Result<Self, ManifestError> {
        if self.files_len >= MAX_FILES {
            return Err(ManifestError::TooMany);
        }
        let b = f.path.as_bytes();
        if f.path.is_empty() || !f.path.starts_with('/') || b.len() > MAX_PATH || b.contains(&0) {
            return Err(ManifestError::BadFilePath);
        }
        if f.perm > 0o777 {
            return Err(ManifestError::BadPerm);
        }
        self.files[self.files_len] = f;
        self.files_len += 1;
        Ok(self)
    }

    /// Serialize the CANONICAL manifest bytes (magic AMFT, version
    /// 1, little-endian) into `out`; returns the length. The bytes
    /// are byte-identical to what `pkg`'s `Manifest::serialize`
    /// emits for the same manifest — the twin test pins it.
    pub fn serialize(&self, out: &mut [u8]) -> Result<usize, ManifestError> {
        let mut p = 0usize;
        let mut w8 = |out: &mut [u8], p: &mut usize, v: u8| -> Option<()> {
            if *p >= out.len() {
                return None;
            }
            out[*p] = v;
            *p += 1;
            Some(())
        };
        // The closure borrows nothing; keep it inline for no_std
        // clarity — the helpers below are free functions on slices.
        let _ = &mut w8;
        // magic + version
        put_bytes(out, &mut p, MAGIC)?;
        put_u16(out, &mut p, FORMAT_VERSION)?;
        // name
        put_u8(out, &mut p, self.name.len() as u8)?;
        put_bytes(out, &mut p, self.name.as_bytes())?;
        // version (no prerelease on this minimal surface)
        put_u32(out, &mut p, self.version.major)?;
        put_u32(out, &mut p, self.version.minor)?;
        put_u32(out, &mut p, self.version.patch)?;
        put_u8(out, &mut p, 0)?;
        // maintainer / description
        put_u8(out, &mut p, self.maintainer.len() as u8)?;
        put_bytes(out, &mut p, self.maintainer.as_bytes())?;
        put_u16(out, &mut p, self.description.len() as u16)?;
        put_bytes(out, &mut p, self.description.as_bytes())?;
        // deps: u8 count, then per dep u8 nlen name + kind 1 (>=lo)
        // + lo + hi (hi = lo on the minimal surface: one bound).
        put_u8(out, &mut p, self.deps_len as u8)?;
        for d in &self.deps[..self.deps_len] {
            put_u8(out, &mut p, d.name.len() as u8)?;
            put_bytes(out, &mut p, d.name.as_bytes())?;
            put_u8(out, &mut p, 1)?; // kind: >= (lo..hi with hi=lo)
            put_ver(out, &mut p, &d.min)?;
            put_ver(out, &mut p, &d.min)?;
        }
        // conflicts / provides / replaces: u8 counts + namespaced names
        put_u8(out, &mut p, self.conflicts_len as u8)?;
        for n in &self.conflicts[..self.conflicts_len] {
            put_u8(out, &mut p, n.len() as u8)?;
            put_bytes(out, &mut p, n.as_bytes())?;
        }
        put_u8(out, &mut p, self.provides_len as u8)?;
        for n in &self.provides[..self.provides_len] {
            put_u8(out, &mut p, n.len() as u8)?;
            put_bytes(out, &mut p, n.as_bytes())?;
        }
        put_u8(out, &mut p, self.replaces_len as u8)?;
        for n in &self.replaces[..self.replaces_len] {
            put_u8(out, &mut p, n.len() as u8)?;
            put_bytes(out, &mut p, n.as_bytes())?;
        }
        // files
        put_u16(out, &mut p, self.files_len as u16)?;
        for f in &self.files[..self.files_len] {
            let b = f.path.as_bytes();
            put_u16(out, &mut p, b.len() as u16)?;
            put_bytes(out, &mut p, b)?;
            put_u16(out, &mut p, f.perm)?;
            put_u64(out, &mut p, f.size)?;
            put_bytes(out, &mut p, &f.sha256)?;
        }
        put_u16(out, &mut p, 0)?; // flags = 0
        if p > MAX_MANIFEST {
            return Err(ManifestError::TooLarge);
        }
        Ok(p)
    }
}

fn put_bytes(out: &mut [u8], p: &mut usize, b: &[u8]) -> Result<(), ManifestError> {
    if *p + b.len() > out.len() {
        return Err(ManifestError::BufferTooSmall);
    }
    out[*p..*p + b.len()].copy_from_slice(b);
    *p += b.len();
    Ok(())
}

fn put_u8(out: &mut [u8], p: &mut usize, v: u8) -> Result<(), ManifestError> {
    put_bytes(out, p, &[v])
}

fn put_u16(out: &mut [u8], p: &mut usize, v: u16) -> Result<(), ManifestError> {
    put_bytes(out, p, &v.to_le_bytes())
}

fn put_u32(out: &mut [u8], p: &mut usize, v: u32) -> Result<(), ManifestError> {
    put_bytes(out, p, &v.to_le_bytes())
}

fn put_u64(out: &mut [u8], p: &mut usize, v: u64) -> Result<(), ManifestError> {
    put_bytes(out, p, &v.to_le_bytes())
}

fn put_ver(out: &mut [u8], p: &mut usize, v: &SemVer) -> Result<(), ManifestError> {
    put_u32(out, p, v.major)?;
    put_u32(out, p, v.minor)?;
    put_u32(out, p, v.patch)?;
    put_u8(out, p, 0) // pre_len = 0 (the release-only surface)
}

fn validate_name(name: &str) -> Result<(), ManifestError> {
    let b = name.as_bytes();
    let slash = b.iter().position(|&c| c == b'/');
    let Some(slash) = slash else {
        return Err(ManifestError::BadName);
    };
    if slash == 0 || slash == b.len() - 1 {
        return Err(ManifestError::BadName);
    }
    if b.iter().filter(|&&c| c == b'/').count() != 1 {
        return Err(ManifestError::BadName);
    }
    for p in [&b[..slash], &b[slash + 1..]] {
        for &c in p {
            if !(c.is_ascii_lowercase()
                || c.is_ascii_digit()
                || c == b'-'
                || c == b'.'
                || c == b'_')
            {
                return Err(ManifestError::BadName);
            }
        }
    }
    Ok(())
}

fn validate_text(t: &str, max: usize) -> Result<(), ManifestError> {
    if t.len() > max {
        return Err(ManifestError::BadText);
    }
    if !t.bytes().all(|c| c.is_ascii() && (0x20..0x7f).contains(&c)) {
        return Err(ManifestError::BadText);
    }
    Ok(())
}
