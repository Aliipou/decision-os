//! Chain verifier.

use std::fmt;
use std::path::Path;

use dos_core::canon::{self, Value};
use dos_core::sign::{Domain, Kid, Signature, VerifyingKey};
use dos_core::store::KeyStore;

use crate::anchor::{Head, parse_anchor};
use crate::chain::{Anchor, Line, LinkError, anchor_check, finish, link};
use crate::entry::{GENESIS, hash_of, legacy_hash_of, seq_field, signing_bytes, str_field};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyErrorKind {
    Io,
    /// Not a strict-JSON object, or a required field is missing or mistyped.
    Malformed,
    /// Line is valid JSON but not the JCS bytes of itself.
    NonCanonical,
    /// Final line has no newline (torn write) or a blank line is present.
    PartialLine,
    /// `seq` is not the line index: reorder, insert, delete or head deletion.
    SeqMismatch,
    PrevHashMismatch,
    HashMismatch,
    MissingSignature,
    BadSignature,
    UnknownKey,
    /// The log ends before the anchored head: entries were dropped.
    Truncated,
    /// The entry at the anchored seq has a different hash: the chain was rewritten.
    AnchorMismatch,
    /// The log has entries but the anchor file does not exist.
    AnchorMissing,
    AnchorInvalid,
}

impl VerifyErrorKind {
    pub fn code(self) -> &'static str {
        match self {
            Self::Io => "io",
            Self::Malformed => "malformed",
            Self::NonCanonical => "non_canonical",
            Self::PartialLine => "partial_line",
            Self::SeqMismatch => "seq_mismatch",
            Self::PrevHashMismatch => "prev_hash_mismatch",
            Self::HashMismatch => "hash_mismatch",
            Self::MissingSignature => "missing_signature",
            Self::BadSignature => "bad_signature",
            Self::UnknownKey => "unknown_key",
            Self::Truncated => "truncated",
            Self::AnchorMismatch => "anchor_mismatch",
            Self::AnchorMissing => "anchor_missing",
            Self::AnchorInvalid => "anchor_invalid",
        }
    }
}

/// Why verification failed, and at which line (0-based) if it is about one line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyError {
    pub line: Option<usize>,
    pub kind: VerifyErrorKind,
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.line {
            Some(l) => write!(f, "{} at line {l}", self.kind.code()),
            None => f.write_str(self.kind.code()),
        }
    }
}

impl std::error::Error for VerifyError {}

pub struct VerifyOptions<'a> {
    pub keys: &'a dyn KeyStore,
    pub now_unix_ms: i64,
    /// Accept an oracle (Python) log: unsigned entries, non-canonical lines, blank
    /// lines, Python's ASCII-escaped hash. Signatures present are still verified.
    pub python_compat: bool,
    /// Expected head retained out of band.
    pub anchor: Option<Head>,
}

/// A verified chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verified {
    pub entries: u64,
    /// `None` for an empty log.
    pub head: Option<Head>,
}

fn err(line: usize, kind: VerifyErrorKind) -> VerifyError {
    VerifyError {
        line: Some(line),
        kind,
    }
}

/// Verifies the chain in `path`, then the anchor if `opts.anchor` is set. Reads the log under
/// a shared lock on `path` with extension `lock`, the file `FileSink` locks by default, so
/// an append in progress is never seen half written (see `verify_file_locked`).
pub fn verify_file(path: &Path, opts: &VerifyOptions<'_>) -> Result<Verified, VerifyError> {
    verify_file_locked(path, &path.with_extension("lock"), opts)
}

/// Like `verify_file`, with the lock file the log's writers use (`FileSink::with_lock_path`).
pub fn verify_file_locked(
    path: &Path,
    lock_path: &Path,
    opts: &VerifyOptions<'_>,
) -> Result<Verified, VerifyError> {
    verify_consistent(
        lock_path,
        || read_file(path),
        |bytes| verify_bytes(&bytes, opts),
    )
}

fn read_file(path: &Path) -> Result<Vec<u8>, VerifyError> {
    std::fs::read(path).map_err(|_| VerifyError {
        line: None,
        kind: VerifyErrorKind::Io,
    })
}

/// Verifies the log and checks it against the signed head file at `anchor_path`
/// (`<log>.anchor` for `FileSink`). A missing anchor file on a non-empty log is an error.
/// The anchor and the log are read under the default lock, as in `verify_file`.
pub fn verify_file_with_anchor_file(
    path: &Path,
    anchor_path: &Path,
    opts: VerifyOptions<'_>,
) -> Result<Verified, VerifyError> {
    verify_file_with_anchor_file_locked(path, anchor_path, &path.with_extension("lock"), opts)
}

/// Like `verify_file_with_anchor_file`, with the lock file the log's writers use.
pub fn verify_file_with_anchor_file_locked(
    path: &Path,
    anchor_path: &Path,
    lock_path: &Path,
    opts: VerifyOptions<'_>,
) -> Result<Verified, VerifyError> {
    // Under the lock only the bytes are read; checking them (signatures, hashes) happens
    // after it is released, so a verifier never holds up a writer for longer than a read.
    let read = || {
        let anchor = match std::fs::read(anchor_path) {
            Ok(b) => Some(b),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(_) => {
                return Err(VerifyError {
                    line: None,
                    kind: VerifyErrorKind::Io,
                });
            }
        };
        Ok((anchor, read_file(path)?))
    };
    let check = |(anchor, bytes): (Option<Vec<u8>>, Vec<u8>)| {
        let anchor = match anchor {
            Some(a) => Some(parse_anchor(&a, opts.keys, opts.now_unix_ms)?),
            None => None,
        };
        let with_anchor = VerifyOptions {
            keys: opts.keys,
            now_unix_ms: opts.now_unix_ms,
            python_compat: opts.python_compat,
            anchor,
        };
        let v = verify_bytes(&bytes, &with_anchor)?;
        if with_anchor.anchor.is_none() {
            return Err(VerifyError {
                line: None,
                kind: VerifyErrorKind::AnchorMissing,
            });
        }
        Ok(v)
    };
    verify_consistent(lock_path, read, check)
}

/// A shared lock on a writers' lock file, released on drop.
struct SharedLock(std::fs::File);

impl SharedLock {
    /// `None` if the lock file does not exist (no writer ever locked it) or cannot be locked.
    fn take(lock_path: &Path) -> Option<SharedLock> {
        let f = std::fs::File::open(lock_path).ok()?;
        f.lock_shared().ok()?;
        Some(SharedLock(f))
    }
}

impl Drop for SharedLock {
    fn drop(&mut self) {
        // Unlock explicitly: Windows may release a closed handle's lock late.
        let _ = self.0.unlock();
    }
}

/// Runs `read` while no writer holds `lock_path`, so it sees whole appends only, then
/// `check` on what it read, with the lock released. Writers create the lock file before
/// they write, so with no lock file at the start there was no writer yet; if one appeared
/// during the read and `check` found a partial line, the read is repeated under the lock.
/// A lock that cannot be taken leaves the read unlocked, as before (a possible false
/// alarm, never a missed one).
fn verify_consistent<T, V>(
    lock_path: &Path,
    read: impl Fn() -> Result<T, VerifyError>,
    check: impl Fn(T) -> Result<V, VerifyError>,
) -> Result<V, VerifyError> {
    let (was_locked, got) = {
        let held = SharedLock::take(lock_path);
        (held.is_some(), read()?)
    };
    let r = check(got);
    if !was_locked && matches!(&r, Err(e) if e.kind == VerifyErrorKind::PartialLine) {
        let again = {
            let Some(_held) = SharedLock::take(lock_path) else {
                return r;
            };
            read()?
        };
        return check(again);
    }
    r
}

/// Verifies log bytes (the file contents); `verify_file` reads the file and calls this.
pub fn verify_bytes(bytes: &[u8], opts: &VerifyOptions<'_>) -> Result<Verified, VerifyError> {
    let mut prev = GENESIS.to_string();
    let mut count: usize = 0;
    let mut anchor_hit = false;
    let anchor = anchor_view(opts.anchor.as_ref());
    let mut rest = bytes;
    let mut line_no = 0usize;
    while !rest.is_empty() {
        let Some(nl) = rest.iter().position(|b| *b == b'\n') else {
            return Err(err(line_no, VerifyErrorKind::PartialLine));
        };
        let line = rest.get(..nl).unwrap_or_default();
        rest = rest.get(nl + 1..).unwrap_or_default();
        let this = line_no;
        line_no += 1;
        if line.iter().all(u8::is_ascii_whitespace) {
            if opts.python_compat {
                continue;
            }
            return Err(err(this, VerifyErrorKind::PartialLine));
        }
        let hash = verify_line(line, count, &prev, opts, this)?;
        // `chain::anchor_check`, after the line's chain and signature checks (as `chain::step`).
        anchor_hit = anchor_check(count, &hash, &anchor, anchor_hit)
            .map_err(|_| err(this, VerifyErrorKind::AnchorMismatch))?;
        prev = hash;
        count += 1;
    }
    finish(&anchor, anchor_hit, count).map_err(|_| VerifyError {
        line: None,
        kind: VerifyErrorKind::Truncated,
    })?;
    Ok(Verified {
        entries: count as u64,
        head: count.checked_sub(1).map(|s| Head {
            seq: s as u64,
            entry_hash: prev,
        }),
    })
}

/// What `chain::link` reads from a parsed entry. `computed` is the hash of the members
/// `chain::hashed` selects; `None` if the entry has no `entry_hash` or no canonical form.
pub(crate) fn line_view(m: &[(String, Value)], python_compat: bool) -> Line<String> {
    let stored = str_field(m, "entry_hash");
    let computed = match stored {
        Some(_) => hash_of(m).ok(),
        None => None,
    };
    let legacy_ok = match (stored, &computed) {
        (Some(s), Some(c)) => c != s && python_compat && legacy_hash_of(m).as_deref() == Some(s),
        _ => false,
    };
    Line {
        // a seq that is no usize is no line index (every index is one)
        seq: seq_field(m).and_then(|s| usize::try_from(s).ok()),
        prev: str_field(m, "prev_hash").map(str::to_string),
        stored: stored.map(str::to_string),
        computed,
        legacy_ok,
    }
}

/// The anchor as the chain core sees it. A seq beyond `usize` is never a line index (the log
/// would be longer than memory), so it can only end in `Truncated`, as before.
pub(crate) fn anchor_view(a: Option<&Head>) -> Option<Anchor<String>> {
    a.map(|h| Anchor {
        seq: usize::try_from(h.seq).unwrap_or(usize::MAX),
        hash: h.entry_hash.clone(),
    })
}

fn link_kind(e: LinkError) -> VerifyErrorKind {
    match e {
        LinkError::SeqMismatch => VerifyErrorKind::SeqMismatch,
        LinkError::PrevHashMismatch => VerifyErrorKind::PrevHashMismatch,
        LinkError::Malformed => VerifyErrorKind::Malformed,
        LinkError::HashMismatch => VerifyErrorKind::HashMismatch,
    }
}

fn verify_line(
    line: &[u8],
    index: usize,
    prev: &str,
    opts: &VerifyOptions<'_>,
    n: usize,
) -> Result<String, VerifyError> {
    let Ok(Value::Object(m)) = canon::parse_strict(line) else {
        return Err(err(n, VerifyErrorKind::Malformed));
    };
    if !opts.python_compat && canon::to_jcs(&Value::Object(m.clone())).as_deref() != Ok(line) {
        return Err(err(n, VerifyErrorKind::NonCanonical));
    }
    // The chain checks (seq, prev_hash, entry_hash) are `chain::link`, the proved core.
    link(index, &prev.to_string(), &line_view(&m, opts.python_compat))
        .map_err(|e| err(n, link_kind(e)))?;
    let Some(stored) = str_field(&m, "entry_hash") else {
        return Err(err(n, VerifyErrorKind::Malformed));
    };
    match str_field(&m, "sig") {
        // Unsigned entries are only tolerated in compat mode, and never after the anchored head
        // (everything written after the anchor was written by a signing sink).
        None if opts.python_compat
            && str_field(&m, "kid").is_none()
            && opts.anchor.as_ref().is_none_or(|a| index as u64 <= a.seq) => {}
        None => return Err(err(n, VerifyErrorKind::MissingSignature)),
        Some(sig_hex) => {
            let bad = || err(n, VerifyErrorKind::BadSignature);
            let kid_hex = str_field(&m, "kid").ok_or_else(|| err(n, VerifyErrorKind::Malformed))?;
            let key = opts
                .keys
                .verifying_key(kid_hex, opts.now_unix_ms)
                .map_err(|_| err(n, VerifyErrorKind::Io))?
                .ok_or_else(|| err(n, VerifyErrorKind::UnknownKey))?;
            let key = VerifyingKey::from_bytes(&key).map_err(|_| bad())?;
            let kid = Kid::from_hex(kid_hex).map_err(|_| bad())?;
            let sig = Signature::from_hex(sig_hex).map_err(|_| bad())?;
            let payload = signing_bytes(&m).map_err(|_| bad())?;
            key.verify_with_kid(Domain::AuditHead, &payload, &sig, &kid)
                .map_err(|_| bad())?;
        }
    }
    Ok(stored.to_string())
}
