//! `FileSink`: the `AuditSink` implementation.

use std::fs::{self, File, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use dos_core::canon::{self, Value};
use dos_core::sign::{Domain, SigningKey, hex_encode};
use dos_core::store::{AuditReceipt, AuditSink, KeyStore, StoreError};

use crate::anchor::{Anchor, FileAnchor, Head};
use crate::entry::{
    GENESIS, RESERVED, field, hash_of, legacy_hash_of, seq_field, seq_value, signing_bytes,
    str_field,
};
use crate::verify::{VerifyOptions, verify_bytes};

/// Largest entry the sink accepts (bytes of input JCS); keeps the tail read bounded.
pub const MAX_ENTRY_BYTES: usize = 1 << 20;

/// The head of the log as read from disk.
struct State {
    next_seq: u64,
    last_hash: String,
}

/// Append-only signed hash-chained log in one file, safe across threads and processes.
pub struct FileSink {
    path: PathBuf,
    lock_path: PathBuf,
    key: SigningKey,
    anchor: Option<Box<dyn Anchor>>,
    /// Allow the first append to a non-empty log that has no anchor yet (an oracle log).
    adopt_unanchored: bool,
    /// Serializes appends within the process; the file lock does it across processes.
    state: Mutex<()>,
    /// Set when a failed append could not be rolled back: the log may hold an entry whose
    /// append reported Err, so every later append refuses (fail closed) instead of
    /// writing a second copy (A-ROLLBACK). Sticky for the life of the process, as is the
    /// process-wide `POISONED_LOGS` entry; the durable form is the marker file
    /// ([`FileSink::poison_path`]), which every sink of this log checks under the lock.
    poisoned: AtomicBool,
    /// This log's identity in `POISONED_LOGS`: its canonical path (or the given path if
    /// that cannot be resolved).
    log_id: PathBuf,
}

/// Suffix of the poison marker next to the log (`<log>.poisoned`).
pub const POISON_SUFFIX: &str = ".poisoned";

/// Logs a sink in this process saw poisoned (RV45-2). Every sink of such a log opened in
/// this process refuses, also when the marker could not be written or was deleted: only a
/// restart clears it, after the owner has inspected the log and deleted the marker.
static POISONED_LOGS: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_os_string();
    s.push(suffix);
    PathBuf::from(s)
}

impl FileSink {
    /// Opens (creating if needed) the log at `path` with the default anchor: a signed
    /// head file at `<path>.anchor`, written with the same key.
    pub fn open(path: impl Into<PathBuf>, secret: &[u8; 32]) -> Result<FileSink, StoreError> {
        let path = path.into();
        let anchor = FileAnchor::new(
            with_suffix(&path, ".anchor"),
            SigningKey::from_bytes(secret),
        );
        FileSink::open_with_anchor(path, secret, Some(Box::new(anchor)))
    }

    /// Uses `lock_path` for the cross-process lock instead of the default (the log path with
    /// extension `lock`, as Python's `LockedHashLog` does). Every writer of
    /// one log must use the same lock file, including the Python gateway, which locks
    /// `<home>/locks/audit.lock` (flock on Unix, byte 0 on Windows).
    pub fn with_lock_path(mut self, lock_path: impl Into<PathBuf>) -> FileSink {
        self.lock_path = lock_path.into();
        self
    }

    /// Lets the first append continue a non-empty log that has no anchor (a log written by
    /// the Python oracle). Off by default: a non-empty log without an anchor is refused, so
    /// a deleted anchor or a forged history cannot be signed over. The one exception is a
    /// single entry signed by this sink's key, which a crash before the first anchor leaves.
    pub fn adopt_unanchored(mut self, yes: bool) -> FileSink {
        self.adopt_unanchored = yes;
        self
    }

    /// Like `open` with a caller-chosen anchor. `None` disables anchoring: tail
    /// truncation is then undetectable, so this is for tests and explicit opt-out.
    pub fn open_with_anchor(
        path: impl Into<PathBuf>,
        secret: &[u8; 32],
        anchor: Option<Box<dyn Anchor>>,
    ) -> Result<FileSink, StoreError> {
        let path = path.into();
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            fs::create_dir_all(dir).map_err(|_| StoreError::Unavailable)?;
        }
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(|_| StoreError::Unavailable)?;
        let log_id = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
        Ok(FileSink {
            lock_path: path.with_extension("lock"),
            path,
            key: SigningKey::from_bytes(secret),
            anchor,
            adopt_unanchored: false,
            state: Mutex::new(()),
            poisoned: AtomicBool::new(false),
            log_id,
        })
    }

    /// True once a failed append could not be rolled back, by this sink, by another sink
    /// of the same log in this process, or by any sink or process before (the marker file
    /// exists, or cannot be checked). A poisoned log refuses every append, also after a
    /// reopen or restart (RV45-1).
    ///
    /// Recovery is an owner action, never automatic, and needs a restart: the log may hold
    /// an entry whose append reported Err (its `seq` and `entry_hash` are in the marker).
    /// 1. Stop every process that has the log open (or let them keep refusing).
    /// 2. Verify the log (`dos-audit verify`) and decide whether that entry stands (it is
    ///    signed and chained; the caller was told it failed, so it may have retried).
    /// 3. Delete the marker file ([`FileSink::poison_path`]).
    /// 4. Restart. Appends resume only in a process that did not see the failure: a sink
    ///    that saw it, and every sink of that log opened later in the same process, stay
    ///    poisoned for the life of the process (RV45-2), because a process whose rollback
    ///    failed must not trust that log again without re-reading and verifying it.
    ///
    /// Never delete the marker to "retry": a retry would duplicate the entry.
    pub fn is_poisoned(&self) -> bool {
        self.poisoned_here() || !matches!(self.marker_absent(), Ok(true))
    }

    /// This sink, or another sink of the same log in this process, saw a failed rollback.
    /// An unreadable registry counts as poisoned (fail closed).
    fn poisoned_here(&self) -> bool {
        self.poisoned.load(Ordering::SeqCst)
            || match POISONED_LOGS.lock() {
                Ok(logs) => logs.contains(&self.log_id),
                Err(_) => true,
            }
    }

    /// Marks this log poisoned for this sink and for every sink of it in this process.
    fn poison(&self) {
        self.poisoned.store(true, Ordering::SeqCst);
        if let Ok(mut logs) = POISONED_LOGS.lock()
            && !logs.contains(&self.log_id)
        {
            logs.push(self.log_id.clone());
        }
    }

    /// The poison marker of this log: `<log>.poisoned`.
    pub fn poison_path(&self) -> PathBuf {
        with_suffix(&self.path, POISON_SUFFIX)
    }

    /// `Ok(true)` if no marker exists; an unreadable state is an error (fail closed).
    fn marker_absent(&self) -> Result<bool, StoreError> {
        match fs::symlink_metadata(self.poison_path()) {
            Ok(_) => Ok(false),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
            Err(_) => Err(StoreError::Unavailable),
        }
    }

    /// Writes and syncs the marker (and, on Unix, its directory). Called before the
    /// rollback is tried, so no crash between a failed rollback and the marker can leave
    /// the possibly-present entry without a durable poison.
    fn write_marker(&self, receipt: &AuditReceipt, len: u64) -> std::io::Result<()> {
        #[cfg(test)]
        if seam::FAIL_MARKER.with(std::cell::Cell::get) {
            return Err(std::io::Error::other("injected marker failure"));
        }
        let path = self.poison_path();
        let mut f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&path)?;
        let body = format!(
            "A-ROLLBACK: an append failed and its rollback failed or did not finish; the log \
             may hold this entry.\nseq={}\nentry_hash={}\nlog_len_before={len}\nRecovery: \
             stop the processes using the log, verify it, decide whether this entry stands, \
             delete this file, then restart.\n",
            receipt.seq, receipt.entry_hash
        );
        f.write_all(body.as_bytes())?;
        f.sync_all()?;
        #[cfg(unix)]
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            File::open(dir)?.sync_all()?;
        }
        Ok(())
    }

    /// Recovers from a crash in the middle of a write (kill -9, power loss): removes a last
    /// line that has no newline and so was never complete, never anchored and never
    /// acknowledged to a caller. Returns the number of bytes removed. Any other damage is
    /// left alone, and appends keep refusing it.
    pub fn repair_torn_tail(&self) -> Result<u64, StoreError> {
        self.locked(|| {
            let bytes = fs::read(&self.path).map_err(|_| StoreError::Unavailable)?;
            if bytes.is_empty() || bytes.last() == Some(&b'\n') {
                return Ok(0);
            }
            let keep = bytes.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
            let f = OpenOptions::new()
                .write(true)
                .open(&self.path)
                .map_err(|_| StoreError::Unavailable)?;
            f.set_len(keep as u64)
                .map_err(|_| StoreError::Unavailable)?;
            f.sync_all().map_err(|_| StoreError::Unavailable)?;
            Ok((bytes.len() - keep) as u64)
        })
    }

    /// Current head from disk, `None` for an empty log. Errors if the tail is corrupt.
    pub fn head(&self) -> Result<Option<Head>, StoreError> {
        // Under the lock, so a concurrent append is never seen half written.
        self.locked(|| {
            let mut f = File::open(&self.path).map_err(|_| StoreError::Unavailable)?;
            let len = f.metadata().map_err(|_| StoreError::Unavailable)?.len();
            let tail = read_tail(&mut f, len).map_err(|_| StoreError::Unavailable)?;
            let st = scan_tail(&tail)?;
            Ok(st.next_seq.checked_sub(1).map(|seq| Head {
                seq,
                entry_hash: st.last_hash,
            }))
        })
    }
}

/// Finds the head of the log bytes. Fails closed on anything but a clean tail.
fn scan_tail(bytes: &[u8]) -> Result<State, StoreError> {
    if bytes.is_empty() {
        return Ok(State {
            next_seq: 0,
            last_hash: GENESIS.into(),
        });
    }
    let body = bytes.strip_suffix(b"\n").ok_or(StoreError::Unavailable)?;
    let split = body.iter().rposition(|b| *b == b'\n');
    let line = body
        .get(split.map_or(0, |i| i + 1)..)
        .ok_or(StoreError::Unavailable)?;
    let (seq, prev_hash, hash) = parse_tail_line(line)?;
    // The line before the last one must be the one the last one chains to: this refuses
    // a duplicated or spliced tail that a lone last-line check would accept.
    match split {
        None => {
            if seq != 0 || prev_hash != GENESIS {
                return Err(StoreError::Unavailable);
            }
        }
        Some(i) => {
            let before = body.get(..i).ok_or(StoreError::Unavailable)?;
            let pstart = before
                .iter()
                .rposition(|b| *b == b'\n')
                .map_or(0, |j| j + 1);
            let pline = before.get(pstart..).ok_or(StoreError::Unavailable)?;
            let (pseq, _, phash) = parse_tail_line(pline)?;
            if pseq.checked_add(1) != Some(seq) || phash != prev_hash {
                return Err(StoreError::Unavailable);
            }
        }
    }
    Ok(State {
        next_seq: seq.checked_add(1).ok_or(StoreError::Unavailable)?,
        last_hash: hash,
    })
}

/// `(seq, prev_hash, entry_hash)` of one log line, after checking its own hash.
fn parse_tail_line(line: &[u8]) -> Result<(u64, String, String), StoreError> {
    let Value::Object(m) = canon::parse_strict(line).map_err(|_| StoreError::Unavailable)? else {
        return Err(StoreError::Unavailable);
    };
    let seq = seq_field(&m).ok_or(StoreError::Unavailable)?;
    let prev = str_field(&m, "prev_hash").ok_or(StoreError::Unavailable)?;
    let hash = str_field(&m, "entry_hash").ok_or(StoreError::Unavailable)?;
    // The oracle (Python) writes the same chain with an ASCII-escaped hash; accept its
    // tail so Rust can continue a Python-written log.
    let jcs_ok = hash_of(&m).map_err(|_| StoreError::Unavailable)? == hash;
    if !jcs_ok && legacy_hash_of(&m).as_deref() != Some(hash) {
        return Err(StoreError::Unavailable);
    }
    Ok((seq, prev.to_string(), hash.to_string()))
}

impl FileSink {
    fn build_line(&self, entry_jcs: &[u8], st: &State) -> Result<(Vec<u8>, String), StoreError> {
        let Value::Object(mut m) =
            canon::parse_strict(entry_jcs).map_err(|_| StoreError::InvalidInput)?
        else {
            return Err(StoreError::InvalidInput);
        };
        if RESERVED.iter().any(|k| field(&m, k).is_some()) {
            return Err(StoreError::InvalidInput);
        }
        m.push((
            "seq".into(),
            seq_value(st.next_seq).map_err(|_| StoreError::InvalidInput)?,
        ));
        m.push(("prev_hash".into(), Value::String(st.last_hash.clone())));
        m.push(("kid".into(), Value::String(self.key.kid().to_hex())));
        let sig = self.key.sign(
            Domain::AuditHead,
            &signing_bytes(&m).map_err(|_| StoreError::InvalidInput)?,
        );
        m.push(("sig".into(), Value::String(hex_encode(&sig.to_bytes()))));
        let hash = hash_of(&m).map_err(|_| StoreError::InvalidInput)?;
        m.push(("entry_hash".into(), Value::String(hash.clone())));
        let mut line = canon::to_jcs(&Value::Object(m)).map_err(|_| StoreError::InvalidInput)?;
        if has_python_line_break(&line) {
            return Err(StoreError::InvalidInput);
        }
        line.push(b'\n');
        Ok((line, hash))
    }

    /// Runs `f` holding the in-process mutex and the cross-process file lock.
    fn locked<T>(&self, f: impl FnOnce() -> Result<T, StoreError>) -> Result<T, StoreError> {
        let _guard = self.state.lock().map_err(|_| StoreError::Unavailable)?;
        if let Some(dir) = self
            .lock_path
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
        {
            fs::create_dir_all(dir).map_err(|_| StoreError::Unavailable)?;
        }
        let lock = File::options()
            .create(true)
            .write(true)
            .truncate(false)
            .open(&self.lock_path)
            .map_err(|_| StoreError::Unavailable)?;
        lock.lock().map_err(|_| StoreError::Unavailable)?;
        let result = f();
        let _ = lock.unlock();
        result
    }

    /// Refuses to continue a log that does not match the anchor: truncated (fewer entries
    /// than the anchored head), wiped, or replaced by another log. A log that is longer than
    /// the anchor (an anchor write failed earlier) must verify in full: strict, signed by
    /// this key, with the anchored entry in place.
    fn check_against_anchor(&self, st: &State) -> Result<(), StoreError> {
        let Some(anchor) = &self.anchor else {
            return Ok(());
        };
        let head_seq = st.next_seq.checked_sub(1);
        match anchor.latest()? {
            None => match head_seq {
                None => Ok(()),
                _ if self.adopt_unanchored => Ok(()),
                // A crash (kill -9, power loss) after the first entry is synced and before
                // its anchor is published leaves exactly this: one entry, no anchor. Continue
                // it only if the entry is ours (strict, signed by this key). This gives an
                // attacker nothing new: one who can delete the anchor can also empty the log,
                // and an empty log with no anchor is already continued.
                Some(0) => self.verify_own(None),
                // Any longer log with no anchor was never ours (or its anchor was deleted).
                Some(_) => Err(StoreError::Unavailable),
            },
            Some(a) => match head_seq {
                Some(h) if h == a.seq && st.last_hash == a.entry_hash => Ok(()),
                Some(h) if h > a.seq => self.verify_own(Some(a)),
                _ => Err(StoreError::Unavailable),
            },
        }
    }

    /// The whole log verifies strictly, signed by this sink's key, against `anchor` if set.
    fn verify_own(&self, anchor: Option<Head>) -> Result<(), StoreError> {
        let bytes = fs::read(&self.path).map_err(|_| StoreError::Unavailable)?;
        let keys = OwnKey(self.key.kid().to_hex(), self.key.verifying_key().to_bytes());
        let opts = VerifyOptions {
            keys: &keys,
            now_unix_ms: 0,
            python_compat: false,
            anchor,
        };
        verify_bytes(&bytes, &opts)
            .map(|_| ())
            .map_err(|_| StoreError::Unavailable)
    }

    fn append_locked(&self, entry_jcs: &[u8]) -> Result<AuditReceipt, StoreError> {
        if entry_jcs.len() > MAX_ENTRY_BYTES {
            return Err(StoreError::InvalidInput);
        }
        self.locked(|| {
            use std::io::{Seek as _, SeekFrom};
            // Under the cross-process lock: a marker written by another sink or process
            // (or before a restart) refuses here, as does an unreadable marker state.
            if self.poisoned_here() || !self.marker_absent()? {
                return Err(StoreError::Unavailable);
            }
            // Not opened in append mode: a failed append is rolled back with `set_len`.
            let mut f = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&self.path)
                .map_err(|_| StoreError::Unavailable)?;
            let len = f.metadata().map_err(|_| StoreError::Unavailable)?.len();
            // Always re-read the tail: a cached head could be stale, or the file swapped
            // for another of the same length.
            let tail = read_tail(&mut f, len).map_err(|_| StoreError::Unavailable)?;
            let st = scan_tail(&tail)?;
            self.check_against_anchor(&st)?;
            let (line, hash) = self.build_line(entry_jcs, &st)?;
            let receipt = AuditReceipt {
                seq: st.next_seq,
                entry_hash: hash,
            };
            let written = (|| -> Result<(), StoreError> {
                f.seek(SeekFrom::Start(len))
                    .map_err(|_| StoreError::Unavailable)?;
                f.write_all(&line).map_err(|_| StoreError::Unavailable)?;
                f.sync_all().map_err(|_| StoreError::Unavailable)?;
                // Publish under the lock so heads reach the anchor in order.
                if let Some(a) = &self.anchor {
                    a.publish(&Head {
                        seq: receipt.seq,
                        entry_hash: receipt.entry_hash.clone(),
                    })?;
                }
                Ok(())
            })();
            if let Err(e) = written {
                // Err must mean "no entry": take back what was written. The durable poison
                // is written FIRST (RV45-1/2): a crash before or during the rollback then
                // leaves the marker, so a restarted or other process refuses instead of
                // appending the retry as a second entry. A rollback that works removes it.
                let marked = self.write_marker(&receipt, len).is_ok();
                #[cfg(test)]
                if seam::CRASH_BEFORE_ROLLBACK.with(std::cell::Cell::get) {
                    return Err(e); // emulates a process that dies here
                }
                if rollback(&f, len).is_err() {
                    // The entry may stay in the log: refuse every later append through
                    // this log in this process (also if the marker could not be written).
                    self.poison();
                } else if marked {
                    // Clean: no entry. If the marker cannot be removed it stays, and the
                    // log refuses until the owner clears it (fail closed, never a duplicate).
                    let _ = remove_marker(&self.poison_path());
                }
                return Err(e);
            }
            Ok(receipt)
        })
    }
}

/// Removes the marker after a rollback that worked, durably on Unix (directory sync).
fn remove_marker(path: &Path) -> std::io::Result<()> {
    #[cfg(test)]
    if seam::FAIL_MARKER_REMOVE.with(std::cell::Cell::get) {
        return Err(std::io::Error::other("injected marker removal failure"));
    }
    fs::remove_file(path)?;
    #[cfg(unix)]
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        File::open(dir)?.sync_all()?;
    }
    Ok(())
}

/// Truncates a failed append back to `len` and makes that durable.
fn rollback(f: &File, len: u64) -> std::io::Result<()> {
    #[cfg(test)]
    if seam::FAIL_ROLLBACK.with(std::cell::Cell::get) {
        return Err(std::io::Error::other("injected rollback failure"));
    }
    f.set_len(len)?;
    f.sync_all()
}

#[cfg(test)]
mod seam {
    thread_local! {
        /// Test-only fault injection: the rollback of a failed append fails.
        pub(super) static FAIL_ROLLBACK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        /// Test-only fault injection: writing the poison marker fails.
        pub(super) static FAIL_MARKER: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        /// Test-only: the append returns right after the marker, before the rollback and
        /// without touching any in-memory state (a process that dies at that point).
        pub(super) static CRASH_BEFORE_ROLLBACK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        /// Test-only fault injection: removing the marker after a clean rollback fails.
        pub(super) static FAIL_MARKER_REMOVE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    /// Test-only: what a restart does to this process's memory of one poisoned log.
    pub(super) fn forget_poisoned_log(sink: &super::FileSink) {
        if let Ok(mut logs) = super::POISONED_LOGS.lock() {
            logs.retain(|l| *l != sink.log_id);
        }
    }
}

impl AuditSink for FileSink {
    fn append(&self, entry_jcs: &[u8]) -> Result<AuditReceipt, StoreError> {
        self.append_locked(entry_jcs)
    }
}

/// Longest last line the sink will read: an entry is at most `MAX_ENTRY_BYTES` of input
/// and gains well under 1 KiB of fields per entry, so a longer tail is not ours.
const MAX_TAIL_BYTES: usize = 4 << 20;

/// Reads from the start of the last line to the end of the file, without reading the
/// whole log: walks back in 64 KiB steps until a newline precedes the final line. Fails
/// (does not read on) when the last line is longer than `MAX_TAIL_BYTES`.
fn read_tail(f: &mut File, len: u64) -> std::io::Result<Vec<u8>> {
    use std::io::{Read as _, Seek as _, SeekFrom};
    const STEP: u64 = 64 * 1024;
    let mut start = len;
    let mut chunks: Vec<Vec<u8>> = Vec::new(); // newest (closest to the end) first
    let mut total = 0usize;
    let mut newlines = 0usize;
    loop {
        let from = start.saturating_sub(STEP);
        let mut chunk = vec![0u8; (start - from) as usize];
        f.seek(SeekFrom::Start(from))?;
        f.read_exact(&mut chunk)?;
        // The final byte of the file is the line's own newline; a newline before it
        // marks where the last line begins.
        let probe_end = if chunks.is_empty() {
            chunk.len().saturating_sub(1)
        } else {
            chunk.len()
        };
        // Two newlines before the final byte: the start of the previous line is in hand,
        // so the tail check can chain the last line to its predecessor.
        newlines += chunk
            .get(..probe_end)
            .map_or(0, |p| p.iter().filter(|b| **b == b'\n').count());
        total += chunk.len();
        chunks.push(chunk);
        start = from;
        if start == 0 || newlines >= 2 {
            let mut out = Vec::with_capacity(total);
            for c in chunks.iter().rev() {
                out.extend_from_slice(c);
            }
            return Ok(out);
        }
        if total > MAX_TAIL_BYTES {
            return Err(std::io::Error::other("last line too long"));
        }
    }
}

/// A key store that trusts exactly the sink's own key (to re-verify its own log).
struct OwnKey(String, [u8; 32]);

impl KeyStore for OwnKey {
    fn verifying_key(&self, kid: &str, _now: i64) -> Result<Option<[u8; 32]>, StoreError> {
        Ok((kid == self.0).then_some(self.1))
    }
}

/// Characters Python's `str.splitlines()` treats as line breaks but JCS writes raw. A
/// Rust log containing one would be unreadable for the Python gateway's `HashLog`.
fn has_python_line_break(line: &[u8]) -> bool {
    line.windows(2).any(|w| w == [0xC2, 0x85])
        || line
            .windows(3)
            .any(|w| w == [0xE2, 0x80, 0xA8] || w == [0xE2, 0x80, 0xA9])
}

#[cfg(test)]
mod rollback_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    /// An anchor whose publish fails on demand: the entry's bytes are written and synced,
    /// then the append fails (a write failure after the bytes land).
    struct FlakyAnchor(Arc<AtomicBool>);
    impl Anchor for FlakyAnchor {
        fn publish(&self, _head: &Head) -> Result<(), StoreError> {
            if self.0.load(Ordering::SeqCst) {
                Err(StoreError::Unavailable)
            } else {
                Ok(())
            }
        }
    }

    fn lines(p: &Path) -> usize {
        fs::read(p).unwrap().iter().filter(|b| **b == b'\n').count()
    }

    /// A-ROLLBACK: the append fails after its bytes landed and the rollback also fails.
    /// The entry stays in the log while the caller saw Err; a retry through this sink
    /// must then refuse instead of writing a second copy.
    #[test]
    fn failed_rollback_poisons_the_sink() {
        let dir = std::env::temp_dir().join(format!("dos-audit-rollback-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("audit.log");
        let fail = Arc::new(AtomicBool::new(true));
        let sink = FileSink::open_with_anchor(
            &path,
            &[9u8; 32],
            Some(Box::new(FlakyAnchor(fail.clone()))),
        )
        .unwrap();
        let entry = br#"{"kind":"outcome","ran":true,"tok":"t1"}"#;

        seam::FAIL_ROLLBACK.with(|c| c.set(true));
        let first = sink.append(entry);
        seam::FAIL_ROLLBACK.with(|c| c.set(false));
        assert_eq!(
            first,
            Err(StoreError::Unavailable),
            "append must report failure"
        );
        // The state the bug leaves: the entry is still in the log and verifies.
        assert_eq!(
            lines(&path),
            1,
            "entry still present after a failed rollback"
        );
        assert!(sink.verify_own(None).is_ok(), "the leftover entry verifies");

        // A retry (now with everything healthy) must not write a duplicate entry.
        fail.store(false, Ordering::SeqCst);
        let retry = sink.append(entry);
        let n = lines(&path);
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(
            retry,
            Err(StoreError::Unavailable),
            "poisoned sink must refuse"
        );
        assert!(sink.is_poisoned());
        assert_eq!(n, 1, "retry wrote a duplicate entry");
    }

    /// A failed append whose rollback works leaves no entry and does not poison.
    #[test]
    fn successful_rollback_does_not_poison() {
        let dir =
            std::env::temp_dir().join(format!("dos-audit-rollback-ok-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("audit.log");
        let fail = Arc::new(AtomicBool::new(true));
        let sink = FileSink::open_with_anchor(
            &path,
            &[9u8; 32],
            Some(Box::new(FlakyAnchor(fail.clone()))),
        )
        .unwrap();
        let entry = br#"{"kind":"outcome","ran":true,"tok":"t1"}"#;
        assert_eq!(sink.append(entry), Err(StoreError::Unavailable));
        assert_eq!(lines(&path), 0);
        fail.store(false, Ordering::SeqCst);
        let r = sink.append(entry);
        let n = lines(&path);
        let _ = fs::remove_dir_all(&dir);
        assert!(r.is_ok(), "{r:?}");
        assert_eq!(n, 1);
    }

    fn poisoned_log(name: &str) -> (PathBuf, Arc<AtomicBool>, FileSink) {
        let dir = std::env::temp_dir().join(format!("dos-audit-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("audit.log");
        let fail = Arc::new(AtomicBool::new(true));
        let sink = FileSink::open_with_anchor(
            &path,
            &[9u8; 32],
            Some(Box::new(FlakyAnchor(fail.clone()))),
        )
        .unwrap();
        seam::FAIL_ROLLBACK.with(|c| c.set(true));
        let first = sink.append(ENTRY);
        seam::FAIL_ROLLBACK.with(|c| c.set(false));
        assert_eq!(first, Err(StoreError::Unavailable));
        assert_eq!(lines(&path), 1);
        fail.store(false, Ordering::SeqCst);
        (path, fail, sink)
    }

    const ENTRY: &[u8] = br#"{"kind":"outcome","ran":true,"tok":"t1"}"#;

    /// RV45-1: the poison is durable. A second sink on the same log (a reopen, a restart,
    /// another process) refuses the retry; the marker names the possibly-present entry;
    /// after the owner deletes the marker AND the process restarts, appends continue the
    /// chain (RV45-2: deleting the marker alone does not resume this process).
    #[test]
    fn poison_survives_a_reopen_until_the_owner_clears_it() {
        let (path, fail, sink) = poisoned_log("poison-durable");
        let marker = sink.poison_path();
        let text = fs::read_to_string(&marker).unwrap();
        assert!(text.contains("seq=0"), "{text}");
        drop(sink);

        let reopened = FileSink::open_with_anchor(
            &path,
            &[9u8; 32],
            Some(Box::new(FlakyAnchor(fail.clone()))),
        )
        .unwrap();
        assert!(
            reopened.is_poisoned(),
            "a reopened sink must see the poison"
        );
        assert_eq!(reopened.append(ENTRY), Err(StoreError::Unavailable));
        assert_eq!(lines(&path), 1, "reopened sink wrote a duplicate");

        // Owner recovery: inspect, delete the marker. This process saw the failure, so it
        // keeps refusing until it restarts.
        fs::remove_file(&marker).unwrap();
        assert!(
            reopened.is_poisoned(),
            "same process resumed without a restart"
        );
        assert_eq!(reopened.append(ENTRY), Err(StoreError::Unavailable));
        // Restart: a new process has no memory of the failure.
        seam::forget_poisoned_log(&reopened);
        drop(reopened);
        let restarted = FileSink::open_with_anchor(
            &path,
            &[9u8; 32],
            Some(Box::new(FlakyAnchor(fail.clone()))),
        )
        .unwrap();
        assert!(!restarted.is_poisoned());
        let r = restarted.append(br#"{"kind":"outcome","ran":true,"tok":"t2"}"#);
        let n = lines(&path);
        let ok = restarted.verify_own(None);
        let _ = fs::remove_dir_all(path.parent().unwrap());
        assert_eq!(r.map(|x| x.seq), Ok(1));
        assert_eq!(n, 2);
        assert!(ok.is_ok());
    }

    /// If the marker itself cannot be written, the sink that saw the failure still refuses.
    #[test]
    fn marker_write_failure_keeps_the_in_memory_poison() {
        let dir =
            std::env::temp_dir().join(format!("dos-audit-poison-nomark-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("audit.log");
        let fail = Arc::new(AtomicBool::new(true));
        let sink = FileSink::open_with_anchor(
            &path,
            &[9u8; 32],
            Some(Box::new(FlakyAnchor(fail.clone()))),
        )
        .unwrap();
        seam::FAIL_ROLLBACK.with(|c| c.set(true));
        seam::FAIL_MARKER.with(|c| c.set(true));
        let first = sink.append(ENTRY);
        seam::FAIL_ROLLBACK.with(|c| c.set(false));
        seam::FAIL_MARKER.with(|c| c.set(false));
        fail.store(false, Ordering::SeqCst);
        let retry = sink.append(ENTRY);
        let n = lines(&path);
        let marker = sink.poison_path().exists();
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(first, Err(StoreError::Unavailable));
        assert_eq!(retry, Err(StoreError::Unavailable));
        assert!(sink.is_poisoned());
        assert!(!marker);
        assert_eq!(n, 1);
    }

    /// A marker already present (of any kind, here a directory) refuses a fresh sink.
    #[test]
    fn existing_marker_refuses_a_fresh_sink() {
        let dir =
            std::env::temp_dir().join(format!("dos-audit-poison-fresh-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("audit.log");
        let sink = FileSink::open_with_anchor(&path, &[9u8; 32], None).unwrap();
        fs::create_dir_all(sink.poison_path()).unwrap();
        let r = sink.append(ENTRY);
        let n = lines(&path);
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(r, Err(StoreError::Unavailable));
        assert_eq!(n, 0);
    }

    /// RV45-2 (reviewer's unproven point, reachability): the rollback fails AND the marker
    /// cannot be written. The sink that saw it refuses, but a second sink opened on the
    /// same log in this process (the gateway opens two: the trusted path and dos-exec)
    /// has no marker to see; it must refuse too, not append the retry as a second entry.
    #[test]
    fn marker_write_failure_still_refuses_a_second_sink_in_this_process() {
        let dir = std::env::temp_dir().join(format!(
            "dos-audit-poison-nomark-2nd-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("audit.log");
        let fail = Arc::new(AtomicBool::new(true));
        let sink = FileSink::open_with_anchor(
            &path,
            &[9u8; 32],
            Some(Box::new(FlakyAnchor(fail.clone()))),
        )
        .unwrap();
        seam::FAIL_ROLLBACK.with(|c| c.set(true));
        seam::FAIL_MARKER.with(|c| c.set(true));
        let first = sink.append(ENTRY);
        seam::FAIL_ROLLBACK.with(|c| c.set(false));
        seam::FAIL_MARKER.with(|c| c.set(false));
        fail.store(false, Ordering::SeqCst);
        let second = FileSink::open_with_anchor(
            &path,
            &[9u8; 32],
            Some(Box::new(FlakyAnchor(fail.clone()))),
        )
        .unwrap();
        let retry = second.append(ENTRY);
        let n = lines(&path);
        let poisoned = second.is_poisoned();
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(first, Err(StoreError::Unavailable));
        assert_eq!(retry, Err(StoreError::Unavailable), "second sink appended");
        assert!(poisoned);
        assert_eq!(n, 1, "the retry was written as a second entry");
    }

    /// RV45-2, corrected contract: the sink that saw the failed rollback stays poisoned
    /// after the owner deletes the marker (it must not trust the log again without a
    /// restart, which re-reads and verifies it); after the restart appends resume.
    #[test]
    fn the_running_sink_stays_poisoned_after_the_marker_is_deleted() {
        let (path, fail, sink) = poisoned_log("poison-running");
        fs::remove_file(sink.poison_path()).unwrap();
        assert!(sink.is_poisoned(), "running sink trusted the log again");
        assert_eq!(sink.append(ENTRY), Err(StoreError::Unavailable));
        assert_eq!(lines(&path), 1);
        seam::forget_poisoned_log(&sink);
        drop(sink);
        let restarted = FileSink::open_with_anchor(
            &path,
            &[9u8; 32],
            Some(Box::new(FlakyAnchor(fail.clone()))),
        )
        .unwrap();
        let r = restarted.append(br#"{"kind":"outcome","ran":true,"tok":"t2"}"#);
        let n = lines(&path);
        let _ = fs::remove_dir_all(path.parent().unwrap());
        assert_eq!(r.map(|x| x.seq), Ok(1));
        assert_eq!(n, 2);
    }

    /// RV45-2 (reviewer's unproven point, crash window): the process dies after the entry
    /// landed and before the rollback. The marker is written before the rollback, so the
    /// restarted process refuses the retry instead of writing a second entry.
    #[test]
    fn a_crash_before_the_rollback_leaves_a_durable_poison() {
        let dir =
            std::env::temp_dir().join(format!("dos-audit-poison-crash-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("audit.log");
        let fail = Arc::new(AtomicBool::new(true));
        let sink = FileSink::open_with_anchor(
            &path,
            &[9u8; 32],
            Some(Box::new(FlakyAnchor(fail.clone()))),
        )
        .unwrap();
        seam::CRASH_BEFORE_ROLLBACK.with(|c| c.set(true));
        let first = sink.append(ENTRY);
        seam::CRASH_BEFORE_ROLLBACK.with(|c| c.set(false));
        drop(sink); // the process is gone; nothing in memory survives
        fail.store(false, Ordering::SeqCst);
        let restarted = FileSink::open_with_anchor(
            &path,
            &[9u8; 32],
            Some(Box::new(FlakyAnchor(fail.clone()))),
        )
        .unwrap();
        let poisoned = restarted.is_poisoned();
        let retry = restarted.append(ENTRY);
        let n = lines(&path);
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(first, Err(StoreError::Unavailable));
        assert!(
            poisoned,
            "no durable poison after a crash before the rollback"
        );
        assert_eq!(retry, Err(StoreError::Unavailable));
        assert_eq!(n, 1, "the retry was written as a second entry");
    }

    /// The marker written before the rollback is removed when the rollback works: a clean
    /// failure leaves neither an entry nor a poison.
    #[test]
    fn a_rollback_that_works_removes_the_marker() {
        let dir =
            std::env::temp_dir().join(format!("dos-audit-poison-clean-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("audit.log");
        let fail = Arc::new(AtomicBool::new(true));
        let sink = FileSink::open_with_anchor(
            &path,
            &[9u8; 32],
            Some(Box::new(FlakyAnchor(fail.clone()))),
        )
        .unwrap();
        let first = sink.append(ENTRY);
        let marker = sink.poison_path().exists();
        let poisoned = sink.is_poisoned();
        let n = lines(&path);
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(first, Err(StoreError::Unavailable));
        assert!(!marker, "marker left after a clean rollback");
        assert!(!poisoned);
        assert_eq!(n, 0);
    }

    fn flaky_sink(path: &Path, fail: &Arc<AtomicBool>) -> FileSink {
        FileSink::open_with_anchor(path, &[9u8; 32], Some(Box::new(FlakyAnchor(fail.clone()))))
            .unwrap()
    }

    /// The marker cannot be removed after a rollback that worked: the log holds no entry,
    /// but the marker stays and every sink refuses until the owner clears it (fail closed,
    /// a false-positive poison, never a duplicate). The process registry is not set, since
    /// no rollback failed.
    #[test]
    fn marker_removal_failure_after_a_clean_rollback_fails_closed() {
        let dir =
            std::env::temp_dir().join(format!("dos-audit-poison-norm-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("audit.log");
        let fail = Arc::new(AtomicBool::new(true));
        let sink = flaky_sink(&path, &fail);
        seam::FAIL_MARKER_REMOVE.with(|c| c.set(true));
        let first = sink.append(ENTRY);
        seam::FAIL_MARKER_REMOVE.with(|c| c.set(false));
        fail.store(false, Ordering::SeqCst);
        let marker = sink.poison_path().exists();
        let retry = sink.append(ENTRY);
        let other = flaky_sink(&path, &fail).append(ENTRY);
        let n = lines(&path);
        let registry = sink.poisoned_here();
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(first, Err(StoreError::Unavailable));
        assert!(marker, "marker must stay when its removal fails");
        assert_eq!(retry, Err(StoreError::Unavailable));
        assert_eq!(other, Err(StoreError::Unavailable));
        assert!(!registry, "no rollback failed, so no process-wide poison");
        assert_eq!(n, 0, "the clean rollback left no entry");
    }

    /// A poisoned log is rotated by rename; its marker stays under the old name. A new log
    /// created at the old path is refused by that marker after a restart (fail closed; the
    /// owner clears it after inspecting the rotated log).
    #[test]
    fn a_marker_left_by_rotation_refuses_the_new_log_at_that_path() {
        let (path, fail, sink) = poisoned_log("poison-rotate-new");
        let rotated = path.with_extension("log.1");
        seam::forget_poisoned_log(&sink); // restart
        drop(sink);
        fs::rename(&path, &rotated).unwrap();
        let fresh = flaky_sink(&path, &fail);
        let r = fresh.append(ENTRY);
        let n = lines(&path);
        let _ = fs::remove_dir_all(path.parent().unwrap());
        assert_eq!(r, Err(StoreError::Unavailable));
        assert_eq!(n, 0);
    }

    /// W6 ACCEPTANCE (fails today, see ESCALATION.md RV45-W6): the rollback AND the marker
    /// write both fail, then the process restarts. No durable poison exists, so today the
    /// restarted process continues the log (it is ahead of its anchor and verifies) and the
    /// retry becomes a second entry. Required: the restarted process refuses.
    #[test]
    #[ignore = "W6 acceptance: no durable poison when rollback and marker both fail; see ESCALATION.md RV45-W6"]
    fn w6_rollback_and_marker_both_fail_then_a_restart_refuses_the_retry() {
        let dir =
            std::env::temp_dir().join(format!("dos-audit-w6-bothfail-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("audit.log");
        let fail = Arc::new(AtomicBool::new(true));
        let sink = flaky_sink(&path, &fail);
        seam::FAIL_ROLLBACK.with(|c| c.set(true));
        seam::FAIL_MARKER.with(|c| c.set(true));
        let first = sink.append(ENTRY);
        seam::FAIL_ROLLBACK.with(|c| c.set(false));
        seam::FAIL_MARKER.with(|c| c.set(false));
        seam::forget_poisoned_log(&sink); // restart
        drop(sink);
        fail.store(false, Ordering::SeqCst);
        let retry = flaky_sink(&path, &fail).append(ENTRY);
        let n = lines(&path);
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(first, Err(StoreError::Unavailable));
        assert_eq!(
            retry,
            Err(StoreError::Unavailable),
            "restart accepted the retry"
        );
        assert_eq!(n, 1);
    }

    /// W6 ACCEPTANCE (fails today, see ESCALATION.md RV45-W6): a poisoned log is rotated by
    /// rename and the marker stays under the old name. After a restart a sink on the
    /// rotated name sees no marker and appends the retry. Required: the poison follows the
    /// file, not the name.
    #[test]
    #[ignore = "W6 acceptance: the marker follows the name, not the file; see ESCALATION.md RV45-W6"]
    fn w6_a_renamed_poisoned_log_refuses_the_retry() {
        let (path, fail, sink) = poisoned_log("w6-rotate-old");
        let rotated = path.with_extension("log.1");
        seam::forget_poisoned_log(&sink); // restart
        drop(sink);
        fs::rename(&path, &rotated).unwrap();
        let r = flaky_sink(&rotated, &fail).append(ENTRY);
        let n = lines(&rotated);
        let _ = fs::remove_dir_all(path.parent().unwrap());
        assert_eq!(
            r,
            Err(StoreError::Unavailable),
            "rotated log accepted the retry"
        );
        assert_eq!(n, 1);
    }
}
