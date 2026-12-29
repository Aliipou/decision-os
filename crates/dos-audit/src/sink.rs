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
    /// writing a second copy (A-ROLLBACK). The durable form is the marker file
    /// ([`FileSink::poison_path`]), which every sink of this log checks under the lock.
    poisoned: AtomicBool,
}

/// Suffix of the poison marker next to the log (`<log>.poisoned`).
pub const POISON_SUFFIX: &str = ".poisoned";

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
        Ok(FileSink {
            lock_path: path.with_extension("lock"),
            path,
            key: SigningKey::from_bytes(secret),
            anchor,
            adopt_unanchored: false,
            state: Mutex::new(()),
            poisoned: AtomicBool::new(false),
        })
    }

    /// True once a failed append could not be rolled back, by this sink or by any other
    /// sink or process on the same log (the marker file exists, or cannot be checked).
    /// A poisoned log refuses every append, also after a reopen or restart (RV45-1).
    ///
    /// Recovery is an owner action, never automatic: the log may hold an entry whose
    /// append reported Err (its `seq` and `entry_hash` are in the marker). Verify the log
    /// (`dos-audit verify`), decide whether that entry stands (it is signed and chained;
    /// the caller was told it failed, so its effect or refusal may also have been recorded
    /// again elsewhere), then delete the marker file ([`FileSink::poison_path`]). Appends
    /// resume after it is gone. Never delete it to "retry": a retry would duplicate.
    pub fn is_poisoned(&self) -> bool {
        self.poisoned.load(Ordering::SeqCst) || !matches!(self.marker_absent(), Ok(true))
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

    /// Writes and syncs the marker (and, on Unix, its directory) before the failed append
    /// returns, so a reopened sink or another process refuses too.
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
            "A-ROLLBACK: an append reported Err but its rollback failed; the log may hold \
             this entry.\nseq={}\nentry_hash={}\nlog_len_before={len}\nRecovery: verify the \
             log, decide whether this entry stands, then delete this file.\n",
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
            if self.poisoned.load(Ordering::SeqCst) || !self.marker_absent()? {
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
                // Err must mean "no entry": take back what was written. If that fails the
                // entry may stay in the log, so refuse every later append (fail closed).
                // The poison is made durable before returning (RV45-1): a reopened sink
                // or another process must refuse too, not append the retry as a second
                // entry. If even the marker cannot be written the in-memory poison still
                // holds for this sink; nothing further can be done here.
                if rollback(&f, len).is_err() {
                    self.poisoned.store(true, Ordering::SeqCst);
                    let _ = self.write_marker(&receipt, len);
                }
                return Err(e);
            }
            Ok(receipt)
        })
    }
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
    /// after the owner deletes the marker, appends continue the chain.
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

        // Owner recovery: inspect, then delete the marker; appends resume on the chain.
        fs::remove_file(&marker).unwrap();
        assert!(!reopened.is_poisoned());
        let r = reopened.append(br#"{"kind":"outcome","ran":true,"tok":"t2"}"#);
        let n = lines(&path);
        let ok = reopened.verify_own(None);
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
}
