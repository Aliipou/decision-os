//! `FileSink`: the `AuditSink` implementation.

use std::fs::{self, File, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use dos_core::canon::{self, Value};
use dos_core::sign::{Domain, SigningKey, hex_encode};
use dos_core::store::{AuditReceipt, AuditSink, KeyStore, StoreError};

use crate::anchor::{AnchorSink, Head};
use crate::config::AnchorConfig;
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
    anchor: Option<Box<dyn AnchorSink>>,
    /// Allow the first append to a non-empty log that has no anchor yet (an oracle log).
    adopt_unanchored: bool,
    /// Serializes appends within the process; the file lock does it across processes.
    state: Mutex<()>,
    #[cfg(feature = "fault-injection")]
    fault: fault::Fault,
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_os_string();
    s.push(suffix);
    PathBuf::from(s)
}

impl FileSink {
    /// Opens (creating if needed) the log at `path` with the anchor the environment
    /// configures (`AnchorConfig::from_env`): by default the dev-only signed head file
    /// `<path>.anchor`; with `DOS_AUDIT_ANCHOR_URL` an external anchor (the file stays as a
    /// mirror). A configuration that must not start (production with only the file anchor,
    /// an unknown mode, a bad URL) is refused.
    pub fn open(path: impl Into<PathBuf>, secret: &[u8; 32]) -> Result<FileSink, StoreError> {
        let cfg = AnchorConfig::from_env().map_err(|_| StoreError::Unavailable)?;
        FileSink::open_configured(path, secret, &cfg)
    }

    /// Like `open` with an explicit configuration.
    pub fn open_configured(
        path: impl Into<PathBuf>,
        secret: &[u8; 32],
        cfg: &AnchorConfig,
    ) -> Result<FileSink, StoreError> {
        let path = path.into();
        let anchor = cfg
            .build(&with_suffix(&path, ".anchor"), secret)
            .map_err(|_| StoreError::Unavailable)?;
        FileSink::open_with_anchor(path, secret, Some(anchor))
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
    /// a deleted anchor or a forged history cannot be signed over.
    pub fn adopt_unanchored(mut self, yes: bool) -> FileSink {
        self.adopt_unanchored = yes;
        self
    }

    /// Like `open` with a caller-chosen anchor. `None` disables anchoring: tail
    /// truncation is then undetectable, so this is for tests and explicit opt-out.
    pub fn open_with_anchor(
        path: impl Into<PathBuf>,
        secret: &[u8; 32],
        anchor: Option<Box<dyn AnchorSink>>,
    ) -> Result<FileSink, StoreError> {
        let path = path.into();
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            fs::create_dir_all(dir).map_err(|_| StoreError::Unavailable)?;
        }
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(|_| StoreError::Unavailable)?;
        // E-A2: one file, one name, one lock. The default lock is derived from the canonical
        // path (symlinks, `.`/`..` and case resolved), checked to be the very file that was
        // opened. A second hard link would give the same file a second canonical name and so
        // a second lock: every write checks, on its handle and under the lock, that the file
        // has exactly one link, and refuses otherwise (`single_link`).
        let canonical = fs::canonicalize(&path).map_err(|_| StoreError::Unavailable)?;
        let same = same_file::Handle::from_path(&canonical)
            .and_then(|a| same_file::Handle::from_file(file).map(|b| a == b))
            .map_err(|_| StoreError::Unavailable)?;
        if !same {
            return Err(StoreError::Unavailable);
        }
        // The directory entry of a newly created log must be durable too, or a power loss can
        // drop the whole file after an append reported success (Unix; NTFS journals it).
        sync_parent(&canonical)?;
        Ok(FileSink {
            lock_path: canonical.with_extension("lock"),
            path,
            key: SigningKey::from_bytes(secret),
            anchor,
            adopt_unanchored: false,
            state: Mutex::new(()),
            #[cfg(feature = "fault-injection")]
            fault: fault::Fault::default(),
        })
    }

    /// Recovers from a crash in the middle of a write (kill -9, power loss): removes a last
    /// line that has no newline and so was never complete, never anchored and never
    /// acknowledged to a caller. Returns the number of bytes removed. Any other damage is
    /// left alone, and appends keep refusing it.
    pub fn repair_torn_tail(&self) -> Result<u64, StoreError> {
        self.locked(|| {
            // E-A2: never write through a hard-linked log, even to repair it.
            single_link(&File::open(&self.path).map_err(|_| StoreError::Unavailable)?)?;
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

    /// Where an entry whose anchor publish failed is kept after it is taken out of the log.
    fn pending_path(&self) -> PathBuf {
        with_suffix(&self.path, ".pending")
    }

    /// Strict verification of `bytes` with this sink's own key against `anchor`.
    fn verify_own(&self, bytes: &[u8], anchor: Head) -> Result<(), StoreError> {
        let keys = OwnKey(self.key.kid().to_hex(), self.key.verifying_key().to_bytes());
        let opts = VerifyOptions {
            keys: &keys,
            now_unix_ms: 0,
            python_compat: false,
            anchor: Some(anchor),
        };
        verify_bytes(bytes, &opts)
            .map(|_| ())
            .map_err(|_| StoreError::Unavailable)
    }

    /// Reconciles the log with the anchor before an append (design/e10-audit.md, failure
    /// modes, E10-RT2), and returns the possibly advanced `(len, state)`:
    ///
    /// - anchor == local head: nothing to do.
    /// - log ahead of the anchor (a publish whose outcome was unknown, or an older writer):
    ///   the whole log must verify strictly under this key with the anchored entry in
    ///   place; then the local head is published again, so the anchor catches up.
    /// - anchor exactly one entry ahead: only a publish that reached the anchor although it
    ///   reported failure leaves this. The entry was taken out of the log and kept in
    ///   `<log>.pending`; it is put back only if it is exactly the anchored entry (same seq,
    ///   chained to the local head, same `entry_hash`, signature valid under this key).
    /// - anything else (anchor further ahead, no or another pending entry, a fork): refused.
    ///   That is a truncated or replaced log, and it stays refused.
    fn reconcile_with_anchor(
        &self,
        f: &mut File,
        len: u64,
        st: State,
    ) -> Result<(u64, State), StoreError> {
        let Some(anchor) = &self.anchor else {
            return Ok((len, st));
        };
        let head_seq = st.next_seq.checked_sub(1);
        let Some(a) = anchor.latest()? else {
            // A non-empty log with no anchor was never ours (or its anchor was deleted).
            if head_seq.is_some() && !self.adopt_unanchored {
                return Err(StoreError::Unavailable);
            }
            return Ok((len, st));
        };
        match head_seq {
            Some(h) if h == a.seq && st.last_hash == a.entry_hash => Ok((len, st)),
            Some(h) if h > a.seq => {
                let bytes = fs::read(&self.path).map_err(|_| StoreError::Unavailable)?;
                self.verify_own(&bytes, a)?;
                anchor.publish(&Head {
                    seq: h,
                    entry_hash: st.last_hash.clone(),
                })?;
                Ok((len, st))
            }
            _ if a.seq == st.next_seq => self.restore_pending(f, len, &st, a),
            _ => Err(StoreError::Unavailable),
        }
    }

    /// Puts the pending entry back at the end of the log if it is exactly the anchored head
    /// `a`, which is one entry past `st`. Anything else is refused.
    fn restore_pending(
        &self,
        f: &mut File,
        len: u64,
        st: &State,
        a: Head,
    ) -> Result<(u64, State), StoreError> {
        use std::io::{Read as _, Seek as _, SeekFrom};
        // R2-2: read through a checked handle (no symlink, junction, directory or second
        // hard link), bounded in size.
        let mut line = Vec::new();
        open_plain_pending(&self.pending_path())?
            .take(MAX_TAIL_BYTES as u64 + 1)
            .read_to_end(&mut line)
            .map_err(|_| StoreError::Unavailable)?;
        if line.len() > MAX_TAIL_BYTES {
            return Err(StoreError::Unavailable);
        }
        let body = line.strip_suffix(b"\n").ok_or(StoreError::Unavailable)?;
        if body.contains(&b'\n') {
            return Err(StoreError::Unavailable);
        }
        let (seq, prev, hash) = parse_tail_line(body)?;
        if seq != a.seq || prev != st.last_hash || hash != a.entry_hash {
            return Err(StoreError::Unavailable);
        }
        // The whole log plus the entry must verify strictly under this key and reach the
        // anchored head (this also checks the signature of the pending entry).
        let mut all = fs::read(&self.path).map_err(|_| StoreError::Unavailable)?;
        if all.len() as u64 != len {
            return Err(StoreError::Unavailable);
        }
        all.extend_from_slice(&line);
        self.verify_own(&all, a.clone())?;
        f.seek(SeekFrom::Start(len))
            .map_err(|_| StoreError::Unavailable)?;
        f.write_all(&line).map_err(|_| StoreError::Unavailable)?;
        f.sync_all().map_err(|_| StoreError::Unavailable)?;
        let _ = remove_plain_pending(&self.pending_path());
        let next_seq = a.seq.checked_add(1).ok_or(StoreError::Unavailable)?;
        Ok((
            len + line.len() as u64,
            State {
                next_seq,
                last_hash: a.entry_hash,
            },
        ))
    }

    /// Keeps `line` in `<log>.pending` (synced), so it can be restored if the anchor turns
    /// out to hold it. R2-2: never writes through anything planted at that name. An
    /// existing entry is removed only if it is a plain regular file with one link (checked
    /// on its handle); a directory, symlink, junction or hard-linked file is refused. The
    /// new file is created with `create_new` (fails on any existing entry, including a
    /// dangling link) and opened without following reparse points.
    fn save_pending(&self, line: &[u8]) -> Result<(), StoreError> {
        let path = self.pending_path();
        remove_plain_pending(&path)?;
        let mut p = no_follow(OpenOptions::new().write(true).create_new(true))
            .open(&path)
            .map_err(|_| StoreError::Unavailable)?;
        check_plain(&p)?;
        p.write_all(line).map_err(|_| StoreError::Unavailable)?;
        p.sync_all().map_err(|_| StoreError::Unavailable)
    }

    fn append_locked(&self, entry_jcs: &[u8]) -> Result<AuditReceipt, StoreError> {
        if entry_jcs.len() > MAX_ENTRY_BYTES {
            return Err(StoreError::InvalidInput);
        }
        self.locked(|| {
            use std::io::{Seek as _, SeekFrom};
            // Not opened in append mode: a failed append is rolled back with `set_len`.
            let mut f = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&self.path)
                .map_err(|_| StoreError::Unavailable)?;
            // A hard link made after open is caught before anything is written.
            single_link(&f)?;
            let len = f.metadata().map_err(|_| StoreError::Unavailable)?.len();
            // Always re-read the tail: a cached head could be stale, or the file swapped
            // for another of the same length.
            let tail = read_tail(&mut f, len).map_err(|_| StoreError::Unavailable)?;
            let st = scan_tail(&tail)?;
            let (len, st) = self.reconcile_with_anchor(&mut f, len, st)?;
            let (line, hash) = self.build_line(entry_jcs, &st)?;
            let receipt = AuditReceipt {
                seq: st.next_seq,
                entry_hash: hash,
            };
            let written = (|| -> Result<(), StoreError> {
                f.seek(SeekFrom::Start(len))
                    .map_err(|_| StoreError::Unavailable)?;
                #[cfg(feature = "fault-injection")]
                self.fault.before_write(&mut f, &line)?;
                f.write_all(&line).map_err(|_| StoreError::Unavailable)?;
                #[cfg(feature = "fault-injection")]
                self.fault.before_sync()?;
                f.sync_all().map_err(|_| StoreError::Unavailable)
            })();
            if let Err(e) = written {
                // Nothing was published: take back what was written (best effort).
                let _ = f.set_len(len);
                let _ = f.sync_all();
                return Err(e);
            }
            // Publish under the lock so heads reach the anchor in order.
            if let Some(a) = &self.anchor {
                let published = a.publish(&Head {
                    seq: receipt.seq,
                    entry_hash: receipt.entry_hash.clone(),
                });
                if let Err(e) = published {
                    // E10-RT2: the anchor may or may not hold the head (a stored PUT whose
                    // reply was lost). Err must mean "no entry in the log", so the entry is
                    // always taken out; first it is kept in `<log>.pending`, so that if the
                    // anchor did store it, the next append restores it instead of refusing
                    // forever. R2-1: if the pending copy cannot be saved (something planted
                    // at that name), the entry is still taken out: fail closed.
                    let _ = self.save_pending(&line);
                    let _ = f.set_len(len);
                    let _ = f.sync_all();
                    return Err(e);
                }
            }
            // A pending entry from an earlier failed publish is now superseded.
            let _ = remove_plain_pending(&self.pending_path());
            Ok(receipt)
        })
    }
}

#[cfg(feature = "fault-injection")]
impl FileSink {
    /// The fault switches of this sink (test builds only).
    pub fn fault(&self) -> &fault::Fault {
        &self.fault
    }
}

#[cfg(feature = "fault-injection")]
pub mod fault {
    //! Test-only faults in the append path: a disk that fills up part way through a line,
    //! and an fsync that fails. Both end in the append's normal error path (roll back, Err).
    use dos_core::store::StoreError;
    use std::fs::File;
    use std::io::Write as _;
    use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};

    #[derive(Debug)]
    pub struct Fault {
        /// Bytes the next writes may still put on disk before the device is full; negative
        /// means no limit.
        pub space_left: AtomicI64,
        /// Make every fsync fail.
        pub fail_sync: AtomicBool,
    }

    impl Default for Fault {
        fn default() -> Fault {
            Fault {
                space_left: AtomicI64::new(-1),
                fail_sync: AtomicBool::new(false),
            }
        }
    }

    impl Fault {
        /// Like a full device: writes what fits, then fails (ENOSPC).
        pub(crate) fn before_write(&self, f: &mut File, line: &[u8]) -> Result<(), StoreError> {
            let left = self.space_left.load(Ordering::SeqCst);
            if left < 0 {
                return Ok(());
            }
            let room = usize::try_from(left).unwrap_or(0);
            if line.len() <= room {
                self.space_left
                    .fetch_sub(line.len() as i64, Ordering::SeqCst);
                return Ok(());
            }
            let part = line.get(..room).unwrap_or_default();
            let _ = f.write_all(part);
            self.space_left.store(0, Ordering::SeqCst);
            Err(StoreError::Unavailable)
        }

        pub(crate) fn before_sync(&self) -> Result<(), StoreError> {
            if self.fail_sync.load(Ordering::SeqCst) {
                Err(StoreError::Unavailable)
            } else {
                Ok(())
            }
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

/// Opens `opts` without following a symlink or junction at the final component (Windows:
/// `FILE_FLAG_OPEN_REPARSE_POINT`, so the handle is the link itself and `check_plain`
/// refuses it). On Unix, `create_new` (`O_EXCL`) never follows a link, and an opened
/// handle is checked against `symlink_metadata` by `open_plain_pending`.
fn no_follow(opts: &mut OpenOptions) -> &mut OpenOptions {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    opts
}

/// A plain regular file with exactly one link, not a reparse point. Checked on the handle.
fn check_plain(f: &File) -> Result<(), StoreError> {
    let md = f.metadata().map_err(|_| StoreError::Unavailable)?;
    if !md.is_file() || md.file_type().is_symlink() || is_reparse(&md) {
        return Err(StoreError::Unavailable);
    }
    single_link(f)
}

#[cfg(windows)]
fn is_reparse(md: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt as _;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    md.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn is_reparse(_md: &fs::Metadata) -> bool {
    false
}

/// Opens an existing pending file for reading, refusing anything but a plain file: the
/// name itself must not be a link (`symlink_metadata`), and the opened handle must be a
/// plain single-link file that is the same file as the name.
fn open_plain_pending(path: &Path) -> Result<File, StoreError> {
    let lmd = fs::symlink_metadata(path).map_err(|_| StoreError::Unavailable)?;
    if !lmd.is_file() || lmd.file_type().is_symlink() || is_reparse(&lmd) {
        return Err(StoreError::Unavailable);
    }
    let f = no_follow(OpenOptions::new().read(true))
        .open(path)
        .map_err(|_| StoreError::Unavailable)?;
    check_plain(&f)?;
    let lmd2 = fs::symlink_metadata(path).map_err(|_| StoreError::Unavailable)?;
    if !lmd2.is_file() || lmd2.file_type().is_symlink() || is_reparse(&lmd2) {
        return Err(StoreError::Unavailable);
    }
    let same = same_file::Handle::from_path(path)
        .and_then(|a| {
            f.try_clone()
                .and_then(same_file::Handle::from_file)
                .map(|b| a == b)
        })
        .map_err(|_| StoreError::Unavailable)?;
    if !same {
        return Err(StoreError::Unavailable);
    }
    Ok(f)
}

/// Removes a stale pending file if there is one. `Ok` when the name is free afterwards;
/// `Err` (nothing removed) when it holds anything but a plain single-link regular file.
fn remove_plain_pending(path: &Path) -> Result<(), StoreError> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err(StoreError::Unavailable),
        Ok(_) => {}
    }
    drop(open_plain_pending(path)?);
    fs::remove_file(path).map_err(|_| StoreError::Unavailable)
}

/// Flushes the directory that holds path, so a newly created entry in it survives a crash.
#[cfg(unix)]
fn sync_parent(path: &Path) -> Result<(), StoreError> {
    match path.parent().filter(|d| !d.as_os_str().is_empty()) {
        Some(dir) => File::open(dir)
            .and_then(|d| d.sync_all())
            .map_err(|_| StoreError::Unavailable),
        None => Ok(()),
    }
}

#[cfg(not(unix))]
fn sync_parent(_path: &Path) -> Result<(), StoreError> {
    Ok(())
}

/// Refuses a file with more than one hard link (E-A2). Checked on the open handle.
fn single_link(f: &File) -> Result<(), StoreError> {
    if link_count(f).map_err(|_| StoreError::Unavailable)? == 1 {
        Ok(())
    } else {
        Err(StoreError::Unavailable)
    }
}

#[cfg(unix)]
fn link_count(f: &File) -> std::io::Result<u64> {
    use std::os::unix::fs::MetadataExt as _;
    Ok(f.metadata()?.nlink())
}

#[cfg(windows)]
fn link_count(f: &File) -> std::io::Result<u64> {
    Ok(winapi_util::file::information(f)?.number_of_links())
}

#[cfg(not(any(unix, windows)))]
fn link_count(_f: &File) -> std::io::Result<u64> {
    Err(std::io::Error::other("link count unknown on this platform"))
}
