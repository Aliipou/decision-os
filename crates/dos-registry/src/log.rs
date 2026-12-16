//! The registry log: replicated, hash-chained, anchored (J5-12: the registry is the first
//! attack target, so its loss or corruption must freeze, never hand title to anyone).
//!
//! Entry `n` is the JCS line `{"at_ms", "hash", "prev", "record", "seq"}` with
//! `hash = SHA-256("dos-registry/v1/entry" 0x00 || JCS({at_ms, prev, record, seq}))` and
//! `prev` the previous entry's hash (64 zeros for the genesis). Every append goes to
//! every replica and then its head is published to every anchor (`dos_audit::Anchor`,
//! the same trait and signed head file as the audit log). Load replays the chain up to
//! the highest anchored head and needs `min_intact_replicas` replicas that carry it.
//!
//! Every failure (an anchor that cannot answer, no anchored head, a replica that
//! diverges, too few intact replicas, a genesis that is not the pinned one, a record that
//! no longer applies) is an unverifiable registry, and an unverifiable registry answers
//! DENY to every lookup. A failed append poisons the handle (DENY) until it is reloaded.

use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::PathBuf;
use std::sync::Mutex;

use dos_audit::{Anchor, Head};
use dos_core::canon::{self, Number, Value};
use dos_core::sign::hex_encode;
use dos_core::store::StoreError;
use dos_core::verdict::Verdict;
use sha2::{Digest, Sha256};

use crate::error::Reject;
use crate::lookup::{Access, Reason, TitleDecision};
use crate::record::Record;
use crate::state::{Ctx, Registry};

/// `prev` of the genesis entry.
pub const GENESIS_PREV: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const ENTRY_TAG: &[u8] = b"dos-registry/v1/entry\0";
const MAX_SAFE: f64 = 9_007_199_254_740_991.0;

/// A copy of the log. Replicas should live on different hosts and owners (subject-held
/// copies, J5-12). An error means the replica could not answer.
pub trait Replica: Send + Sync {
    fn read_lines(&self) -> Result<Vec<Vec<u8>>, StoreError>;
    /// Appends one line durably (returns after it is on stable storage).
    fn append_line(&self, line: &[u8]) -> Result<(), StoreError>;
}

/// In-memory replica (tests, and a cache in front of durable replicas).
#[derive(Default)]
pub struct MemReplica {
    lines: Mutex<Vec<Vec<u8>>>,
    fail: Mutex<bool>,
}

impl MemReplica {
    pub fn new() -> MemReplica {
        MemReplica::default()
    }
    /// Makes every later call fail (or succeed again).
    pub fn set_failing(&self, fail: bool) {
        if let Ok(mut f) = self.fail.lock() {
            *f = fail;
        }
    }
    /// Replaces the stored lines (tamper and loss tests).
    pub fn set_lines(&self, lines: Vec<Vec<u8>>) {
        if let Ok(mut l) = self.lines.lock() {
            *l = lines;
        }
    }
    pub fn lines(&self) -> Vec<Vec<u8>> {
        self.lines.lock().map(|l| l.clone()).unwrap_or_default()
    }
    fn failing(&self) -> bool {
        self.fail.lock().map(|f| *f).unwrap_or(true)
    }
}

impl Replica for MemReplica {
    fn read_lines(&self) -> Result<Vec<Vec<u8>>, StoreError> {
        if self.failing() {
            return Err(StoreError::Unavailable);
        }
        self.lines
            .lock()
            .map(|l| l.clone())
            .map_err(|_| StoreError::Unavailable)
    }
    fn append_line(&self, line: &[u8]) -> Result<(), StoreError> {
        if self.failing() {
            return Err(StoreError::Unavailable);
        }
        self.lines
            .lock()
            .map(|mut l| l.push(line.to_vec()))
            .map_err(|_| StoreError::Unavailable)
    }
}

/// One line per entry in a file, appended and synced.
pub struct FileReplica {
    path: PathBuf,
}

impl FileReplica {
    pub fn new(path: impl Into<PathBuf>) -> FileReplica {
        FileReplica { path: path.into() }
    }
}

impl Replica for FileReplica {
    fn read_lines(&self) -> Result<Vec<Vec<u8>>, StoreError> {
        let bytes = match fs::read(&self.path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(_) => return Err(StoreError::Unavailable),
        };
        if bytes.is_empty() {
            return Ok(Vec::new());
        }
        // A torn last line (no newline) is not an entry; it is reported as a divergent
        // replica by the chain check, never silently dropped into the state.
        Ok(bytes
            .split(|b| *b == b'\n')
            .filter(|l| !l.is_empty())
            .map(<[u8]>::to_vec)
            .collect())
    }
    fn append_line(&self, line: &[u8]) -> Result<(), StoreError> {
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|_| StoreError::Unavailable)?;
        f.write_all(line).map_err(|_| StoreError::Unavailable)?;
        f.write_all(b"\n").map_err(|_| StoreError::Unavailable)?;
        f.sync_all().map_err(|_| StoreError::Unavailable)
    }
}

/// Why a registry could not be loaded. Every variant makes the registry unverifiable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoadError {
    NoAnchors,
    AnchorUnavailable,
    /// No anchor has a head: the registry is lost (or was never created). Not "empty".
    NoAnchoredHead,
    /// Two anchors name heads that are not on one chain.
    AnchorConflict,
    InsufficientReplicas,
    GenesisMismatch,
    /// A record in the anchored chain no longer applies (forged or reordered).
    Corrupt(u64),
}

impl LoadError {
    pub fn code(self) -> &'static str {
        match self {
            LoadError::NoAnchors => "no_anchors",
            LoadError::AnchorUnavailable => "anchor_unavailable",
            LoadError::NoAnchoredHead => "no_anchored_head",
            LoadError::AnchorConflict => "anchor_conflict",
            LoadError::InsufficientReplicas => "insufficient_replicas",
            LoadError::GenesisMismatch => "genesis_mismatch",
            LoadError::Corrupt(_) => "corrupt",
        }
    }
}

/// Why an append failed. After `Replica` or `Anchor` the handle is poisoned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubmitError {
    Rejected(Reject),
    Poisoned,
    Replica,
    Anchor,
}

/// What load requires.
#[derive(Clone, Debug)]
pub struct LoadPolicy {
    /// Hash of the genesis entry, pinned out of band.
    pub genesis_hash: String,
    /// At least this many replicas must carry the anchored head (at least 1).
    pub min_intact_replicas: usize,
}

struct Entry {
    seq: u64,
    at_ms: i64,
    hash: String,
    record: Record,
}

fn num(x: f64) -> Result<Value, Reject> {
    Number::new(x)
        .map(Value::Number)
        .map_err(|_| Reject::BadShape)
}

fn entry_hash(seq: u64, at_ms: i64, prev: &str, record: &Value) -> Result<String, Reject> {
    let inner = Value::Object(vec![
        ("at_ms".into(), num(at_ms as f64)?),
        ("prev".into(), Value::String(prev.into())),
        ("record".into(), record.clone()),
        ("seq".into(), num(seq as f64)?),
    ]);
    let jcs = canon::to_jcs(&inner).map_err(|_| Reject::BadShape)?;
    let mut h = Sha256::new();
    h.update(ENTRY_TAG);
    h.update(&jcs);
    Ok(hex_encode(&h.finalize()))
}

/// The log line and hash of entry `seq` (tools, repair, tests).
pub fn entry_line(
    seq: u64,
    at_ms: i64,
    prev: &str,
    record: &Record,
) -> Result<(Vec<u8>, String), Reject> {
    let rv = record.to_value()?;
    let hash = entry_hash(seq, at_ms, prev, &rv)?;
    let line = canon::to_jcs(&Value::Object(vec![
        ("at_ms".into(), num(at_ms as f64)?),
        ("hash".into(), Value::String(hash.clone())),
        ("prev".into(), Value::String(prev.into())),
        ("record".into(), rv),
        ("seq".into(), num(seq as f64)?),
    ]))
    .map_err(|_| Reject::BadShape)?;
    Ok((line, hash))
}

fn int_member(m: &[(String, Value)], k: &str) -> Option<f64> {
    match m.iter().find(|(n, _)| n == k) {
        Some((_, Value::Number(x))) => {
            let f = x.get();
            (f >= 0.0 && f.fract() == 0.0 && f <= MAX_SAFE).then_some(f)
        }
        _ => None,
    }
}

/// Parses and chain-checks the lines of one replica, up to and including `upto` (or all).
fn parse_chain(lines: &[Vec<u8>], upto: Option<u64>) -> Option<Vec<Entry>> {
    let mut out: Vec<Entry> = Vec::new();
    let mut prev = GENESIS_PREV.to_string();
    for (i, line) in lines.iter().enumerate() {
        if upto.is_some_and(|u| i as u64 > u) {
            break;
        }
        let v = canon::parse_strict(line).ok()?;
        let Value::Object(m) = &v else { return None };
        if m.len() != 5 {
            return None;
        }
        let seq = int_member(m, "seq")? as u64;
        let at_ms = int_member(m, "at_ms")? as i64;
        let get = |k: &str| match m.iter().find(|(n, _)| n == k) {
            Some((_, Value::String(s))) => Some(s.clone()),
            _ => None,
        };
        let hash = get("hash")?;
        let p = get("prev")?;
        let rv = m.iter().find(|(n, _)| n == "record").map(|(_, v)| v)?;
        if seq != i as u64 || p != prev {
            return None;
        }
        if entry_hash(seq, at_ms, &p, rv).ok()? != hash {
            return None;
        }
        // A line must be the canonical form of itself (no second encoding of an entry).
        if canon::to_jcs(&v).ok()? != *line {
            return None;
        }
        let record = Record::from_value(rv).ok()?;
        prev = hash.clone();
        out.push(Entry {
            seq,
            at_ms,
            hash,
            record,
        });
    }
    Some(out)
}

/// Loads and verifies the registry. See the module doc for the rules.
pub fn load(
    replicas: &[&dyn Replica],
    anchors: &[&dyn Anchor],
    policy: &LoadPolicy,
) -> Result<(Registry, Head), LoadError> {
    if anchors.is_empty() {
        return Err(LoadError::NoAnchors);
    }
    let mut heads = Vec::new();
    for a in anchors {
        if let Some(h) = a.latest().map_err(|_| LoadError::AnchorUnavailable)? {
            heads.push(h);
        }
    }
    let head = heads
        .iter()
        .max_by_key(|h| h.seq)
        .cloned()
        .ok_or(LoadError::NoAnchoredHead)?;
    let mut chain: Option<Vec<Entry>> = None;
    let mut intact = 0usize;
    for r in replicas {
        let Ok(lines) = r.read_lines() else { continue };
        let Some(entries) = parse_chain(&lines, Some(head.seq)) else {
            continue;
        };
        let carries = entries
            .last()
            .is_some_and(|e| e.seq == head.seq && e.hash == head.entry_hash);
        if carries {
            intact += 1;
            if chain.is_none() {
                chain = Some(entries);
            }
        }
    }
    let need = policy.min_intact_replicas.max(1);
    let chain = match chain {
        Some(c) if intact >= need => c,
        _ => return Err(LoadError::InsufficientReplicas),
    };
    // Every anchored head (also a lagging one) must lie on this chain.
    for h in &heads {
        let on = usize::try_from(h.seq)
            .ok()
            .and_then(|i| chain.get(i))
            .is_some_and(|e| e.hash == h.entry_hash);
        if !on {
            return Err(LoadError::AnchorConflict);
        }
    }
    let mut it = chain.iter();
    let g = it.next().ok_or(LoadError::InsufficientReplicas)?;
    if g.hash != policy.genesis_hash {
        return Err(LoadError::GenesisMismatch);
    }
    let mut reg = Registry::from_genesis(&g.record).map_err(|_| LoadError::Corrupt(0))?;
    for e in it {
        reg.apply(&e.record, e.at_ms, &Ctx::default())
            .map_err(|_| LoadError::Corrupt(e.seq))?;
    }
    Ok((reg, head))
}

/// A registry bound to its replicas and anchors. Lookups through it are DENY whenever
/// the state is not verified (failed load, failed append).
pub struct AnchoredRegistry<'a> {
    state: Result<Registry, LoadError>,
    head: Option<Head>,
    poisoned: bool,
    /// False when some replica is not exactly at the anchored head (a torn or stale tail):
    /// lookups still work, appends are refused until the replica is repaired.
    writable: bool,
    replicas: Vec<&'a dyn Replica>,
    anchors: Vec<&'a dyn Anchor>,
}

impl<'a> AnchoredRegistry<'a> {
    /// Writes the genesis entry. Every replica must be empty and no anchor may have a
    /// head (creating over an existing registry is refused). Returns the genesis hash to
    /// pin in [`LoadPolicy::genesis_hash`].
    pub fn create(
        genesis: &Record,
        replicas: Vec<&'a dyn Replica>,
        anchors: Vec<&'a dyn Anchor>,
        now_ms: i64,
    ) -> Result<(AnchoredRegistry<'a>, String), SubmitError> {
        let reg = Registry::from_genesis(genesis).map_err(SubmitError::Rejected)?;
        if replicas.is_empty() || anchors.is_empty() {
            return Err(SubmitError::Replica);
        }
        for r in &replicas {
            if !r.read_lines().map_err(|_| SubmitError::Replica)?.is_empty() {
                return Err(SubmitError::Replica);
            }
        }
        for a in &anchors {
            if a.latest().map_err(|_| SubmitError::Anchor)?.is_some() {
                return Err(SubmitError::Anchor);
            }
        }
        let (line, hash) =
            entry_line(0, now_ms, GENESIS_PREV, genesis).map_err(SubmitError::Rejected)?;
        let mut me = AnchoredRegistry {
            state: Ok(reg),
            head: None,
            poisoned: false,
            writable: true,
            replicas,
            anchors,
        };
        me.write(
            &line,
            Head {
                seq: 0,
                entry_hash: hash.clone(),
            },
        )?;
        Ok((me, hash))
    }

    /// Loads from replicas and anchors. A failed load still returns a handle: one whose
    /// every lookup is DENY (`registry_unverifiable`).
    pub fn open(
        replicas: Vec<&'a dyn Replica>,
        anchors: Vec<&'a dyn Anchor>,
        policy: &LoadPolicy,
    ) -> AnchoredRegistry<'a> {
        let loaded = load(&replicas, &anchors, policy);
        let (state, head) = match loaded {
            Ok((r, h)) => (Ok(r), Some(h)),
            Err(e) => (Err(e), None),
        };
        let writable = head.as_ref().is_some_and(|h| {
            replicas.iter().all(|r| {
                r.read_lines().is_ok_and(|l| {
                    l.len() as u64 == h.seq.saturating_add(1)
                        && parse_chain(&l, None)
                            .and_then(|c| c.last().map(|e| e.hash == h.entry_hash))
                            .unwrap_or(false)
                })
            })
        });
        AnchoredRegistry {
            state,
            head,
            poisoned: false,
            writable,
            replicas,
            anchors,
        }
    }

    fn write(&mut self, line: &[u8], head: Head) -> Result<(), SubmitError> {
        for r in &self.replicas {
            if r.append_line(line).is_err() {
                self.poisoned = true;
                return Err(SubmitError::Replica);
            }
        }
        for a in &self.anchors {
            if a.publish(&head).is_err() {
                self.poisoned = true;
                return Err(SubmitError::Anchor);
            }
        }
        self.head = Some(head);
        Ok(())
    }

    /// Applies, then appends to every replica, then anchors. The new state is visible
    /// only after all of it succeeded.
    pub fn submit(
        &mut self,
        record: &Record,
        now_ms: i64,
        ctx: &Ctx<'_>,
    ) -> Result<Head, SubmitError> {
        if self.poisoned || !self.writable {
            return Err(SubmitError::Poisoned);
        }
        let (Ok(state), Some(head)) = (&self.state, &self.head) else {
            return Err(SubmitError::Poisoned);
        };
        let mut next = state.clone();
        let seq = next
            .apply(record, now_ms, ctx)
            .map_err(SubmitError::Rejected)?;
        let (line, hash) =
            entry_line(seq, now_ms, &head.entry_hash, record).map_err(SubmitError::Rejected)?;
        let h = Head {
            seq,
            entry_hash: hash,
        };
        self.write(&line, h.clone())?;
        self.state = Ok(next);
        Ok(h)
    }

    /// The verified state, or `None` (unverifiable or poisoned).
    pub fn registry(&self) -> Option<&Registry> {
        match (&self.state, self.poisoned) {
            (Ok(r), false) => Some(r),
            _ => None,
        }
    }

    pub fn load_error(&self) -> Option<LoadError> {
        self.state.as_ref().err().copied()
    }

    pub fn head(&self) -> Option<&Head> {
        self.head.as_ref()
    }

    /// [`Registry::decide`], or DENY `registry_unverifiable`.
    pub fn decide(
        &self,
        object: &str,
        principal: &str,
        access: Access,
        now_ms: i64,
    ) -> TitleDecision {
        match self.registry() {
            Some(r) => r.decide(object, principal, access, now_ms),
            None => TitleDecision::new(Verdict::Deny, Reason::RegistryUnverifiable),
        }
    }

    /// [`Registry::decide_root`], or DENY `registry_unverifiable`.
    pub fn decide_root(
        &self,
        object: &str,
        root: &str,
        access: Access,
        now_ms: i64,
    ) -> TitleDecision {
        match self.registry() {
            Some(r) => r.decide_root(object, root, access, now_ms),
            None => TitleDecision::new(Verdict::Deny, Reason::RegistryUnverifiable),
        }
    }
}
