//! Signed tree heads, selective disclosure and owner-held replicas (`design/audit-wal.md`
//! section 3).
//!
//! - [`LogTree`] (log side) builds the Merkle tree of a verified log and signs tree heads.
//! - [`Disclosure`] is a verifiable subset of entries for a dispute: each disclosed entry comes
//!   with an inclusion proof against a signed tree head. It reveals nothing about the other
//!   entries but opaque hashes (an entry hash covers the log signature, so it cannot be
//!   brute-forced from guessed contents).
//! - [`Replica`] (owner side) keeps the tree heads an owner has seen, each proved consistent
//!   with the one before, plus the entries disclosed to that owner. A later head that does not
//!   extend an earlier one is refused, and two signed heads of the same size with different
//!   roots are [`ForkEvidence`] any third party can check.

use dos_core::canon::{self, Value};
use dos_core::sign::{SigningKey, hex_decode_array, hex_encode};
use dos_core::store::KeyStore;

use crate::claim::{ClaimError, s, sign_claim, verify_claim};
use crate::entry::{GENESIS, field, hash_of, seq_field, seq_value, signing_bytes, str_field};
use crate::merkle::{self, Hash};
use crate::record::{LogEntry, VerifiedLog};

/// Leaf of the Merkle tree for an entry hash (64 lowercase hex).
fn leaf_of(entry_hash: &str) -> Option<Hash> {
    let raw: [u8; 32] = hex_decode_array(entry_hash).ok()?;
    if hex_encode(&raw) != entry_hash {
        return None; // uppercase or otherwise non-canonical hex
    }
    Some(merkle::leaf_hash(&raw))
}

fn hex32(h: &str) -> Option<Hash> {
    let raw: [u8; 32] = hex_decode_array(h).ok()?;
    (hex_encode(&raw) == h).then_some(raw)
}

/// A tree head signed by the log key (domain `audit-claim`, kind `tree-head`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TreeHead {
    pub size: u64,
    /// Merkle root, lowercase hex.
    pub root: String,
    /// `entry_hash` of entry `size - 1` (the chain head the tree ends at); `GENESIS` if empty.
    pub head_hash: String,
    pub log_kid: String,
    pub sig: String,
}

impl TreeHead {
    fn claim(&self) -> Option<[(&'static str, Value); 5]> {
        Some([
            ("kind", s("tree-head")),
            ("size", seq_value(self.size).ok()?),
            ("root", s(&self.root)),
            ("head_hash", s(&self.head_hash)),
            ("log_kid", s(&self.log_kid)),
        ])
    }

    /// Checks the signature with the key `log_kid` resolves to in `keys` at `now`.
    pub fn verify(&self, keys: &dyn KeyStore, now_unix_ms: i64) -> Result<(), ClaimError> {
        let claim = self.claim().ok_or(ClaimError::BadSignature)?;
        if hex32(&self.root).is_none() || hex32(&self.head_hash).is_none() {
            return Err(ClaimError::BadSignature);
        }
        verify_claim(keys, now_unix_ms, &self.log_kid, &claim, &self.sig)
    }

    fn root_hash(&self) -> Option<Hash> {
        hex32(&self.root)
    }

    pub fn to_value(&self) -> Option<Value> {
        let mut m: Vec<(String, Value)> = self
            .claim()?
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v))
            .collect();
        m.push(("sig".to_owned(), s(&self.sig)));
        Some(Value::Object(m))
    }

    pub fn from_value(v: &Value) -> Option<TreeHead> {
        let Value::Object(m) = v else { return None };
        if str_field(m, "kind") != Some("tree-head") || m.len() != 6 {
            return None;
        }
        let size = match field(m, "size") {
            Some(_) => seq_field(&rename(m, "size", "seq"))?,
            None => return None,
        };
        Some(TreeHead {
            size,
            root: str_field(m, "root")?.to_owned(),
            head_hash: str_field(m, "head_hash")?.to_owned(),
            log_kid: str_field(m, "log_kid")?.to_owned(),
            sig: str_field(m, "sig")?.to_owned(),
        })
    }
}

fn rename(m: &[(String, Value)], from: &str, to: &str) -> Vec<(String, Value)> {
    m.iter()
        .filter(|(k, _)| k == from)
        .map(|(_, v)| (to.to_owned(), v.clone()))
        .collect()
}

/// Why a disclosure (or a replica operation) was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DisclosureError {
    /// Not the expected JCS shape.
    Malformed,
    /// The tree head's signature does not verify.
    BadTreeHead(ClaimError),
    /// Entry at this position of `items` is malformed, not canonical, has a wrong hash, a bad
    /// signature, or its `seq` is not the index it claims.
    BadEntry(usize),
    /// The inclusion proof of this item does not verify against the tree head.
    NotIncluded(usize),
    /// The disclosed last entry of the tree is not the tree head's `head_hash`.
    HeadMismatch(usize),
    /// An index outside the tree, or a duplicate index.
    BadIndex(usize),
}

/// One disclosed entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisclosedItem {
    pub index: u64,
    /// The exact log line (JCS, UTF-8), without the newline.
    pub line: String,
    pub proof: Vec<String>,
}

/// A subset of entries of one log, each with its inclusion proof against `tree_head`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Disclosure {
    pub tree_head: TreeHead,
    pub items: Vec<DisclosedItem>,
}

/// The Merkle tree of a verified log (log side).
pub struct LogTree {
    leaves: Vec<Hash>,
    hashes: Vec<String>,
    lines: Vec<Vec<u8>>,
}

impl LogTree {
    /// `None` if an entry hash is not 64 lowercase hex (never the case for a verified
    /// signing-sink log).
    pub fn new(log: &VerifiedLog) -> Option<LogTree> {
        let mut leaves = Vec::with_capacity(log.entries.len());
        for e in &log.entries {
            leaves.push(leaf_of(&e.entry_hash)?);
        }
        Some(LogTree {
            leaves,
            hashes: log.entries.iter().map(|e| e.entry_hash.clone()).collect(),
            lines: log.entries.iter().map(|e| e.line.clone()).collect(),
        })
    }

    pub fn size(&self) -> u64 {
        self.leaves.len() as u64
    }

    fn prefix(&self, size: u64) -> Option<&[Hash]> {
        self.leaves.get(..usize::try_from(size).ok()?)
    }

    /// Signs the head of the first `size` entries with the log key.
    pub fn tree_head(&self, size: u64, log_key: &SigningKey) -> Option<TreeHead> {
        let leaves = self.prefix(size)?;
        let head_hash = match size.checked_sub(1) {
            None => GENESIS.to_owned(),
            Some(i) => self.hashes.get(usize::try_from(i).ok()?)?.clone(),
        };
        let mut th = TreeHead {
            size,
            root: hex_encode(&merkle::root(leaves)),
            head_hash,
            log_kid: log_key.kid().to_hex(),
            sig: String::new(),
        };
        th.sig = sign_claim(log_key, &th.claim()?).ok()?;
        Some(th)
    }

    /// Consistency proof from the tree of `m` entries to the tree of `n` entries.
    pub fn consistency(&self, m: u64, n: u64) -> Option<Vec<String>> {
        let p = merkle::consistency_proof(self.prefix(n)?, usize::try_from(m).ok()?)?;
        Some(p.iter().map(|h| hex_encode(h)).collect())
    }

    /// Discloses `indices` (each `< tree_head.size`) against `tree_head`, which must be a head
    /// of this tree. `None` if it is not, or an index is out of range.
    pub fn disclose(&self, tree_head: &TreeHead, indices: &[u64]) -> Option<Disclosure> {
        let leaves = self.prefix(tree_head.size)?;
        if hex_encode(&merkle::root(leaves)) != tree_head.root {
            return None;
        }
        let mut items = Vec::with_capacity(indices.len());
        for &i in indices {
            let iu = usize::try_from(i).ok()?;
            let proof = merkle::inclusion_proof(leaves, iu)?;
            let line = String::from_utf8(self.lines.get(iu)?.clone()).ok()?;
            items.push(DisclosedItem {
                index: i,
                line,
                proof: proof.iter().map(|h| hex_encode(h)).collect(),
            });
        }
        Some(Disclosure {
            tree_head: tree_head.clone(),
            items,
        })
    }
}

/// Verifies one log line on its own: strict JCS, `seq`, `entry_hash`, and the log signature
/// (domain `audit-head`) by a key `keys` trusts. The chain link (`prev_hash`) is not checked:
/// the neighbours are not disclosed; the Merkle proof places the entry instead.
fn verify_line_alone(line: &[u8], keys: &dyn KeyStore, now_unix_ms: i64) -> Option<LogEntry> {
    use dos_core::sign::{Domain, Kid, Signature, VerifyingKey};
    let Ok(Value::Object(m)) = canon::parse_strict(line) else {
        return None;
    };
    if canon::to_jcs(&Value::Object(m.clone())).ok()?.as_slice() != line {
        return None;
    }
    let seq = seq_field(&m)?;
    str_field(&m, "prev_hash")?;
    let stored = str_field(&m, "entry_hash")?.to_owned();
    if hash_of(&m).ok()? != stored {
        return None;
    }
    let kid_hex = str_field(&m, "kid")?;
    let key = keys.verifying_key(kid_hex, now_unix_ms).ok()??;
    let key = VerifyingKey::from_bytes(&key).ok()?;
    let kid = Kid::from_hex(kid_hex).ok()?;
    let sig = Signature::from_hex(str_field(&m, "sig")?).ok()?;
    key.verify_with_kid(Domain::AuditHead, &signing_bytes(&m).ok()?, &sig, &kid)
        .ok()?;
    Some(LogEntry {
        seq,
        entry_hash: stored,
        line: line.to_vec(),
        members: m,
    })
}

impl Disclosure {
    /// Verifies the tree head and every item; returns the disclosed entries in item order.
    /// `keys` must trust the log key (for the head and the entry signatures).
    pub fn verify(&self, keys: &dyn KeyStore, now_unix_ms: i64) -> Result<Vec<LogEntry>, DisclosureError> {
        self.tree_head
            .verify(keys, now_unix_ms)
            .map_err(DisclosureError::BadTreeHead)?;
        let root = self.tree_head.root_hash().ok_or(DisclosureError::Malformed)?;
        let mut seen = std::collections::HashSet::new();
        let mut out = Vec::with_capacity(self.items.len());
        for (n, it) in self.items.iter().enumerate() {
            if it.index >= self.tree_head.size || !seen.insert(it.index) {
                return Err(DisclosureError::BadIndex(n));
            }
            let e = verify_line_alone(it.line.as_bytes(), keys, now_unix_ms)
                .ok_or(DisclosureError::BadEntry(n))?;
            if e.seq != it.index {
                return Err(DisclosureError::BadEntry(n));
            }
            let leaf = leaf_of(&e.entry_hash).ok_or(DisclosureError::BadEntry(n))?;
            let proof: Option<Vec<Hash>> = it.proof.iter().map(|h| hex32(h)).collect();
            let proof = proof.ok_or(DisclosureError::Malformed)?;
            if !merkle::verify_inclusion(&leaf, it.index, self.tree_head.size, &proof, &root) {
                return Err(DisclosureError::NotIncluded(n));
            }
            if it.index + 1 == self.tree_head.size && e.entry_hash != self.tree_head.head_hash {
                return Err(DisclosureError::HeadMismatch(n));
            }
            out.push(e);
        }
        Ok(out)
    }

    pub fn to_value(&self) -> Option<Value> {
        let mut items = Vec::with_capacity(self.items.len());
        for it in &self.items {
            items.push(Value::Object(vec![
                ("index".to_owned(), seq_value(it.index).ok()?),
                ("line".to_owned(), s(&it.line)),
                (
                    "proof".to_owned(),
                    Value::Array(it.proof.iter().map(|p| s(p)).collect()),
                ),
            ]));
        }
        Some(Value::Object(vec![
            ("v".to_owned(), seq_value(1).ok()?),
            ("tree_head".to_owned(), self.tree_head.to_value()?),
            ("items".to_owned(), Value::Array(items)),
        ]))
    }

    /// JCS bytes of the disclosure, for export.
    pub fn to_jcs(&self) -> Option<Vec<u8>> {
        canon::to_jcs(&self.to_value()?).ok()
    }

    /// Parses exported bytes. Strict: exactly the members `to_value` writes.
    pub fn from_jcs(bytes: &[u8]) -> Result<Disclosure, DisclosureError> {
        let bad = DisclosureError::Malformed;
        let Ok(Value::Object(m)) = canon::parse_strict(bytes) else {
            return Err(bad);
        };
        if m.len() != 3 || seq_field(&rename(&m, "v", "seq")) != Some(1) {
            return Err(bad);
        }
        let th = field(&m, "tree_head").and_then(TreeHead::from_value).ok_or(DisclosureError::Malformed)?;
        let Some(Value::Array(raw)) = field(&m, "items") else {
            return Err(DisclosureError::Malformed);
        };
        let mut items = Vec::with_capacity(raw.len());
        for v in raw {
            let Value::Object(o) = v else {
                return Err(DisclosureError::Malformed);
            };
            if o.len() != 3 {
                return Err(DisclosureError::Malformed);
            }
            let index = seq_field(&rename(o, "index", "seq")).ok_or(DisclosureError::Malformed)?;
            let line = str_field(o, "line").ok_or(DisclosureError::Malformed)?.to_owned();
            let Some(Value::Array(p)) = field(o, "proof") else {
                return Err(DisclosureError::Malformed);
            };
            let proof: Option<Vec<String>> = p
                .iter()
                .map(|x| match x {
                    Value::String(h) => Some(h.clone()),
                    _ => None,
                })
                .collect();
            items.push(DisclosedItem {
                index,
                line,
                proof: proof.ok_or(DisclosureError::Malformed)?,
            });
        }
        Ok(Disclosure {
            tree_head: th,
            items,
        })
    }
}

/// Two heads signed by the same log key that cannot both be honest: same size, different
/// roots. Self-contained proof that the log writer rewrote (forked) its history.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForkEvidence {
    pub a: TreeHead,
    pub b: TreeHead,
}

impl ForkEvidence {
    /// True iff both heads verify under `keys`, carry the same `log_kid` and size, and differ
    /// in root.
    pub fn holds(&self, keys: &dyn KeyStore, now_unix_ms: i64) -> bool {
        self.a.log_kid == self.b.log_kid
            && self.a.size == self.b.size
            && self.a.root != self.b.root
            && self.a.verify(keys, now_unix_ms).is_ok()
            && self.b.verify(keys, now_unix_ms).is_ok()
    }
}

/// Why a replica refused a head or a disclosure. The replica is unchanged after any error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReplicaError {
    BadTreeHead(ClaimError),
    /// Signed by another log key than the replica follows.
    WrongLog,
    /// The new head is smaller than the held one (a rollback), or the consistency proof does
    /// not show the held head is a prefix of the new one.
    Inconsistent,
    /// Same size, different root, both validly signed.
    Fork(Box<ForkEvidence>),
    /// The disclosure is not against the replica's current head, or does not verify.
    Disclosure(DisclosureError),
    StaleDisclosure,
}

/// An owner-held replica: the heads the owner accepted (each with the consistency proof from
/// the previous one) and the entries disclosed to the owner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Replica {
    heads: Vec<(TreeHead, Vec<String>)>,
    kept: Vec<Disclosure>,
}

impl Replica {
    /// Starts a replica at a first signed head.
    pub fn start(head: TreeHead, keys: &dyn KeyStore, now_unix_ms: i64) -> Result<Replica, ReplicaError> {
        head.verify(keys, now_unix_ms)
            .map_err(ReplicaError::BadTreeHead)?;
        Ok(Replica {
            heads: vec![(head, Vec::new())],
            kept: Vec::new(),
        })
    }

    /// The latest accepted head.
    pub fn head(&self) -> Option<&TreeHead> {
        self.heads.last().map(|(h, _)| h)
    }

    /// Accepts `new` if it is signed by the same log key and `proof` shows the held head is a
    /// prefix of it. A same-size head with another root yields [`ReplicaError::Fork`].
    pub fn advance(
        &mut self,
        new: TreeHead,
        proof: &[String],
        keys: &dyn KeyStore,
        now_unix_ms: i64,
    ) -> Result<(), ReplicaError> {
        let old = self.head().ok_or(ReplicaError::Inconsistent)?.clone();
        new.verify(keys, now_unix_ms)
            .map_err(ReplicaError::BadTreeHead)?;
        if new.log_kid != old.log_kid {
            return Err(ReplicaError::WrongLog);
        }
        if new.size == old.size && new.root != old.root {
            return Err(ReplicaError::Fork(Box::new(ForkEvidence { a: old, b: new })));
        }
        if new.size < old.size {
            return Err(ReplicaError::Inconsistent);
        }
        let ok = if old.size == 0 {
            proof.is_empty()
        } else {
            let p: Option<Vec<Hash>> = proof.iter().map(|h| hex32(h)).collect();
            match (p, old.root_hash(), new.root_hash()) {
                (Some(p), Some(a), Some(b)) => merkle::verify_consistency(old.size, new.size, &a, &b, &p),
                _ => false,
            }
        };
        // Same size and root: the head must also agree on head_hash (it is signed data).
        if !ok || (new.size == old.size && new.head_hash != old.head_hash) {
            return Err(ReplicaError::Inconsistent);
        }
        self.heads.push((new, proof.to_vec()));
        Ok(())
    }

    /// Keeps a disclosure made against the replica's current head (verified first).
    pub fn keep(&mut self, d: Disclosure, keys: &dyn KeyStore, now_unix_ms: i64) -> Result<Vec<LogEntry>, ReplicaError> {
        if Some(&d.tree_head) != self.head() {
            return Err(ReplicaError::StaleDisclosure);
        }
        let entries = d.verify(keys, now_unix_ms).map_err(ReplicaError::Disclosure)?;
        self.kept.push(d);
        Ok(entries)
    }

    /// Every kept entry, re-verified against the head it was disclosed under.
    pub fn entries(&self, keys: &dyn KeyStore, now_unix_ms: i64) -> Result<Vec<LogEntry>, ReplicaError> {
        let mut out = Vec::new();
        for d in &self.kept {
            out.extend(d.verify(keys, now_unix_ms).map_err(ReplicaError::Disclosure)?);
        }
        Ok(out)
    }

    /// Re-checks the whole replica: every head signed, each consistent with the one before,
    /// every kept disclosure against one of the heads. Used after loading from storage.
    pub fn check(&self, keys: &dyn KeyStore, now_unix_ms: i64) -> Result<(), ReplicaError> {
        let mut it = self.heads.iter();
        let Some((first, _)) = it.next() else {
            return Err(ReplicaError::Inconsistent);
        };
        let mut r = Replica::start(first.clone(), keys, now_unix_ms)?;
        for (h, p) in it {
            r.advance(h.clone(), p, keys, now_unix_ms)?;
        }
        for d in &self.kept {
            if !self.heads.iter().any(|(h, _)| *h == d.tree_head) {
                return Err(ReplicaError::StaleDisclosure);
            }
            d.verify(keys, now_unix_ms).map_err(ReplicaError::Disclosure)?;
        }
        Ok(())
    }

    /// JCS bytes for storage on the owner's side.
    pub fn to_jcs(&self) -> Option<Vec<u8>> {
        let mut heads = Vec::new();
        for (h, p) in &self.heads {
            heads.push(Value::Object(vec![
                ("head".to_owned(), h.to_value()?),
                ("proof".to_owned(), Value::Array(p.iter().map(|x| s(x)).collect())),
            ]));
        }
        let mut kept = Vec::new();
        for d in &self.kept {
            kept.push(d.to_value()?);
        }
        canon::to_jcs(&Value::Object(vec![
            ("heads".to_owned(), Value::Array(heads)),
            ("kept".to_owned(), Value::Array(kept)),
        ]))
        .ok()
    }

    /// Loads and fully re-checks a stored replica.
    pub fn from_jcs(bytes: &[u8], keys: &dyn KeyStore, now_unix_ms: i64) -> Result<Replica, ReplicaError> {
        let bad = || ReplicaError::Disclosure(DisclosureError::Malformed);
        let Ok(Value::Object(m)) = canon::parse_strict(bytes) else {
            return Err(bad());
        };
        let (Some(Value::Array(hs)), Some(Value::Array(ks))) = (field(&m, "heads"), field(&m, "kept")) else {
            return Err(bad());
        };
        let mut heads = Vec::new();
        for h in hs {
            let Value::Object(o) = h else { return Err(bad()) };
            let head = field(o, "head").and_then(TreeHead::from_value).ok_or_else(bad)?;
            let Some(Value::Array(p)) = field(o, "proof") else {
                return Err(bad());
            };
            let p: Option<Vec<String>> = p
                .iter()
                .map(|x| match x {
                    Value::String(s) => Some(s.clone()),
                    _ => None,
                })
                .collect();
            heads.push((head, p.ok_or_else(bad)?));
        }
        let mut kept = Vec::new();
        for k in ks {
            let b = canon::to_jcs(k).map_err(|_| bad())?;
            kept.push(Disclosure::from_jcs(&b).map_err(ReplicaError::Disclosure)?);
        }
        let r = Replica { heads, kept };
        r.check(keys, now_unix_ms)?;
        Ok(r)
    }
}
