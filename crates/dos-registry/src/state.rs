//! Registry state and the transition function `apply`.
//!
//! The state is DERIVED: it is exactly the fold of `apply` over the record log, from the
//! genesis. No method sets a title directly; there is no operator, kernel, attestor or
//! majority path that changes a title (J2-01, J8-11). Every title change is one of the
//! closed list of evidence kinds and is signed by the parties whose right it is: the
//! current holders' living human roots (and the recipients' roots, who accept), or an
//! arbiter appointed in advance by every party to a dispute, or the heirs of a will the
//! holder registered while alive.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use dos_authority::cap::{Right, chain_from_value, covers};
use dos_authority::{OwnerKind, TrustAnchor, TrustAnchors, verify_chain_owned};
use dos_core::sign::{Kid, VerifyingKey, hex_decode_array};
use dos_core::store::{RevocationSource, StoreError};

use crate::error::Reject;
use crate::ids::{
    commons_pattern_is_valid, is_digest, is_entity_id, is_party_id, is_person_id, object_is_valid,
};
use crate::record::{Body, Kind, MAX_LIST, RECORD_DOMAIN, Record};

/// Longest entity chain from a holder to a human root.
pub const MAX_LOOK_THROUGH: usize = 8;
const MAX_SAFE: i64 = 9_007_199_254_740_991;

/// Life status of a person. Only `Living` persons sign, own actively or root a chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Living,
    Incapacitated,
    Dead,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Person {
    pub key: [u8; 32],
    pub status: Status,
    pub version: u64,
}

/// `State` entities are recorded so that look-through can refuse them (J8-09, J4-04,
/// J7-02): a chain that reaches a state-class entity has no human root and is rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntityClass {
    Private,
    State,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entity {
    pub class: EntityClass,
    pub members: BTreeSet<String>,
    pub version: u64,
}

/// How the current holding arose.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Basis {
    FirstPossession,
    Improvement,
    Creation,
    Transfer,
    Succession,
    Adjudication,
    /// Every challenge was withdrawn: the prior holding stands again.
    Restored,
}

impl Basis {
    /// Original acquisition by possession or improvement waits out the challenge window
    /// before it is actionable (a registration races nothing, J7-31, J3-02).
    pub fn has_window(self) -> bool {
        matches!(self, Basis::FirstPossession | Basis::Improvement)
    }
}

/// Title state of an object. An object with no entry has no title (DEFER, never a
/// default owner).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Title {
    /// Undisputed. One holder is sole title, two or more are joint.
    Held {
        holders: BTreeSet<String>,
        basis: Basis,
        since_ms: i64,
    },
    /// Challenged or claimed by a rival: frozen against everyone (DEFER) until an
    /// arbiter every party appointed decides, or every claim is withdrawn.
    Disputed {
        prior: BTreeSet<String>,
        claims: BTreeSet<String>,
    },
    /// Commons: never held exclusively, never acquired, never transferred.
    Commons,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectEntry {
    pub title: Title,
    /// Bumped by every title change. Wills, appointments and mandates bind to it.
    pub version: u64,
    /// Bumped by every record about the object: the replay guard (`body.version`).
    pub nonce: u64,
    /// Sequence numbers of the records that shaped this title, oldest first.
    pub provenance: Vec<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Genesis {
    pub registry_id: String,
    /// Attestor kid -> key. Attestors attest personhood, death and incapacity only.
    pub attestors: BTreeMap<String, [u8; 32]>,
    pub threshold: usize,
    pub commons: Vec<String>,
    pub challenge_window_ms: i64,
}

/// Look-through failures (J8-09).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LookErr {
    Unknown,
    Cycle,
    StateClass,
    TooDeep,
}

/// Context for `apply`. `revocations` is the live revocation source at admission; on
/// replay it is `None` (revocation was checked when the record was admitted; replay
/// re-checks signatures and every structural rule).
#[derive(Clone, Copy, Default)]
pub struct Ctx<'a> {
    pub revocations: Option<&'a dyn RevocationSource>,
}

struct NoRevocations;
impl RevocationSource for NoRevocations {
    fn any_revoked(&self, _: &[String], _: i64) -> Result<bool, StoreError> {
        Ok(false)
    }
    fn min_epoch(&self, _: &str) -> Result<u64, StoreError> {
        Ok(0)
    }
}

/// The registry's living persons as capability trust anchors: kind `Human`, domain `*`.
/// A dead or incapacitated person is not an anchor, so every chain they root lapses
/// (J8-09: death or incapacity of the root lapses delegated authority).
pub struct PersonAnchors<'a>(pub &'a Registry);

impl TrustAnchors for PersonAnchors<'_> {
    fn anchor(&self, kid: &str, _now: i64) -> Result<Option<TrustAnchor>, StoreError> {
        Ok(self
            .0
            .persons
            .get(kid)
            .filter(|p| p.status == Status::Living)
            .map(|p| TrustAnchor {
                key: p.key,
                domain: alloc::vec!["*".to_string()],
                kind: OwnerKind::Human,
            }))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Registry {
    pub(crate) genesis: Genesis,
    pub(crate) persons: BTreeMap<String, Person>,
    pub(crate) entities: BTreeMap<String, Entity>,
    pub(crate) objects: BTreeMap<String, ObjectEntry>,
    /// (object, testator) -> (heirs, title version).
    pub(crate) wills: BTreeMap<(String, String), (BTreeSet<String>, u64)>,
    /// (object, party) -> (arbiter, title version).
    pub(crate) appointments: BTreeMap<(String, String), (String, u64)>,
    /// (object, actor) -> (expires_at_ms, title version, the roots that signed).
    pub(crate) mandates: BTreeMap<(String, String), (i64, u64, BTreeSet<String>)>,
    pub(crate) next_seq: u64,
    pub(crate) last_ms: i64,
}

fn key_hex(s: &str) -> Result<[u8; 32], Reject> {
    let k = hex_decode_array::<32>(s).map_err(|_| Reject::BadValue)?;
    VerifyingKey::from_bytes(&k).map_err(|_| Reject::BadValue)?;
    Ok(k)
}

fn kid_of(key: &[u8; 32]) -> Result<String, Reject> {
    Ok(VerifyingKey::from_bytes(key)
        .map_err(|_| Reject::BadValue)?
        .kid()
        .to_hex())
}

impl Registry {
    /// The state after the genesis record (entry 0). The genesis is unsigned: it is
    /// pinned by its hash in the load policy and by the anchors.
    pub fn from_genesis(rec: &Record) -> Result<Registry, Reject> {
        let b = &rec.body;
        if b.kind() != Kind::Genesis {
            return Err(Reject::BadShape);
        }
        if !rec.sigs.is_empty() {
            return Err(Reject::BadShape);
        }
        let registry_id = b.str("registry_id")?.to_string();
        if !object_is_valid(&registry_id) {
            return Err(Reject::BadValue);
        }
        let mut attestors = BTreeMap::new();
        for k in b.set("attestors")? {
            let key = key_hex(&k)?;
            attestors.insert(kid_of(&key)?, key);
        }
        let threshold = usize::try_from(b.int("threshold")?).map_err(|_| Reject::BadValue)?;
        // No single attestor: a death or personhood attestation needs at least two.
        if threshold < 2 || threshold > attestors.len() {
            return Err(Reject::BadValue);
        }
        let commons = b.list("commons")?;
        if !commons.iter().all(|p| commons_pattern_is_valid(p)) {
            return Err(Reject::BadValue);
        }
        let window = i64::try_from(b.int("challenge_window_ms")?).map_err(|_| Reject::BadValue)?;
        Ok(Registry {
            genesis: Genesis {
                registry_id,
                attestors,
                threshold,
                commons,
                challenge_window_ms: window,
            },
            persons: BTreeMap::new(),
            entities: BTreeMap::new(),
            objects: BTreeMap::new(),
            wills: BTreeMap::new(),
            appointments: BTreeMap::new(),
            mandates: BTreeMap::new(),
            next_seq: 1,
            last_ms: 0,
        })
    }

    pub fn genesis(&self) -> &Genesis {
        &self.genesis
    }
    pub fn person(&self, kid: &str) -> Option<&Person> {
        self.persons.get(kid)
    }
    pub fn entity(&self, id: &str) -> Option<&Entity> {
        self.entities.get(id)
    }
    pub fn object(&self, id: &str) -> Option<&ObjectEntry> {
        self.objects.get(id)
    }
    /// Number of entries applied, genesis included (the next sequence number).
    pub fn len(&self) -> u64 {
        self.next_seq
    }
    pub fn is_empty(&self) -> bool {
        false
    }

    /// True if a genesis commons pattern covers the object.
    pub fn genesis_commons(&self, object: &str) -> bool {
        self.genesis.commons.iter().any(|p| covers(p, object))
    }

    /// True if the object is commons (genesis pattern or dedicated).
    pub fn is_commons(&self, object: &str) -> bool {
        self.genesis_commons(object)
            || matches!(
                self.objects.get(object).map(|e| &e.title),
                Some(Title::Commons)
            )
    }

    pub fn is_living(&self, kid: &str) -> bool {
        self.persons
            .get(kid)
            .is_some_and(|p| p.status == Status::Living)
    }

    /// The human roots of a party: itself for a person; for an entity, the persons at the
    /// end of every member chain. Refuses unknown parties, cycles and nominee loops,
    /// state-class entities and chains longer than [`MAX_LOOK_THROUGH`]. Linear in the
    /// size of the entity graph (finished entities are not expanded twice).
    pub fn roots(&self, party: &str) -> Result<BTreeSet<String>, LookErr> {
        let mut out = BTreeSet::new();
        let mut path = Vec::new();
        let mut done = BTreeSet::new();
        self.roots_into(party, &mut path, &mut done, &mut out)?;
        Ok(out)
    }

    fn roots_into(
        &self,
        p: &str,
        path: &mut Vec<String>,
        done: &mut BTreeSet<String>,
        out: &mut BTreeSet<String>,
    ) -> Result<(), LookErr> {
        if is_person_id(p) {
            return if self.persons.contains_key(p) {
                out.insert(p.to_string());
                Ok(())
            } else {
                Err(LookErr::Unknown)
            };
        }
        if path.iter().any(|x| x == p) {
            return Err(LookErr::Cycle);
        }
        if done.contains(p) {
            return Ok(());
        }
        if path.len() >= MAX_LOOK_THROUGH {
            return Err(LookErr::TooDeep);
        }
        let e = self.entities.get(p).ok_or(LookErr::Unknown)?;
        if e.class == EntityClass::State {
            return Err(LookErr::StateClass);
        }
        path.push(p.to_string());
        for m in &e.members {
            self.roots_into(m, path, done, out)?;
        }
        path.pop();
        done.insert(p.to_string());
        Ok(())
    }

    /// Union of the roots of every party in `set`.
    pub fn roots_of(&self, set: &BTreeSet<String>) -> Result<BTreeSet<String>, LookErr> {
        let mut out = BTreeSet::new();
        for p in set {
            out.extend(self.roots(p)?);
        }
        Ok(out)
    }

    fn roots_r(&self, set: &BTreeSet<String>) -> Result<BTreeSet<String>, Reject> {
        self.roots_of(set).map_err(|e| match e {
            LookErr::Unknown => Reject::UnknownParty,
            _ => Reject::LookThrough,
        })
    }

    /// Verifies every signature. Returns the signer kids. `extra` is a key carried in the
    /// body (a registering person's key, an agent key).
    fn signers(&self, rec: &Record, extra: Option<&[u8; 32]>) -> Result<BTreeSet<String>, Reject> {
        let extra = match extra {
            Some(k) => Some((kid_of(k)?, *k)),
            None => None,
        };
        let mut out = BTreeSet::new();
        for (kid, sig) in &rec.sigs {
            let key = match &extra {
                Some((ek, k)) if ek == kid => *k,
                _ => match self.persons.get(kid) {
                    Some(p) => p.key,
                    None => *self
                        .genesis
                        .attestors
                        .get(kid)
                        .ok_or(Reject::UnknownSigner)?,
                },
            };
            let vk = VerifyingKey::from_bytes(&key).map_err(|_| Reject::BadSignature)?;
            let k = Kid::from_hex(kid).map_err(|_| Reject::BadSignature)?;
            vk.verify_with_kid(RECORD_DOMAIN, rec.body.jcs(), sig, &k)
                .map_err(|_| Reject::BadSignature)?;
            out.insert(kid.clone());
        }
        Ok(out)
    }

    /// Every person in `needed` signed and is living.
    fn need_living(
        &self,
        signers: &BTreeSet<String>,
        needed: &BTreeSet<String>,
    ) -> Result<(), Reject> {
        for n in needed {
            if !signers.contains(n) {
                return Err(Reject::MissingSignature);
            }
            if !self.is_living(n) {
                return Err(Reject::SignerNotLiving);
            }
        }
        Ok(())
    }

    fn quorum(&self, signers: &BTreeSet<String>) -> Result<(), Reject> {
        let n = signers
            .iter()
            .filter(|s| self.genesis.attestors.contains_key(*s))
            .count();
        if n >= self.genesis.threshold {
            Ok(())
        } else {
            Err(Reject::AttestorQuorum)
        }
    }

    fn object_nonce(&self, o: &str) -> u64 {
        self.objects.get(o).map_or(0, |e| e.nonce)
    }

    fn check_object(&self, b: &Body) -> Result<String, Reject> {
        let o = b.str("object")?.to_string();
        if !object_is_valid(&o) {
            return Err(Reject::BadValue);
        }
        if b.version() != self.object_nonce(&o) {
            return Err(Reject::StaleVersion);
        }
        Ok(o)
    }

    fn living_person(&self, b: &Body, name: &str) -> Result<String, Reject> {
        let p = b.str(name)?.to_string();
        if !is_person_id(&p) {
            return Err(Reject::BadValue);
        }
        if !self.persons.contains_key(&p) {
            return Err(Reject::UnknownParty);
        }
        if !self.is_living(&p) {
            return Err(Reject::NotLiving);
        }
        Ok(p)
    }

    fn parties(&self, set: &BTreeSet<String>) -> Result<(), Reject> {
        if set.is_empty() || set.len() > MAX_LIST {
            return Err(Reject::BadValue);
        }
        for p in set {
            if !is_party_id(p) {
                return Err(Reject::BadValue);
            }
        }
        Ok(())
    }

    /// The undisputed holding of `o`, or why there is none.
    fn held(&self, o: &str) -> Result<(&BTreeSet<String>, Basis, i64), Reject> {
        if self.genesis_commons(o) {
            return Err(Reject::Commons);
        }
        match self.objects.get(o).map(|e| &e.title) {
            None => Err(Reject::NoTitle),
            Some(Title::Commons) => Err(Reject::Commons),
            Some(Title::Disputed { .. }) => Err(Reject::Disputed),
            Some(Title::Held {
                holders,
                basis,
                since_ms,
            }) => Ok((holders, *basis, *since_ms)),
        }
    }

    fn in_window(&self, basis: Basis, since: i64, now: i64) -> bool {
        basis.has_window() && now < since.saturating_add(self.genesis.challenge_window_ms)
    }

    /// Holding whose every root is living and that is past its challenge window: the
    /// only state from which its holders may dispose of it.
    fn disposable(&self, o: &str, now: i64) -> Result<BTreeSet<String>, Reject> {
        let (holders, basis, since) = self.held(o)?;
        if self.in_window(basis, since, now) {
            return Err(Reject::ChallengeWindow);
        }
        let roots = self.roots_r(holders)?;
        if roots.iter().any(|r| !self.is_living(r)) {
            return Err(Reject::Estate);
        }
        Ok(roots)
    }

    fn set_title(&mut self, o: &str, title: Title, seq: u64) {
        let e = self.objects.entry(o.to_string()).or_insert(ObjectEntry {
            title: Title::Commons,
            version: 0,
            nonce: 0,
            provenance: Vec::new(),
        });
        e.title = title;
        e.version = e.version.saturating_add(1);
        e.nonce = e.nonce.saturating_add(1);
        e.provenance.push(seq);
    }

    fn bump_nonce(&mut self, o: &str) {
        if let Some(e) = self.objects.get_mut(o) {
            e.nonce = e.nonce.saturating_add(1);
        }
    }

    fn title_version(&self, o: &str) -> u64 {
        self.objects.get(o).map_or(0, |e| e.version)
    }

    /// A rival claim on an existing object: the title becomes (or stays) disputed. A
    /// registration never overwrites and never races: a prior claim gives DEFER.
    fn add_claim(&mut self, o: &str, claimant: &str, seq: u64) -> Result<(), Reject> {
        let title = match self.objects.get(o).map(|e| &e.title) {
            None => return Err(Reject::NoTitle),
            Some(Title::Commons) => return Err(Reject::Commons),
            Some(Title::Held { holders, .. }) => {
                if self.roots_r(holders)?.contains(claimant) || holders.contains(claimant) {
                    return Err(Reject::AlreadyClaimed);
                }
                let mut claims = BTreeSet::new();
                claims.insert(claimant.to_string());
                Title::Disputed {
                    prior: holders.clone(),
                    claims,
                }
            }
            Some(Title::Disputed { prior, claims }) => {
                if claims.contains(claimant) || prior.contains(claimant) {
                    return Err(Reject::AlreadyClaimed);
                }
                let mut claims = claims.clone();
                claims.insert(claimant.to_string());
                Title::Disputed {
                    prior: prior.clone(),
                    claims,
                }
            }
        };
        self.set_title(o, title, seq);
        Ok(())
    }

    /// Applies one record at `at_ms`. On `Err` the state is unchanged.
    pub fn apply(&mut self, rec: &Record, at_ms: i64, ctx: &Ctx<'_>) -> Result<u64, Reject> {
        let mut next = self.clone();
        let seq = next.apply_inner(rec, at_ms, ctx)?;
        next.next_seq = seq.saturating_add(1);
        next.last_ms = at_ms;
        *self = next;
        Ok(seq)
    }

    fn apply_inner(&mut self, rec: &Record, now: i64, ctx: &Ctx<'_>) -> Result<u64, Reject> {
        let b = &rec.body;
        let seq = self.next_seq;
        if !(0..=MAX_SAFE).contains(&now) || now < self.last_ms {
            return Err(Reject::TimeWentBack);
        }
        if b.kind() == Kind::Genesis {
            return Err(Reject::GenesisOnlyFirst);
        }
        if b.registry() != self.genesis.registry_id {
            return Err(Reject::WrongRegistry);
        }
        match b.kind() {
            Kind::Genesis => Err(Reject::GenesisOnlyFirst),
            Kind::RegisterPerson => {
                let p = b.str("person")?.to_string();
                let key = key_hex(b.str("key")?)?;
                if !is_person_id(&p) || kid_of(&key)? != p {
                    return Err(Reject::BadValue);
                }
                if b.version() != 0 {
                    return Err(Reject::StaleVersion);
                }
                // Roles stay separate: an attestor key is never also a party.
                if self.persons.contains_key(&p) || self.genesis.attestors.contains_key(&p) {
                    return Err(Reject::AlreadyRegistered);
                }
                let s = self.signers(rec, Some(&key))?;
                if !s.contains(&p) {
                    return Err(Reject::MissingSignature);
                }
                self.quorum(&s)?;
                self.persons.insert(
                    p,
                    Person {
                        key,
                        status: Status::Living,
                        version: 1,
                    },
                );
                Ok(seq)
            }
            Kind::RegisterEntity | Kind::AmendEntity => {
                let id = b.str("entity")?.to_string();
                if !is_entity_id(&id) {
                    return Err(Reject::BadValue);
                }
                let members = b.set("members")?;
                self.parties(&members)?;
                if members.contains(&id) {
                    return Err(Reject::LookThrough);
                }
                let (class, old_roots, version) = if b.kind() == Kind::RegisterEntity {
                    if self.entities.contains_key(&id) || b.version() != 0 {
                        return Err(Reject::AlreadyRegistered);
                    }
                    let class = match b.str("class")? {
                        "private" => EntityClass::Private,
                        "state" => EntityClass::State,
                        _ => return Err(Reject::BadValue),
                    };
                    (class, BTreeSet::new(), 1)
                } else {
                    let e = self.entities.get(&id).ok_or(Reject::UnknownParty)?;
                    if b.version() != e.version {
                        return Err(Reject::StaleVersion);
                    }
                    let old = self.roots_r(&e.members)?;
                    (e.class, old, e.version.saturating_add(1))
                };
                // Install on a copy and resolve: a cycle or nominee loop is refused here
                // (and again by every look-through).
                let mut probe = self.clone();
                probe.entities.insert(
                    id.clone(),
                    Entity {
                        class: EntityClass::Private,
                        members: members.clone(),
                        version,
                    },
                );
                let new_roots = probe.roots_r(&members)?;
                probe.roots(&id).map_err(|_| Reject::LookThrough)?;
                let s = self.signers(rec, None)?;
                let mut needed = old_roots;
                needed.extend(new_roots);
                self.need_living(&s, &needed)?;
                self.entities.insert(
                    id,
                    Entity {
                        class,
                        members,
                        version,
                    },
                );
                Ok(seq)
            }
            Kind::Acquire => {
                let o = self.check_object(b)?;
                if self.is_commons(&o) {
                    return Err(Reject::Commons);
                }
                let c = self.living_person(b, "claimant")?;
                let basis = match b.str("basis")? {
                    "first_possession" => Basis::FirstPossession,
                    "improvement" => Basis::Improvement,
                    _ => return Err(Reject::NotEvidence),
                };
                if !is_digest(b.str("evidence")?) {
                    return Err(Reject::BadValue);
                }
                let witnesses = b.set("witnesses")?;
                if witnesses.is_empty() || witnesses.contains(&c) {
                    return Err(Reject::BadValue);
                }
                let s = self.signers(rec, None)?;
                let mut needed = witnesses;
                needed.insert(c.clone());
                for w in &needed {
                    if !self.persons.contains_key(w) {
                        return Err(Reject::UnknownParty);
                    }
                }
                self.need_living(&s, &needed)?;
                if self.objects.contains_key(&o) {
                    self.add_claim(&o, &c, seq)?;
                } else {
                    let mut holders = BTreeSet::new();
                    holders.insert(c);
                    self.set_title(
                        &o,
                        Title::Held {
                            holders,
                            basis,
                            since_ms: now,
                        },
                        seq,
                    );
                }
                Ok(seq)
            }
            Kind::CreateArtifact => {
                let o = b.str("artifact")?.to_string();
                if !object_is_valid(&o) {
                    return Err(Reject::BadValue);
                }
                if b.version() != self.object_nonce(&o) {
                    return Err(Reject::StaleVersion);
                }
                if self.is_commons(&o) {
                    return Err(Reject::Commons);
                }
                let agent_key = key_hex(b.str("agent_key")?)?;
                let agent = kid_of(&agent_key)?;
                let s = self.signers(rec, Some(&agent_key))?;
                if !s.contains(&agent) {
                    return Err(Reject::MissingSignature);
                }
                let chain = chain_from_value(b.raw("chain")?).map_err(|_| Reject::BadChain)?;
                let revs: &dyn RevocationSource = match ctx.revocations {
                    Some(r) => r,
                    None => &NoRevocations,
                };
                let valid = verify_chain_owned(&chain, &PersonAnchors(self), revs, now).map_err(
                    |e| match e {
                        dos_authority::AuthorityError::StoreUnavailable => Reject::StoreUnavailable,
                        _ => Reject::BadChain,
                    },
                )?;
                let leaf = valid.leaf();
                if leaf.subject() != agent
                    || !leaf.covers(&o)
                    || !leaf.rights().contains(Right::Write)
                {
                    return Err(Reject::ChainScope);
                }
                // The owner is the chain root, the delegating principal: computed, never
                // read from the record. The agent is never an owner (J2-03, J3-10).
                let principal = valid.root_kid().to_hex();
                if !self.is_living(&principal) {
                    return Err(Reject::NotLiving);
                }
                if self.objects.contains_key(&o) {
                    self.add_claim(&o, &principal, seq)?;
                } else {
                    let mut holders = BTreeSet::new();
                    holders.insert(principal);
                    self.set_title(
                        &o,
                        Title::Held {
                            holders,
                            basis: Basis::Creation,
                            since_ms: now,
                        },
                        seq,
                    );
                }
                Ok(seq)
            }
            Kind::Transfer => {
                let o = self.check_object(b)?;
                match b.str("kind")? {
                    "deed" | "contract" | "sale" | "gift" => {}
                    _ => return Err(Reject::NotEvidence),
                }
                if !is_digest(b.str("terms")?) {
                    return Err(Reject::BadValue);
                }
                let to = b.set("to")?;
                self.parties(&to)?;
                let from_roots = self.disposable(&o, now)?;
                let to_roots = self.roots_r(&to)?;
                let s = self.signers(rec, None)?;
                let mut needed = from_roots;
                needed.extend(to_roots);
                self.need_living(&s, &needed)?;
                self.set_title(
                    &o,
                    Title::Held {
                        holders: to,
                        basis: Basis::Transfer,
                        since_ms: now,
                    },
                    seq,
                );
                Ok(seq)
            }
            Kind::Will => {
                let o = self.check_object(b)?;
                let t = self.living_person(b, "testator")?;
                let (holders, _, _) = self.held(&o)?;
                if !holders.contains(&t) {
                    return Err(Reject::NotHolder);
                }
                let heirs = b.set("heirs")?;
                self.parties(&heirs)?;
                if heirs.contains(&t) {
                    return Err(Reject::BadValue);
                }
                self.roots_r(&heirs)?;
                let s = self.signers(rec, None)?;
                let mut needed = BTreeSet::new();
                needed.insert(t.clone());
                self.need_living(&s, &needed)?;
                let v = self.title_version(&o);
                self.wills.insert((o.clone(), t), (heirs, v));
                self.bump_nonce(&o);
                Ok(seq)
            }
            Kind::Succession => {
                let o = self.check_object(b)?;
                let d = b.str("deceased")?.to_string();
                let dead = self
                    .persons
                    .get(&d)
                    .is_some_and(|p| p.status == Status::Dead);
                if !dead {
                    return Err(Reject::NotDead);
                }
                let (holders, _, _) = self.held(&o)?;
                if !holders.contains(&d) {
                    return Err(Reject::NotHolder);
                }
                let (heirs, v) = self
                    .wills
                    .get(&(o.clone(), d.clone()))
                    .cloned()
                    .ok_or(Reject::NoWill)?;
                if v != self.title_version(&o) {
                    return Err(Reject::NoWill);
                }
                let s = self.signers(rec, None)?;
                let needed = self.roots_r(&heirs)?;
                self.need_living(&s, &needed)?;
                let mut next = holders.clone();
                next.remove(&d);
                next.extend(heirs);
                self.set_title(
                    &o,
                    Title::Held {
                        holders: next,
                        basis: Basis::Succession,
                        since_ms: now,
                    },
                    seq,
                );
                Ok(seq)
            }
            Kind::Challenge => {
                let o = self.check_object(b)?;
                if self.is_commons(&o) {
                    return Err(Reject::Commons);
                }
                let c = self.living_person(b, "challenger")?;
                // A vague claim is no claim (J7-05): the grounds must reference evidence.
                if !is_digest(b.str("grounds")?) {
                    return Err(Reject::BadValue);
                }
                let s = self.signers(rec, None)?;
                let mut needed = BTreeSet::new();
                needed.insert(c.clone());
                self.need_living(&s, &needed)?;
                self.add_claim(&o, &c, seq)?;
                Ok(seq)
            }
            Kind::Withdraw => {
                let o = self.check_object(b)?;
                let c = b.str("challenger")?.to_string();
                let Some(Title::Disputed { prior, claims }) =
                    self.objects.get(&o).map(|e| e.title.clone())
                else {
                    return Err(Reject::NotParty);
                };
                if !claims.contains(&c) {
                    return Err(Reject::NotParty);
                }
                let s = self.signers(rec, None)?;
                let mut needed = BTreeSet::new();
                needed.insert(c.clone());
                self.need_living(&s, &needed)?;
                let mut rest = claims;
                rest.remove(&c);
                let title = if rest.is_empty() {
                    Title::Held {
                        holders: prior,
                        basis: Basis::Restored,
                        since_ms: now,
                    }
                } else {
                    Title::Disputed {
                        prior,
                        claims: rest,
                    }
                };
                self.set_title(&o, title, seq);
                Ok(seq)
            }
            Kind::Appoint => {
                let o = self.check_object(b)?;
                if !self.objects.contains_key(&o) {
                    return Err(Reject::NoTitle);
                }
                let p = self.living_person(b, "party")?;
                let a = self.living_person(b, "arbiter")?;
                if a == p {
                    return Err(Reject::BadValue);
                }
                let s = self.signers(rec, None)?;
                let mut needed = BTreeSet::new();
                needed.insert(p.clone());
                self.need_living(&s, &needed)?;
                let v = self.title_version(&o);
                self.appointments.insert((o.clone(), p), (a, v));
                self.bump_nonce(&o);
                Ok(seq)
            }
            Kind::Adjudicate => {
                let o = self.check_object(b)?;
                if self.is_commons(&o) {
                    return Err(Reject::Commons);
                }
                // Only a disputed object or an estate (a dead root) is adjudicable. An
                // undisputed title of living holders is immune (J8-11): no verdict, decree
                // or vote moves it.
                let parties = match self.objects.get(&o).map(|e| &e.title) {
                    Some(Title::Disputed { prior, claims }) => {
                        let mut p = self.roots_r(prior)?;
                        p.extend(claims.iter().cloned());
                        p
                    }
                    Some(Title::Held { holders, .. }) => {
                        let r = self.roots_r(holders)?;
                        if r.iter().all(|x| self.is_living(x)) {
                            return Err(Reject::NotDisputedOrEstate);
                        }
                        r
                    }
                    _ => return Err(Reject::NotDisputedOrEstate),
                };
                let a = self.living_person(b, "arbiter")?;
                if parties.contains(&a) {
                    return Err(Reject::BadValue);
                }
                match b.str("forum")? {
                    "arbitration" | "court" => {}
                    _ => return Err(Reject::NotEvidence),
                }
                if !is_digest(b.str("decision")?) {
                    return Err(Reject::BadValue);
                }
                let v = self.title_version(&o);
                for p in &parties {
                    let ok = self
                        .appointments
                        .get(&(o.clone(), p.clone()))
                        .is_some_and(|(arb, av)| *arb == a && *av == v);
                    if !ok {
                        return Err(Reject::ArbiterNotAppointed);
                    }
                }
                let award = b.set("award")?;
                self.parties(&award)?;
                // The award goes to parties of the dispute only, never to a third party
                // (in particular never to the arbiter, the operator or a state).
                if !award.iter().all(|w| parties.contains(w)) {
                    return Err(Reject::NotParty);
                }
                let s = self.signers(rec, None)?;
                let mut needed = BTreeSet::new();
                needed.insert(a);
                self.need_living(&s, &needed)?;
                self.set_title(
                    &o,
                    Title::Held {
                        holders: award,
                        basis: Basis::Adjudication,
                        since_ms: now,
                    },
                    seq,
                );
                Ok(seq)
            }
            Kind::DedicateCommons => {
                let o = self.check_object(b)?;
                let roots = self.disposable(&o, now)?;
                let s = self.signers(rec, None)?;
                self.need_living(&s, &roots)?;
                self.set_title(&o, Title::Commons, seq);
                Ok(seq)
            }
            Kind::JointMandate => {
                let o = self.check_object(b)?;
                let roots = self.disposable(&o, now)?;
                if roots.len() < 2 {
                    return Err(Reject::NotJoint);
                }
                let actor = b.str("actor")?.to_string();
                if !roots.contains(&actor) {
                    return Err(Reject::NotHolder);
                }
                let exp = i64::try_from(b.int("expires_at_ms")?).map_err(|_| Reject::BadValue)?;
                if exp <= now {
                    return Err(Reject::BadValue);
                }
                let s = self.signers(rec, None)?;
                self.need_living(&s, &roots)?;
                let v = self.title_version(&o);
                self.mandates.insert((o.clone(), actor), (exp, v, roots));
                self.bump_nonce(&o);
                Ok(seq)
            }
            Kind::RevokeMandate => {
                let o = self.check_object(b)?;
                let actor = b.str("actor")?.to_string();
                let by = b.str("by")?.to_string();
                if !self.mandates.contains_key(&(o.clone(), actor.clone())) {
                    return Err(Reject::NoMandate);
                }
                // Any co-owner (any root of the holding) withdraws; it needs nobody else.
                let holders = match self.objects.get(&o).map(|e| &e.title) {
                    Some(Title::Held { holders, .. }) => holders.clone(),
                    _ => return Err(Reject::NoMandate),
                };
                if !self.roots_r(&holders)?.contains(&by) {
                    return Err(Reject::NotHolder);
                }
                let s = self.signers(rec, None)?;
                let mut needed = BTreeSet::new();
                needed.insert(by);
                self.need_living(&s, &needed)?;
                self.mandates.remove(&(o.clone(), actor));
                self.bump_nonce(&o);
                Ok(seq)
            }
            Kind::AttestDeath | Kind::AttestIncapacity | Kind::RestoreCapacity => {
                let p = b.str("person")?.to_string();
                let person = self.persons.get(&p).ok_or(Reject::UnknownParty)?;
                if b.version() != person.version {
                    return Err(Reject::StaleVersion);
                }
                let next = match (b.kind(), person.status) {
                    (Kind::AttestDeath, Status::Living | Status::Incapacitated) => Status::Dead,
                    (Kind::AttestIncapacity, Status::Living) => Status::Incapacitated,
                    (Kind::RestoreCapacity, Status::Incapacitated) => Status::Living,
                    _ => return Err(Reject::BadValue),
                };
                let s = self.signers(rec, None)?;
                self.quorum(&s)?;
                if b.kind() == Kind::RestoreCapacity && !s.contains(&p) {
                    return Err(Reject::MissingSignature);
                }
                if let Some(person) = self.persons.get_mut(&p) {
                    person.status = next;
                    person.version = person.version.saturating_add(1);
                }
                Ok(seq)
            }
        }
    }
}
