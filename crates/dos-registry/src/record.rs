//! Evidence records: the closed list of kinds, their exact wire shape, and signing.
//!
//! A record is `{"body": {...}, "sigs": [{"kid": <hex32>, "sig": <hex128>}, ...]}`. The body
//! is an object with exactly the members its kind lists, plus `t` (the kind tag, always
//! `dos-registry/v1/<kind>`). Every body except the genesis also has `registry` (the
//! registry id, so a record cannot be replayed into another registry) and `version` (the
//! current version of the object, person or entity it changes, so a record cannot be
//! replayed after that state moved on). Each signature is over `JCS(body)` under the
//! `consent` signing domain (a dedicated `title` domain is escalated: ESCALATION E-REG-1).
//!
//! The kind list is CLOSED (J8-11). An administrative decree, an operator assignment, a
//! majority vote or any other tag is not evidence and is refused (`not_evidence`).

use alloc::collections::BTreeSet;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use dos_core::canon::{self, Number, Value};
use dos_core::sign::{Domain, Signature, SigningKey};

use crate::error::Reject;

/// Signing domain of a record body. See the module doc and ESCALATION E-REG-1.
pub const RECORD_DOMAIN: Domain = Domain::Consent;
/// Prefix of every kind tag.
pub const TAG_PREFIX: &str = "dos-registry/v1/";
/// Most signatures on one record.
pub const MAX_SIGS: usize = 64;
/// Most entries in one list member (members, heirs, witnesses, award, attestors).
pub const MAX_LIST: usize = 64;
/// Largest record in bytes.
pub const MAX_RECORD_BYTES: usize = 256 * 1024;
const MAX_SAFE: f64 = 9_007_199_254_740_991.0;

/// Every kind of evidence the registry accepts. Nothing else changes registry state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    /// Entry 0 only: attestor set, threshold, commons patterns, challenge window.
    Genesis,
    /// A living human registers a key: the key signs, plus k-of-n personhood attestors.
    RegisterPerson,
    /// An entity (company, fund, nominee, state body) and its direct members.
    RegisterEntity,
    /// New member list for an entity, signed by the roots of the old and the new members.
    AmendEntity,
    /// Original acquisition (first possession or improvement), with independent witnesses.
    Acquire,
    /// An artifact created by an agent under a capability chain: vests in the chain root.
    CreateArtifact,
    /// Deed, contract, sale or gift: every current root and every recipient root signs.
    Transfer,
    /// A holder's will for one object, registered while the holder is alive.
    Will,
    /// After a holder's attested death, the heirs of a registered will accept.
    Succession,
    /// An evidenced challenge (grounds digest) by an identified living person.
    Challenge,
    /// A challenger withdraws.
    Withdraw,
    /// A party appoints an arbiter for one object (in advance, E38).
    Appoint,
    /// An award by an arbiter every party appointed; only for disputed objects or estates.
    Adjudicate,
    /// Every root of an undisputed holding dedicates the object to the commons (one way).
    DedicateCommons,
    /// Every co-owner authorizes one co-owner to act on a joint object until a time.
    JointMandate,
    /// Any co-owner withdraws a joint mandate.
    RevokeMandate,
    /// k-of-n attestors: a person died. Lapses everything delegated by that person.
    AttestDeath,
    /// k-of-n attestors: a person is incapacitated.
    AttestIncapacity,
    /// The person and k-of-n attestors: capacity restored.
    RestoreCapacity,
}

/// Type of a body member.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ty {
    Str,
    List,
    Int,
    /// Any JSON value (a capability chain).
    Raw,
}

impl Kind {
    pub const ALL: [Kind; 19] = [
        Kind::Genesis,
        Kind::RegisterPerson,
        Kind::RegisterEntity,
        Kind::AmendEntity,
        Kind::Acquire,
        Kind::CreateArtifact,
        Kind::Transfer,
        Kind::Will,
        Kind::Succession,
        Kind::Challenge,
        Kind::Withdraw,
        Kind::Appoint,
        Kind::Adjudicate,
        Kind::DedicateCommons,
        Kind::JointMandate,
        Kind::RevokeMandate,
        Kind::AttestDeath,
        Kind::AttestIncapacity,
        Kind::RestoreCapacity,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Kind::Genesis => "genesis",
            Kind::RegisterPerson => "register_person",
            Kind::RegisterEntity => "register_entity",
            Kind::AmendEntity => "amend_entity",
            Kind::Acquire => "acquire",
            Kind::CreateArtifact => "create_artifact",
            Kind::Transfer => "transfer",
            Kind::Will => "will",
            Kind::Succession => "succession",
            Kind::Challenge => "challenge",
            Kind::Withdraw => "withdraw",
            Kind::Appoint => "appoint",
            Kind::Adjudicate => "adjudicate",
            Kind::DedicateCommons => "dedicate_commons",
            Kind::JointMandate => "joint_mandate",
            Kind::RevokeMandate => "revoke_mandate",
            Kind::AttestDeath => "attest_death",
            Kind::AttestIncapacity => "attest_incapacity",
            Kind::RestoreCapacity => "restore_capacity",
        }
    }

    /// The kind for a full tag, or `None` (refused as `not_evidence`).
    pub fn from_tag(tag: &str) -> Option<Kind> {
        let name = tag.strip_prefix(TAG_PREFIX)?;
        Kind::ALL.into_iter().find(|k| k.name() == name)
    }

    pub fn tag(self) -> String {
        let mut s = String::from(TAG_PREFIX);
        s.push_str(self.name());
        s
    }

    /// Members besides `t`, `registry` and `version`.
    fn schema(self) -> &'static [(&'static str, Ty)] {
        use Ty::*;
        match self {
            Kind::Genesis => &[
                ("registry_id", Str),
                ("attestors", List),
                ("threshold", Int),
                ("commons", List),
                ("challenge_window_ms", Int),
            ],
            Kind::RegisterPerson => &[("person", Str), ("key", Str)],
            Kind::RegisterEntity => &[("entity", Str), ("class", Str), ("members", List)],
            Kind::AmendEntity => &[("entity", Str), ("members", List)],
            Kind::Acquire => &[
                ("object", Str),
                ("claimant", Str),
                ("basis", Str),
                ("evidence", Str),
                ("witnesses", List),
            ],
            Kind::CreateArtifact => &[("artifact", Str), ("agent_key", Str), ("chain", Raw)],
            Kind::Transfer => &[("object", Str), ("to", List), ("kind", Str), ("terms", Str)],
            Kind::Will => &[("object", Str), ("testator", Str), ("heirs", List)],
            Kind::Succession => &[("object", Str), ("deceased", Str)],
            Kind::Challenge => &[("object", Str), ("challenger", Str), ("grounds", Str)],
            Kind::Withdraw => &[("object", Str), ("challenger", Str)],
            Kind::Appoint => &[("object", Str), ("party", Str), ("arbiter", Str)],
            Kind::Adjudicate => &[
                ("object", Str),
                ("arbiter", Str),
                ("award", List),
                ("forum", Str),
                ("decision", Str),
            ],
            Kind::DedicateCommons => &[("object", Str)],
            Kind::JointMandate => &[("object", Str), ("actor", Str), ("expires_at_ms", Int)],
            Kind::RevokeMandate => &[("object", Str), ("actor", Str), ("by", Str)],
            Kind::AttestDeath | Kind::AttestIncapacity | Kind::RestoreCapacity => {
                &[("person", Str)]
            }
        }
    }
}

/// A parsed body: the kind and its members, each with the type its schema says.
#[derive(Clone, Debug, PartialEq)]
pub struct Body {
    kind: Kind,
    registry: String,
    version: u64,
    members: Vec<(String, Value)>,
    jcs: Vec<u8>,
}

fn int_of(v: &Value) -> Option<u64> {
    let Value::Number(n) = v else { return None };
    let f = n.get();
    (f >= 0.0 && f.fract() == 0.0 && f <= MAX_SAFE).then_some(f as u64)
}

fn int_value(i: u64) -> Result<Value, Reject> {
    if i as f64 > MAX_SAFE {
        return Err(Reject::BadShape);
    }
    Number::new(i as f64)
        .map(Value::Number)
        .map_err(|_| Reject::BadShape)
}

fn list_of(v: &Value) -> Option<Vec<String>> {
    let Value::Array(a) = v else { return None };
    if a.len() > MAX_LIST {
        return None;
    }
    let mut out = Vec::new();
    for x in a {
        let Value::String(s) = x else { return None };
        out.push(s.clone());
    }
    Some(out)
}

fn ty_ok(ty: Ty, v: &Value) -> bool {
    match ty {
        Ty::Str => matches!(v, Value::String(_)),
        Ty::List => list_of(v).is_some(),
        Ty::Int => int_of(v).is_some(),
        Ty::Raw => true,
    }
}

impl Body {
    /// Parses a body value: exact member set, types, known tag.
    pub fn from_value(v: &Value) -> Result<Body, Reject> {
        let Value::Object(m) = v else {
            return Err(Reject::BadShape);
        };
        let tag = match m.iter().find(|(k, _)| k == "t") {
            Some((_, Value::String(t))) => t,
            _ => return Err(Reject::BadShape),
        };
        let kind = Kind::from_tag(tag).ok_or(Reject::NotEvidence)?;
        let schema = kind.schema();
        let header = if kind == Kind::Genesis { 1 } else { 3 };
        if m.len() != schema.len() + header {
            return Err(Reject::BadShape);
        }
        let (registry, version) = if kind == Kind::Genesis {
            (String::new(), 0)
        } else {
            let r = match m.iter().find(|(k, _)| k == "registry") {
                Some((_, Value::String(r))) => r.clone(),
                _ => return Err(Reject::BadShape),
            };
            let ver = m
                .iter()
                .find(|(k, _)| k == "version")
                .and_then(|(_, v)| int_of(v))
                .ok_or(Reject::BadShape)?;
            (r, ver)
        };
        let mut members = Vec::new();
        for (name, ty) in schema {
            let val = m
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v)
                .ok_or(Reject::BadShape)?;
            if !ty_ok(*ty, val) {
                return Err(Reject::BadShape);
            }
            members.push(((*name).to_string(), val.clone()));
        }
        let jcs = canon::to_jcs(v).map_err(|_| Reject::BadShape)?;
        Ok(Body {
            kind,
            registry,
            version,
            members,
            jcs,
        })
    }

    pub fn kind(&self) -> Kind {
        self.kind
    }
    pub fn registry(&self) -> &str {
        &self.registry
    }
    pub fn version(&self) -> u64 {
        self.version
    }
    /// The signed bytes.
    pub fn jcs(&self) -> &[u8] {
        &self.jcs
    }

    fn member(&self, name: &str) -> Result<&Value, Reject> {
        self.members
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v)
            .ok_or(Reject::BadShape)
    }
    pub fn str(&self, name: &str) -> Result<&str, Reject> {
        match self.member(name)? {
            Value::String(s) => Ok(s),
            _ => Err(Reject::BadShape),
        }
    }
    pub fn list(&self, name: &str) -> Result<Vec<String>, Reject> {
        list_of(self.member(name)?).ok_or(Reject::BadShape)
    }
    /// A list with no duplicates, as a set.
    pub fn set(&self, name: &str) -> Result<BTreeSet<String>, Reject> {
        let l = self.list(name)?;
        let s: BTreeSet<String> = l.iter().cloned().collect();
        if s.len() != l.len() {
            return Err(Reject::BadValue);
        }
        Ok(s)
    }
    pub fn int(&self, name: &str) -> Result<u64, Reject> {
        int_of(self.member(name)?).ok_or(Reject::BadShape)
    }
    pub fn raw(&self, name: &str) -> Result<&Value, Reject> {
        self.member(name)
    }
}

/// A record: body plus signatures (kid hex, signature).
#[derive(Clone, Debug, PartialEq)]
pub struct Record {
    pub body: Body,
    pub sigs: Vec<(String, Signature)>,
}

impl Record {
    /// Parses strict I-JSON bytes.
    pub fn parse(bytes: &[u8]) -> Result<Record, Reject> {
        if bytes.len() > MAX_RECORD_BYTES {
            return Err(Reject::BadShape);
        }
        let v = canon::parse_strict(bytes).map_err(|_| Reject::BadShape)?;
        Record::from_value(&v)
    }

    pub fn from_value(v: &Value) -> Result<Record, Reject> {
        let Value::Object(m) = v else {
            return Err(Reject::BadShape);
        };
        if m.len() != 2 {
            return Err(Reject::BadShape);
        }
        let body = m
            .iter()
            .find(|(k, _)| k == "body")
            .map(|(_, v)| v)
            .ok_or(Reject::BadShape)?;
        let Some((_, Value::Array(raw))) = m.iter().find(|(k, _)| k == "sigs") else {
            return Err(Reject::BadShape);
        };
        if raw.len() > MAX_SIGS {
            return Err(Reject::BadShape);
        }
        let body = Body::from_value(body)?;
        let mut sigs: Vec<(String, Signature)> = Vec::new();
        for s in raw {
            let Value::Object(sm) = s else {
                return Err(Reject::BadShape);
            };
            if sm.len() != 2 {
                return Err(Reject::BadShape);
            }
            let get = |n: &str| match sm.iter().find(|(k, _)| k == n) {
                Some((_, Value::String(x))) => Ok(x.clone()),
                _ => Err(Reject::BadShape),
            };
            let kid = get("kid")?;
            if !crate::ids::is_person_id(&kid) {
                return Err(Reject::BadShape);
            }
            let sig = Signature::from_hex(&get("sig")?).map_err(|_| Reject::BadSignature)?;
            if sigs.iter().any(|(k, _)| *k == kid) {
                return Err(Reject::DuplicateSigner);
            }
            sigs.push((kid, sig));
        }
        Ok(Record { body, sigs })
    }

    pub fn to_value(&self) -> Result<Value, Reject> {
        let body = canon::parse_strict(self.body.jcs()).map_err(|_| Reject::BadShape)?;
        let sigs = self
            .sigs
            .iter()
            .map(|(k, s)| {
                Value::Object(alloc::vec![
                    ("kid".into(), Value::String(k.clone())),
                    ("sig".into(), Value::String(s.to_hex())),
                ])
            })
            .collect();
        Ok(Value::Object(alloc::vec![
            ("body".into(), body),
            ("sigs".into(), Value::Array(sigs)),
        ]))
    }

    pub fn to_jcs(&self) -> Result<Vec<u8>, Reject> {
        canon::to_jcs(&self.to_value()?).map_err(|_| Reject::BadShape)
    }
}

/// Builds a body value. `fields` are the kind's members; `registry` and `version` are
/// added for every kind but the genesis.
pub fn body_value(
    kind: Kind,
    registry: &str,
    version: u64,
    fields: Vec<(&str, Value)>,
) -> Result<Value, Reject> {
    let mut m: Vec<(String, Value)> = alloc::vec![("t".into(), Value::String(kind.tag()))];
    if kind != Kind::Genesis {
        m.push(("registry".into(), Value::String(registry.into())));
        m.push(("version".into(), int_value(version)?));
    }
    for (k, v) in fields {
        m.push((k.into(), v));
    }
    Ok(Value::Object(m))
}

/// A string member.
pub fn s(x: &str) -> Value {
    Value::String(x.into())
}
/// A list member.
pub fn l<S: AsRef<str>>(xs: &[S]) -> Value {
    Value::Array(
        xs.iter()
            .map(|x| Value::String(x.as_ref().into()))
            .collect(),
    )
}
/// An integer member (0..=2^53-1; larger values become `null`, which every schema refuses).
pub fn n(x: u64) -> Value {
    int_value(x).unwrap_or(Value::Null)
}

/// Signs a body value with every key, in order.
pub fn sign(body: &Value, keys: &[&SigningKey]) -> Result<Record, Reject> {
    let body = Body::from_value(body)?;
    let sigs = keys
        .iter()
        .map(|k| (k.kid().to_hex(), k.sign(RECORD_DOMAIN, body.jcs())))
        .collect();
    Ok(Record { body, sigs })
}
