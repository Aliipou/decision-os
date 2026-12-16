//! Right of exit with data portability (J2-19). The export of an owner holds every grant and
//! consent record that names the owner (each still verifiable under its original signer's
//! key and dos-core domain), the owner's audit entries in full, and only the content
//! commitments of everyone else's entries, so the whole chain recomputes to the head while
//! nothing about other people is disclosed. The instance signs the export; an omitted or
//! altered record is then a signed lie. The export takes no operator input.
//!
//! Chain rule of this export format: `entry_hash = SHA-256("dos-export-entry/v1" 0x00 ||
//! seq (u64 big endian) || prev || content)`, `content = SHA-256(JCS({"body","subjects"}))`.

use dos_core::canon::Value;
use dos_core::sign::{
    Domain, Signature as CoreSig, VerifyingKey as CoreKey, hex_decode_array, hex_encode,
};

use crate::GovError;
use crate::json::{self, check_safe, num, obj, s};
use crate::sig::{GovDomain, PublicKey, Signer, sha256};

pub const FORMAT: &str = "dos-export/v1";

/// A record signed under a dos-core domain (capability, consent, ...).
#[derive(Clone, Debug, PartialEq)]
pub struct SignedRecord {
    pub domain: Domain,
    pub body: Value,
    pub signer: PublicKey,
    pub sig: [u8; 64],
}

impl SignedRecord {
    pub fn verify(&self) -> Result<(), GovError> {
        let k = CoreKey::from_bytes(&self.signer.to_bytes()).map_err(|_| GovError::BadKey)?;
        let sig = CoreSig::from_bytes(&self.sig).map_err(|_| GovError::BadSignature)?;
        k.verify(self.domain, &json::jcs(&self.body)?, &sig)
            .map_err(|_| GovError::BadSignature)
    }
    /// The record names `owner` (hex key) as grantor, grantee or consenting person.
    pub fn concerns(&self, owner: &PublicKey) -> bool {
        let Value::Object(f) = &self.body else {
            return false;
        };
        let hex = owner.to_hex();
        f.iter().any(|(k, v)| {
            matches!(k.as_str(), "grantor" | "grantee" | "person")
                && matches!(v, Value::String(x) if *x == hex)
        })
    }
    fn to_value(&self) -> Value {
        obj(vec![
            ("body", self.body.clone()),
            ("domain", s(self.domain.tag())),
            ("sig", s(&hex_encode(&self.sig))),
            ("signer", s(&self.signer.to_hex())),
        ])
    }
    fn from_value(v: &Value) -> Result<SignedRecord, GovError> {
        let o = json::object(v, &["body", "domain", "sig", "signer"], &[], "record")?;
        Ok(SignedRecord {
            domain: Domain::from_tag(o.str("domain", "record.domain")?)
                .map_err(|_| GovError::Malformed("record.domain"))?,
            body: o.req("body", "record")?.clone(),
            signer: PublicKey::from_hex(o.str("signer", "record.signer")?)?,
            sig: hex_decode_array::<64>(o.str("sig", "record.sig")?)
                .map_err(|_| GovError::Malformed("record.sig"))?,
        })
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct AuditEntry {
    pub subjects: Vec<PublicKey>,
    pub body: Value,
}

impl AuditEntry {
    fn content(&self) -> Result<[u8; 32], GovError> {
        let subjects = Value::Array(self.subjects.iter().map(|k| s(&k.to_hex())).collect());
        Ok(sha256(&json::jcs(&obj(vec![
            ("body", self.body.clone()),
            ("subjects", subjects),
        ]))?))
    }
}

pub const GENESIS: [u8; 32] = [0; 32];

pub fn entry_hash(seq: u64, prev: &[u8; 32], content: &[u8; 32]) -> [u8; 32] {
    let mut m = Vec::with_capacity(100);
    m.extend_from_slice(b"dos-export-entry/v1\0");
    m.extend_from_slice(&seq.to_be_bytes());
    m.extend_from_slice(prev);
    m.extend_from_slice(content);
    sha256(&m)
}

/// The instance's state, as far as an export reads it.
#[derive(Clone, Debug, Default)]
pub struct InstanceState {
    pub grants: Vec<SignedRecord>,
    pub consents: Vec<SignedRecord>,
    pub audit: Vec<AuditEntry>,
}

impl InstanceState {
    pub fn head(&self) -> Result<[u8; 32], GovError> {
        let mut prev = GENESIS;
        for (i, e) in self.audit.iter().enumerate() {
            prev = entry_hash(i as u64, &prev, &e.content()?);
        }
        Ok(prev)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum ExportEntry {
    Full(AuditEntry),
    Committed([u8; 32]),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Export {
    pub owner: PublicKey,
    pub constitution: [u8; 32],
    pub instance: PublicKey,
    pub created: i64,
    pub grants: Vec<SignedRecord>,
    pub consents: Vec<SignedRecord>,
    pub audit: Vec<ExportEntry>,
    pub head: [u8; 32],
    pub sig: [u8; 64],
}

fn body_value(e: &Export) -> Result<Value, GovError> {
    let audit = e
        .audit
        .iter()
        .map(|x| match x {
            ExportEntry::Full(a) => obj(vec![
                ("body", a.body.clone()),
                (
                    "subjects",
                    Value::Array(a.subjects.iter().map(|k| s(&k.to_hex())).collect()),
                ),
            ]),
            ExportEntry::Committed(c) => obj(vec![("content", s(&hex_encode(c)))]),
        })
        .collect();
    Ok(obj(vec![
        ("audit", Value::Array(audit)),
        (
            "consents",
            Value::Array(e.consents.iter().map(SignedRecord::to_value).collect()),
        ),
        ("constitution", s(&hex_encode(&e.constitution))),
        ("created", num(check_safe(e.created, "export.created")?)),
        ("format", s(FORMAT)),
        (
            "grants",
            Value::Array(e.grants.iter().map(SignedRecord::to_value).collect()),
        ),
        ("head", s(&hex_encode(&e.head))),
        ("instance", s(&e.instance.to_hex())),
        ("owner", s(&e.owner.to_hex())),
    ]))
}

/// Build and sign the export of `owner`. Nothing but the owner and the state decides what
/// is in it.
pub fn export(
    state: &InstanceState,
    owner: &PublicKey,
    constitution: [u8; 32],
    instance: &Signer,
    now: i64,
) -> Result<Export, GovError> {
    let audit = state
        .audit
        .iter()
        .map(|a| {
            if a.subjects.contains(owner) {
                Ok(ExportEntry::Full(a.clone()))
            } else {
                a.content().map(ExportEntry::Committed)
            }
        })
        .collect::<Result<_, _>>()?;
    let mut e = Export {
        owner: *owner,
        constitution,
        instance: instance.public(),
        created: now,
        grants: state
            .grants
            .iter()
            .filter(|r| r.concerns(owner))
            .cloned()
            .collect(),
        consents: state
            .consents
            .iter()
            .filter(|r| r.concerns(owner))
            .cloned()
            .collect(),
        audit,
        head: state.head()?,
        sig: [0; 64],
    };
    e.sig = instance.sign(GovDomain::Export, &json::jcs(&body_value(&e)?)?);
    Ok(e)
}

impl Export {
    pub fn to_json(&self) -> Result<Vec<u8>, GovError> {
        let mut v = body_value(self)?;
        if let Value::Object(f) = &mut v {
            f.push(("sig".to_owned(), s(&hex_encode(&self.sig))));
        }
        json::jcs(&v)
    }

    pub fn from_json(bytes: &[u8]) -> Result<Export, GovError> {
        let v = json::parse(bytes)?;
        let o = json::object(
            &v,
            &[
                "audit",
                "consents",
                "constitution",
                "created",
                "format",
                "grants",
                "head",
                "instance",
                "owner",
                "sig",
            ],
            &[],
            "export",
        )?;
        if o.str("format", "export.format")? != FORMAT {
            return Err(GovError::WrongFormat);
        }
        let records = |k: &str| -> Result<Vec<SignedRecord>, GovError> {
            o.arr(k, "export.records")?
                .iter()
                .map(SignedRecord::from_value)
                .collect()
        };
        let audit = o
            .arr("audit", "export.audit")?
            .iter()
            .map(|x| {
                if let Ok(c) = json::object(x, &["content"], &[], "export.entry") {
                    return Ok(ExportEntry::Committed(c.hex32("content", "export.entry")?));
                }
                let f = json::object(x, &["body", "subjects"], &[], "export.entry")?;
                Ok(ExportEntry::Full(AuditEntry {
                    body: f.req("body", "export.entry")?.clone(),
                    subjects: f
                        .arr("subjects", "export.entry")?
                        .iter()
                        .map(|k| json::as_str(k, "export.entry").and_then(PublicKey::from_hex))
                        .collect::<Result<_, _>>()?,
                }))
            })
            .collect::<Result<_, GovError>>()?;
        Ok(Export {
            owner: PublicKey::from_hex(o.str("owner", "export.owner")?)?,
            constitution: o.hex32("constitution", "export.constitution")?,
            instance: PublicKey::from_hex(o.str("instance", "export.instance")?)?,
            created: o.i64("created", "export.created")?,
            grants: records("grants")?,
            consents: records("consents")?,
            audit,
            head: o.hex32("head", "export.head")?,
            sig: hex_decode_array::<64>(o.str("sig", "export.sig")?)
                .map_err(|_| GovError::Malformed("export.sig"))?,
        })
    }

    /// Verify an export for import elsewhere: instance signature, same constitution, every
    /// record valid and about the owner, the owner in every full entry, the chain recomputed
    /// to the head and, if the owner holds an anchored head of its own, equal to it.
    pub fn verify(
        &self,
        instance: &PublicKey,
        constitution: &[u8; 32],
        anchored_head: Option<&[u8; 32]>,
    ) -> Result<(), GovError> {
        if self.instance != *instance {
            return Err(GovError::BadKey);
        }
        instance.verify(
            GovDomain::Export,
            &json::jcs(&body_value(self)?)?,
            &self.sig,
        )?;
        if self.constitution != *constitution {
            return Err(GovError::ConstitutionMismatch);
        }
        for r in self.grants.iter().chain(self.consents.iter()) {
            r.verify()?;
            if !r.concerns(&self.owner) {
                return Err(GovError::ExportForeignRecord);
            }
        }
        let mut prev = GENESIS;
        for (i, e) in self.audit.iter().enumerate() {
            let content = match e {
                ExportEntry::Full(a) => {
                    if !a.subjects.contains(&self.owner) {
                        return Err(GovError::ExportForeignRecord);
                    }
                    a.content()?
                }
                ExportEntry::Committed(c) => *c,
            };
            prev = entry_hash(i as u64, &prev, &content);
        }
        if prev != self.head || anchored_head.is_some_and(|h| *h != self.head) {
            return Err(GovError::ExportChainBroken);
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
mod tests {
    use super::*;

    fn core_signed(k: &[u8; 32], domain: Domain, body: Value) -> SignedRecord {
        let sk = dos_core::sign::SigningKey::from_bytes(k);
        let sig = sk.sign(domain, &json::jcs(&body).unwrap()).to_bytes();
        SignedRecord {
            domain,
            body,
            signer: PublicKey::from_bytes(&sk.verifying_key().to_bytes()).unwrap(),
            sig,
        }
    }

    fn setup() -> (InstanceState, PublicKey, PublicKey, Signer) {
        let owner_sk = [1u8; 32];
        let other_sk = [2u8; 32];
        let owner = PublicKey::from_bytes(
            &dos_core::sign::SigningKey::from_bytes(&owner_sk)
                .verifying_key()
                .to_bytes(),
        )
        .unwrap();
        let other = PublicKey::from_bytes(
            &dos_core::sign::SigningKey::from_bytes(&other_sk)
                .verifying_key()
                .to_bytes(),
        )
        .unwrap();
        let g1 = core_signed(
            &owner_sk,
            Domain::Capability,
            obj(vec![("grantor", s(&owner.to_hex())), ("res", s("r1"))]),
        );
        let g2 = core_signed(
            &other_sk,
            Domain::Capability,
            obj(vec![("grantor", s(&other.to_hex())), ("res", s("r2"))]),
        );
        let c1 = core_signed(
            &owner_sk,
            Domain::Consent,
            obj(vec![("action", s("a")), ("person", s(&owner.to_hex()))]),
        );
        let st = InstanceState {
            grants: vec![g1, g2],
            consents: vec![c1],
            audit: vec![
                AuditEntry {
                    subjects: vec![owner],
                    body: s("e0"),
                },
                AuditEntry {
                    subjects: vec![other],
                    body: s("secret of other"),
                },
                AuditEntry {
                    subjects: vec![owner, other],
                    body: s("e2"),
                },
            ],
        };
        (st, owner, other, Signer::from_secret(&[9; 32]))
    }

    #[test]
    fn complete_minimal_and_verifiable() {
        let (st, owner, _, inst) = setup();
        let e = export(&st, &owner, [3; 32], &inst, 50).unwrap();
        assert_eq!(e.grants.len(), 1);
        assert_eq!(e.consents.len(), 1);
        assert!(matches!(e.audit[1], ExportEntry::Committed(_)));
        let wire = e.to_json().unwrap();
        assert!(
            !String::from_utf8(wire.clone())
                .unwrap()
                .contains("secret of other")
        );
        let back = Export::from_json(&wire).unwrap();
        assert_eq!(back, e);
        let head = st.head().unwrap();
        back.verify(&inst.public(), &[3; 32], Some(&head)).unwrap();
        assert_eq!(
            back.verify(&inst.public(), &[4; 32], None),
            Err(GovError::ConstitutionMismatch)
        );
        assert_eq!(
            back.verify(&inst.public(), &[3; 32], Some(&[0; 32])),
            Err(GovError::ExportChainBroken)
        );
    }

    #[test]
    fn tampering_detected() {
        let (st, owner, other, inst) = setup();
        let e = export(&st, &owner, [3; 32], &inst, 50).unwrap();
        let mut dropped = e.clone();
        dropped.audit.remove(1);
        assert_eq!(
            dropped.verify(&inst.public(), &[3; 32], None),
            Err(GovError::BadSignature)
        );
        // re-signed by the instance, an omitted entry still breaks the chain
        dropped.sig = inst.sign(
            GovDomain::Export,
            &json::jcs(&body_value(&dropped).unwrap()).unwrap(),
        );
        assert_eq!(
            dropped.verify(&inst.public(), &[3; 32], None),
            Err(GovError::ExportChainBroken)
        );
        // a foreign record smuggled in and re-signed
        let mut foreign = e.clone();
        foreign.grants.push(st.grants[1].clone());
        foreign.sig = inst.sign(
            GovDomain::Export,
            &json::jcs(&body_value(&foreign).unwrap()).unwrap(),
        );
        assert_eq!(
            foreign.verify(&inst.public(), &[3; 32], None),
            Err(GovError::ExportForeignRecord)
        );
        // a record whose body was edited fails its original signature
        let mut edited = e;
        edited.grants[0].body = obj(vec![("grantor", s(&owner.to_hex())), ("res", s("r9"))]);
        edited.sig = inst.sign(
            GovDomain::Export,
            &json::jcs(&body_value(&edited).unwrap()).unwrap(),
        );
        assert_eq!(
            edited.verify(&inst.public(), &[3; 32], None),
            Err(GovError::BadSignature)
        );
        let _ = other;
    }
}
