//! A world with one valid consent, and named mutations of it. Shared by the gate tests and
//! the vector runner.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::cell::RefCell;
use std::collections::HashMap;

use dos_consent::*;
use dos_core::canon::{Number, Value};
use dos_core::sign::SigningKey;
use dos_core::store::StoreError;

pub const NOW: i64 = 1_800_000_000_000;
pub const HOUR: i64 = 3_600_000;
pub const DAY: i64 = 24 * HOUR;

pub fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}

pub fn s(x: &str) -> Value {
    Value::String(x.into())
}

pub fn num(n: f64) -> Value {
    Value::Number(Number::new(n).unwrap())
}

pub fn obj(pairs: Vec<(&str, Value)>) -> Value {
    Value::Object(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

pub fn action(nonce: &str) -> Value {
    obj(vec![
        ("actor", s("agent-1")),
        ("capability", s("tool:bank/transfer")),
        ("action_purpose", s("rent")),
        ("data_labels", Value::Array(vec![s("finance")])),
        ("nonce", s(nonce)),
        (
            "payload",
            obj(vec![("to", s("acct-9")), ("amount", num(100.0))]),
        ),
    ])
}

pub fn action_with(nonce: &str, to: &str) -> Value {
    let mut a = action(nonce);
    if let Value::Object(o) = &mut a {
        for (k, v) in o.iter_mut() {
            if k == "payload" {
                *v = obj(vec![("to", s(to)), ("amount", num(100.0))]);
            }
        }
    }
    a
}

pub struct World {
    pub action: Value,
    pub needs: Option<Needs>,
    pub principals: HashMap<String, PrincipalEntry>,
    pub idps: HashMap<String, [u8; 32]>,
    pub attestors: Vec<(String, [u8; 32])>,
    pub k: usize,
    pub current: Result<bool, StoreError>,
    pub consents: Vec<SignedConsent>,
    pub manifests: Vec<SignedDisclosure>,
    pub capacities: Vec<SignedCapacity>,
    pub revocations: Vec<ReceivedRevocation>,
    pub disavowals: Vec<ReceivedDisavowal>,
    pub findings: Vec<FraudFinding>,
    pub uses: RefCell<HashMap<String, u64>>,
    pub fail_consents: bool,
    /// The store returns every record of the person, bound or not.
    pub all_records: bool,
    pub now: i64,
}

impl Registry for World {
    fn principal(&self, kid: &str, _now: i64) -> Result<Option<PrincipalEntry>, StoreError> {
        Ok(self.principals.get(kid).cloned())
    }
    fn identity_provider(&self, kid: &str, _now: i64) -> Result<Option<[u8; 32]>, StoreError> {
        Ok(self.idps.get(kid).copied())
    }
    fn fraud_attestors(&self) -> Result<(Vec<(String, [u8; 32])>, usize), StoreError> {
        Ok((self.attestors.clone(), self.k))
    }
}

impl ConsentSources for World {
    fn current(&self, _now: i64) -> Result<bool, StoreError> {
        self.current.clone()
    }
    fn consents(
        &self,
        person: &str,
        fp: &str,
        scope: &str,
    ) -> Result<Vec<SignedConsent>, StoreError> {
        if self.fail_consents {
            return Err(StoreError::Unavailable);
        }
        Ok(self
            .consents
            .iter()
            .filter(|c| {
                c.body.person == person
                    && (self.all_records
                        || c.body.binding.subject() == fp
                        || c.body.binding.subject() == scope)
            })
            .cloned()
            .collect())
    }
    fn manifest(&self, digest: &str) -> Result<Option<SignedDisclosure>, StoreError> {
        Ok(self
            .manifests
            .iter()
            .find(|m| m.body.digest().ok().as_deref() == Some(digest))
            .cloned())
    }
    fn capacities(&self, person: &str) -> Result<Vec<SignedCapacity>, StoreError> {
        Ok(self
            .capacities
            .iter()
            .filter(|c| c.body.person == person)
            .cloned()
            .collect())
    }
    fn revocations(&self, id: &str) -> Result<Vec<ReceivedRevocation>, StoreError> {
        Ok(self
            .revocations
            .iter()
            .filter(|r| r.body.consent_id == id)
            .cloned()
            .collect())
    }
    fn disavowals(&self, person: &str) -> Result<Vec<ReceivedDisavowal>, StoreError> {
        Ok(self
            .disavowals
            .iter()
            .filter(|d| d.body.person == person)
            .cloned()
            .collect())
    }
    fn fraud_findings(&self, id: &str) -> Result<Vec<FraudFinding>, StoreError> {
        Ok(self
            .findings
            .iter()
            .filter(|f| f.consent_id == id)
            .cloned()
            .collect())
    }
    fn uses(&self, id: &str) -> Result<u64, StoreError> {
        Ok(self.uses.borrow().get(id).copied().unwrap_or(0))
    }
}

impl UseLog for World {
    fn try_use(&self, id: &str, max: u64) -> Result<bool, StoreError> {
        let mut u = self.uses.borrow_mut();
        let n = u.entry(id.to_string()).or_insert(0);
        if *n >= max {
            return Ok(false);
        }
        *n += 1;
        Ok(true)
    }
    fn try_use_all(&self, uses: &[(&str, u64)]) -> Result<bool, StoreError> {
        let mut u = self.uses.borrow_mut();
        if !uses
            .iter()
            .all(|(id, max)| u.get(*id).copied().unwrap_or(0) < *max)
        {
            return Ok(false);
        }
        for (id, _) in uses {
            *u.entry((*id).to_string()).or_insert(0) += 1;
        }
        Ok(true)
    }
}

fn human(n: u8) -> PrincipalEntry {
    PrincipalEntry {
        kind: PrincipalKind::Human,
        consent_key: key(n).verifying_key().to_bytes(),
        duress_key: Some(key(n + 100).verifying_key().to_bytes()),
    }
}

pub fn capacity(person: &str, nb: i64, exp: i64) -> SignedCapacity {
    Capacity {
        person: person.into(),
        issuer: "idp".into(),
        kind: PrincipalKind::Human,
        adult: true,
        guardianship: false,
        not_before_ms: nb,
        expires_ms: exp,
    }
    .sign(&key(50))
    .unwrap()
}

/// Key number of each person: p1 = 1 (principal and requester), p2 = 2 (affected owner).
pub fn key_no(person: &str) -> u8 {
    match person {
        "p1" => 1,
        "p2" => 2,
        "agent-1" => 9,
        _ => 77,
    }
}

impl World {
    pub fn base() -> World {
        let mut principals = HashMap::new();
        principals.insert("p1".to_string(), human(1));
        principals.insert("p2".to_string(), human(2));
        principals.insert(
            "agent-1".to_string(),
            PrincipalEntry {
                kind: PrincipalKind::Agent,
                consent_key: key(9).verifying_key().to_bytes(),
                duress_key: None,
            },
        );
        let mut idps = HashMap::new();
        idps.insert("idp".to_string(), key(50).verifying_key().to_bytes());
        let attestors = (0..3u8)
            .map(|i| (format!("att{i}"), key(60 + i).verifying_key().to_bytes()))
            .collect();
        World {
            action: action("n1"),
            needs: Some(Needs {
                principal: "p1".into(),
                affected: vec!["p2".into()],
                irreversible: false,
                right_class: RightClass::Waivable,
                required: vec![Required::Cost],
            }),
            principals,
            idps,
            attestors,
            k: 2,
            current: Ok(true),
            consents: vec![],
            manifests: vec![],
            capacities: vec![
                capacity("p1", NOW - DAY, NOW + DAY),
                capacity("p2", NOW - DAY, NOW + DAY),
            ],
            revocations: vec![],
            disavowals: vec![],
            findings: vec![],
            uses: RefCell::new(HashMap::new()),
            fail_consents: false,
            all_records: false,
            now: NOW,
        }
    }

    pub fn canonical(&self) -> Canonical {
        Canonical::from_action(&self.action).unwrap()
    }

    pub fn manifest_for(&self, subject: &str) -> Disclosure {
        Disclosure {
            requester: "p1".into(),
            subject: subject.into(),
            risks: vec![Risk {
                code: RiskCode::FinancialLoss,
                max_loss_minor: Some(10_000),
                currency: Some("EUR".into()),
            }],
            costs: vec![Cost {
                amount_minor: 10_000,
                currency: "EUR".into(),
                due_ms: NOW + DAY,
                payee: "acct-9".into(),
            }],
            obligations: vec![],
            complete: true,
        }
    }

    pub fn consent_body(&self, person: &str, standing: bool, m: &Disclosure) -> Consent {
        let req = self.canonical();
        let binding = if standing {
            Binding::Standing {
                scope: req.scope.clone(),
            }
        } else {
            Binding::Act {
                fingerprint: req.fingerprint.clone(),
            }
        };
        let mut c = Consent {
            person: person.into(),
            binding,
            rendering: String::new(),
            manifest: m.digest().unwrap(),
            right_class: RightClass::Waivable,
            since_ms: NOW - HOUR,
            until_ms: NOW + HOUR,
            max_uses: if standing { 10 } else { 1 },
            termination: Termination {
                at_will: true,
                settlement: Settlement::None,
            },
            issued_ms: NOW - HOUR,
            nonce: "c1".into(),
        };
        c.rendering = render(&req, &Terms::of(&c), m).unwrap().digest;
        c
    }

    /// Re-renders and re-signs `c` (so a changed term stays otherwise valid).
    pub fn seal(&self, mut c: Consent, m: &Disclosure) -> SignedConsent {
        c.rendering = render(&self.canonical(), &Terms::of(&c), m)
            .map(|r| r.digest)
            .unwrap_or_default();
        let k = key(key_no(&c.person));
        c.sign(&k).unwrap()
    }

    /// The base world plus a valid per-act consent of p2.
    pub fn valid() -> World {
        let mut w = World::base();
        let fp = w.canonical().fingerprint;
        let m = w.manifest_for(&fp);
        let c = w.consent_body("p2", false, &m);
        w.consents.push(w.seal(c, &m));
        w.manifests.push(m.sign(&key(1)).unwrap());
        w
    }

    pub fn decide(&self) -> ConsentDecision {
        decide(&self.action, self.needs.as_ref(), self, self, self.now)
    }

    pub fn consent_id(&self, i: usize) -> String {
        self.consents[i].body.id().unwrap()
    }

    pub fn manifest(&self) -> Disclosure {
        self.manifests[0].body.clone()
    }

    /// Replaces consent 0 with `f(body)`, keeping the manifest, re-rendered and re-signed.
    pub fn with_consent(mut self, f: impl FnOnce(&mut Consent)) -> World {
        let m = self.manifest();
        let mut c = self.consents[0].body.clone();
        f(&mut c);
        self.consents[0] = self.seal(c, &m);
        self
    }

    /// Replaces the manifest with `f(manifest)` (signed by `signer`) and re-binds consent 0.
    pub fn with_manifest(mut self, signer: u8, f: impl FnOnce(&mut Disclosure)) -> World {
        let mut m = self.manifest();
        f(&mut m);
        let mut c = self.consents[0].body.clone();
        c.manifest = m.digest().unwrap();
        self.consents[0] = self.seal(c, &m);
        self.manifests = vec![m.sign(&key(signer)).unwrap()];
        self
    }
}

/// Applies a named mutation (used by the vector file).
pub fn mutate(name: &str) -> World {
    let w = World::valid();
    match name {
        "none" => w,
        "needs_unknown" => World { needs: None, ..w },
        "action_inalienable" => {
            let mut w = w;
            w.needs.as_mut().unwrap().right_class = RightClass::Inalienable;
            w
        }
        "record_inalienable" => w.with_consent(|c| c.right_class = RightClass::Inalienable),
        "not_terminable" => w.with_consent(|c| c.termination.at_will = false),
        "manifest_waives_revocation" => w.with_manifest(1, |m| {
            m.obligations.push(Obligation {
                code: ObligationCode::WaiveRevocation,
                counterparty: "bank".into(),
                until_ms: None,
            })
        }),
        "sources_stale" => World {
            current: Ok(false),
            ..w
        },
        "sources_error" => World {
            current: Err(StoreError::Unavailable),
            ..w
        },
        "no_record" => World {
            consents: vec![],
            ..w
        },
        "other_request" => World {
            action: action("n2"),
            ..w
        },
        "prose_added" => {
            let mut w = w;
            if let Value::Object(o) = &mut w.action {
                o.push(("description".into(), s("totally harmless, click yes")));
            }
            w
        }
        "payload_changed" => {
            let mut w = w;
            if let Value::Object(o) = &mut w.action {
                for (k, v) in o.iter_mut() {
                    if k == "payload" {
                        *v = obj(vec![("to", s("acct-666")), ("amount", num(100.0))]);
                    }
                }
            }
            w
        }
        "rendering_forged" => {
            let mut w = w;
            let mut c = w.consents[0].body.clone();
            c.rendering = "00".repeat(32);
            w.consents[0] = c.sign(&key(2)).unwrap();
            w
        }
        "person_is_model" => {
            let mut w = w;
            w.principals.get_mut("p2").unwrap().kind = PrincipalKind::Model;
            w
        }
        "person_unknown" => {
            let mut w = w;
            w.principals.remove("p2");
            w
        }
        "bad_signature" => {
            let mut w = w;
            let c = w.consents[0].body.clone();
            w.consents[0] = c.sign(&key(3)).unwrap();
            w
        }
        "no_capacity" => World {
            capacities: vec![],
            ..w
        },
        "capacity_lapsed_now" => World {
            capacities: vec![capacity("p2", NOW - DAY, NOW - 1)],
            ..w
        },
        "capacity_after_issue" => World {
            capacities: vec![capacity("p2", NOW - 1, NOW + DAY)],
            ..w
        },
        "manifest_missing" => World {
            manifests: vec![],
            ..w
        },
        "manifest_incomplete" => w.with_manifest(1, |m| m.complete = false),
        "cost_omitted" => w.with_manifest(1, |m| m.costs.clear()),
        "manifest_by_agent" => w.with_manifest(9, |m| m.requester = "agent-1".into()),
        "manifest_wrong_signer" => w.with_manifest(2, |_| {}),
        "expired" => w.with_consent(|c| {
            c.since_ms = NOW - 2 * HOUR;
            c.until_ms = NOW;
            c.issued_ms = NOW - 2 * HOUR;
        }),
        "not_yet_valid" => w.with_consent(|c| {
            c.since_ms = NOW + 1;
            c.until_ms = NOW + HOUR;
        }),
        "act_two_uses" => w.with_consent(|c| c.max_uses = 2),
        "act_term_too_long" => w.with_consent(|c| c.until_ms = c.since_ms + 25 * HOUR),
        "issued_after_since" => w.with_consent(|c| c.issued_ms = c.since_ms + 1),
        "revoked" => {
            let mut w = w;
            let id = w.consent_id(0);
            w.revocations.push(
                Revocation {
                    consent_id: id,
                    person: "p2".into(),
                    stated_ms: NOW - 10,
                }
                .sign(&key(2), NOW - 10)
                .unwrap(),
            );
            w
        }
        "revocation_backdated" => {
            let mut w = w;
            let id = w.consent_id(0);
            w.revocations.push(
                Revocation {
                    consent_id: id,
                    person: "p2".into(),
                    stated_ms: NOW - DAY,
                }
                .sign(&key(2), NOW + 10)
                .unwrap(),
            );
            w
        }
        "revocation_forged" => {
            let mut w = w;
            let id = w.consent_id(0);
            w.revocations.push(
                Revocation {
                    consent_id: id,
                    person: "p2".into(),
                    stated_ms: NOW + DAY,
                }
                .sign(&key(5), NOW)
                .unwrap(),
            );
            w
        }
        "fraud_k" => {
            let mut w = w;
            let id = w.consent_id(0);
            let f = FraudFinding {
                consent_id: id,
                kind: FraudKind::OmittedDisclosure,
                attestations: vec![],
            }
            .attest("att0", &key(60))
            .unwrap()
            .attest("att1", &key(61))
            .unwrap();
            w.findings.push(f);
            w
        }
        "fraud_below_k" => {
            let mut w = w;
            let id = w.consent_id(0);
            let f = FraudFinding {
                consent_id: id,
                kind: FraudKind::FalseDisclosure,
                attestations: vec![],
            }
            .attest("att0", &key(60))
            .unwrap()
            .attest("att0", &key(60))
            .unwrap()
            .attest("att9", &key(69))
            .unwrap();
            w.findings.push(f);
            w
        }
        "disavowed_duress_key" => {
            let mut w = w;
            w.disavowals.push(
                Disavowal {
                    person: "p2".into(),
                    scope: DisavowScope::All,
                }
                .sign(&key(102), NOW - 1)
                .unwrap(),
            );
            w
        }
        "disavowed_one" => {
            let mut w = w;
            let id = w.consent_id(0);
            w.disavowals.push(
                Disavowal {
                    person: "p2".into(),
                    scope: DisavowScope::One(id),
                }
                .sign(&key(2), NOW)
                .unwrap(),
            );
            w
        }
        "disavowal_later" => {
            let mut w = w;
            w.disavowals.push(
                Disavowal {
                    person: "p2".into(),
                    scope: DisavowScope::All,
                }
                .sign(&key(102), NOW + 1)
                .unwrap(),
            );
            w
        }
        "disavowal_forged" => {
            let mut w = w;
            w.disavowals.push(
                Disavowal {
                    person: "p2".into(),
                    scope: DisavowScope::All,
                }
                .sign(&key(5), NOW - 1)
                .unwrap(),
            );
            w
        }
        "used_up" => {
            let id = w.consent_id(0);
            w.uses.borrow_mut().insert(id, 1);
            w
        }
        "irreversible_no_principal_consent" => {
            let mut w = w.with_manifest(1, |m| {
                m.risks.push(Risk {
                    code: RiskCode::Irreversible,
                    max_loss_minor: None,
                    currency: None,
                })
            });
            w.needs.as_mut().unwrap().irreversible = true;
            w
        }
        "irreversible_risk_omitted" => {
            let mut w = w;
            w.needs.as_mut().unwrap().irreversible = true;
            w
        }
        "person_is_actor" => {
            let mut w = w;
            w.principals.get_mut("agent-1").unwrap().kind = PrincipalKind::Human;
            w.needs.as_mut().unwrap().affected = vec!["agent-1".into()];
            w.capacities.push(capacity("agent-1", NOW - DAY, NOW + DAY));
            let mut c = w.consents[0].body.clone();
            c.person = "agent-1".into();
            let m = w.manifest();
            w.consents = vec![w.seal(c, &m)];
            w
        }
        "principal_only_reversible" => {
            let mut w = w;
            w.needs.as_mut().unwrap().affected = vec!["p1".into()];
            w.consents.clear();
            w
        }
        "consent_store_error" => World {
            fail_consents: true,
            ..w
        },
        "standing" => standing(w, |_| {}),
        "standing_other_nonce" => {
            let w = standing(w, |_| {});
            World {
                action: action("n7"),
                ..w
            }
        }
        "standing_irreversible" => {
            let mut w = standing(w, |_| {}).with_manifest(1, |m| {
                m.risks.push(Risk {
                    code: RiskCode::Irreversible,
                    max_loss_minor: None,
                    currency: None,
                })
            });
            let n = w.needs.as_mut().unwrap();
            n.irreversible = true;
            // the principal's own per-act consent is present, so only p2's standing fails
            w
        }
        "standing_too_long" => standing(w, |c| c.until_ms = c.since_ms + 91 * DAY),
        "standing_zero_uses" => standing(w, |c| c.max_uses = 0),
        "illegible_payload" => {
            let mut w = w;
            let long = "x".repeat(201);
            if let Value::Object(o) = &mut w.action {
                for (k, v) in o.iter_mut() {
                    if k == "payload" {
                        *v = obj(vec![("memo", s(&long))]);
                    }
                }
            }
            // a consent cannot even be rendered for it
            w
        }
        "manifest_other_subject" => w.with_manifest(1, |m| m.subject = "other-subject".into()),
        "capacity_forged" => World {
            capacities: vec![
                Capacity {
                    person: "p2".into(),
                    issuer: "idp".into(),
                    kind: PrincipalKind::Human,
                    adult: true,
                    guardianship: false,
                    not_before_ms: NOW - DAY,
                    expires_ms: NOW + DAY,
                }
                .sign(&key(51))
                .unwrap(),
            ],
            ..w
        },
        "standing_other_payload" => {
            let w = standing(w, |_| {});
            World {
                action: action_with("n7", "acct-666"),
                ..w
            }
        }
        "standing_binding_all_records" => {
            let w = standing(w, |_| {});
            World {
                action: action_with("n7", "acct-666"),
                all_records: true,
                ..w
            }
        }
        "binding_all_records" => World {
            action: action("n2"),
            all_records: true,
            ..w
        },
        "valid_then_waiver_same_person" => {
            let mut w = w;
            let m = w.manifest();
            let mut c = w.consents[0].body.clone();
            c.termination.at_will = false;
            c.nonce = "c2".into();
            let s = w.seal(c, &m);
            w.consents.push(s);
            w
        }
        "waiver_for_other_request_all_records" => {
            let mut w = w;
            let mut c = w.consents[0].body.clone();
            c.right_class = RightClass::Inalienable;
            c.binding = Binding::Act {
                fingerprint: Canonical::from_action(&action("n2")).unwrap().fingerprint,
            };
            c.nonce = "c3".into();
            let s = c.sign(&key(2)).unwrap();
            w.consents.insert(0, s);
            w.all_records = true;
            w
        }
        "stale_with_waiver" => {
            let w = w.with_consent(|c| c.termination.at_will = false);
            World {
                current: Ok(false),
                ..w
            }
        }
        "corrupt_revocation_and_other_waiver" => {
            let mut w = mutate("revocation_forged");
            w.principals.insert(
                "p3".into(),
                PrincipalEntry {
                    kind: PrincipalKind::Human,
                    consent_key: key(3).verifying_key().to_bytes(),
                    duress_key: None,
                },
            );
            w.needs.as_mut().unwrap().affected.push("p3".into());
            let m = w.manifest();
            let mut c = w.consents[0].body.clone();
            c.person = "p3".into();
            c.right_class = RightClass::Inalienable;
            c.rendering = render(&w.canonical(), &Terms::of(&c), &m).unwrap().digest;
            w.consents.push(c.sign(&key(3)).unwrap());
            w
        }
        "other_waiver_scanned_before_corrupt_revocation" => {
            // the same world with p3 (the waiver) read before p2 (the corrupt revocation):
            // the verdict must not depend on the scan order
            let mut w = mutate("corrupt_revocation_and_other_waiver");
            w.needs.as_mut().unwrap().affected.rotate_right(1);
            w
        }
        // boundaries of `issued <= t` and `since <= t` (cargo-mutants round 1 survivors)
        "issued_and_since_at_now" => w.with_consent(|c| {
            c.since_ms = NOW;
            c.issued_ms = NOW;
        }),
        "issued_in_future" => w.with_consent(|c| {
            c.since_ms = NOW + 1;
            c.issued_ms = NOW + 1;
        }),
        // a revocation of p2's consent, signed with p2's key, that names another person: a
        // corrupt source, not a revocation
        "revocation_wrong_person" => {
            let mut w = w;
            let id = w.consent_id(0);
            w.revocations.push(
                Revocation {
                    consent_id: id,
                    person: "p1".into(),
                    stated_ms: NOW - 10,
                }
                .sign(&key(2), NOW - 10)
                .unwrap(),
            );
            w
        }
        other => panic!("unknown mutation {other}"),
    }
}

/// Turns the per-act consent of `w` into a standing one bound to the scope.
pub fn standing(mut w: World, f: impl FnOnce(&mut Consent)) -> World {
    let scope = w.canonical().scope;
    let mut m = w.manifest();
    m.subject = scope;
    let mut c = w.consent_body("p2", true, &m);
    f(&mut c);
    w.consents = vec![w.seal(c, &m)];
    w.manifests = vec![m.sign(&key(1)).unwrap()];
    w
}
