//! Consent v2 in the gateway's decision path (`design/consent.md`).
//!
//! [`ConsentEngine`] wraps the policy engine. For a call whose attested requirements say it
//! needs someone's consent, the consent gate (`dos_consent::decide`) must ALLOW too; its
//! verdict is met with the policy's, so it can only lower. The executor's lattice has no
//! DEFER, so a gate DEFER is returned as a refusal whose reason starts with `DEFER(`: it is
//! never an `Ask`, because a dos-ui approval is not a consent record and must not cure a
//! missing one. The asks (who must consent) are in the reason, for the audit log and the
//! escalation route. No mode relaxes this: observe mode of the policy does not apply to it.
//!
//! Requirements come from an attested table ([`RequirementTable`]), never from the request or
//! a model. A call the table does not know is `Unknown`, which is DEFER (fail closed).

use std::sync::{Arc, Mutex};

use dos_consent::{ConsentDecision, ConsentSources, Needs, Registry, UseLog, consume, decide};
use dos_core::canon::{Number, Value as CValue};
use dos_core::verdict::Verdict as Lattice;
use dos_exec::{CallRequest, DecisionEngine, EngineError, StaticVerdict, Verdict};
use serde_json::Value;

/// What a call needs, by attested effect typing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Requirement {
    /// Nobody's consent: a human acting on their own domain (E40, deviation D5).
    NotNeeded,
    Needs(Needs),
    /// Not attested: DEFER.
    Unknown,
}

/// Where requirements come from. Implementations must read an attested source (the signed
/// connector manifest and the ownership registry), never the call's own claims.
pub trait ConsentRequirements: Send + Sync {
    fn requirement(&self, req: &CallRequest) -> Requirement;
}

/// A fixed table: exact `(server, tool)` to a requirement; anything else is `Unknown`.
#[derive(Clone, Debug, Default)]
pub struct RequirementTable {
    entries: Vec<(String, String, Requirement)>,
}

impl RequirementTable {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn with(mut self, server: &str, tool: &str, r: Requirement) -> Self {
        self.entries.push((server.to_owned(), tool.to_owned(), r));
        self
    }
}

impl ConsentRequirements for RequirementTable {
    fn requirement(&self, req: &CallRequest) -> Requirement {
        self.entries
            .iter()
            .find(|(s, t, _)| *s == req.server && *t == req.tool)
            .map_or(Requirement::Unknown, |(_, _, r)| r.clone())
    }
}

/// The consent service's registry, stores and use log, shared by every call.
pub trait ConsentBackend: Registry + ConsentSources + UseLog + Send + Sync {}
impl<T: Registry + ConsentSources + UseLog + Send + Sync> ConsentBackend for T {}

/// serde_json to the canonical value, refusing integers JSON cannot carry exactly (a
/// rounded amount must never be what a person sees or signs).
pub fn to_canon(v: &Value) -> Option<CValue> {
    Some(match v {
        Value::Null => CValue::Null,
        Value::Bool(b) => CValue::Bool(*b),
        Value::Number(n) => {
            let exact = n
                .as_i64()
                .map(|i| i.unsigned_abs() <= 1u64 << 53)
                .or_else(|| n.as_u64().map(|u| u <= 1u64 << 53))
                .unwrap_or(true);
            if !exact {
                return None;
            }
            CValue::Number(Number::new(n.as_f64()?).ok()?)
        }
        Value::String(s) => CValue::String(s.clone()),
        Value::Array(a) => CValue::Array(a.iter().map(to_canon).collect::<Option<_>>()?),
        Value::Object(m) => CValue::Object(
            m.iter()
                .map(|(k, x)| Some((k.clone(), to_canon(x)?)))
                .collect::<Option<_>>()?,
        ),
    })
}

/// The canonical request of a gateway call: the agent (client) acting, capability
/// `tool:<server>/<tool>`, payload = the arguments that will be forwarded. The consent
/// service renders consent screens from exactly this value.
pub fn canonical_action(client: &str, req: &CallRequest) -> Option<CValue> {
    let payload = to_canon(&Value::Object(req.arguments.clone()))?;
    Some(CValue::Object(vec![
        ("actor".into(), CValue::String(client.to_owned())),
        (
            "capability".into(),
            CValue::String(format!("tool:{}/{}", req.server, req.tool)),
        ),
        ("payload".into(), payload),
    ]))
}

/// The policy engine with the consent gate in its decision path.
pub struct ConsentEngine {
    inner: Arc<dyn DecisionEngine>,
    requirements: Arc<dyn ConsentRequirements>,
    backend: Arc<dyn ConsentBackend>,
    client: String,
    clock: Arc<dyn Fn() -> i64 + Send + Sync>,
    /// Serializes decide-and-consume, so two calls cannot both spend the last use.
    lock: Mutex<()>,
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

impl ConsentEngine {
    pub fn new(
        inner: Arc<dyn DecisionEngine>,
        requirements: Arc<dyn ConsentRequirements>,
        backend: Arc<dyn ConsentBackend>,
        client: impl Into<String>,
    ) -> Self {
        ConsentEngine {
            inner,
            requirements,
            backend,
            client: client.into(),
            clock: Arc::new(now_ms),
            lock: Mutex::new(()),
        }
    }

    /// Replaces the clock (tests).
    pub fn with_clock(mut self, clock: Arc<dyn Fn() -> i64 + Send + Sync>) -> Self {
        self.clock = clock;
        self
    }

    /// The consent gate alone, for a call.
    pub fn gate(&self, req: &CallRequest) -> Option<ConsentDecision> {
        let needs = match self.requirements.requirement(req) {
            Requirement::NotNeeded => return None,
            Requirement::Needs(n) => Some(n),
            Requirement::Unknown => None,
        };
        let Some(action) = canonical_action(&self.client, req) else {
            return Some(ConsentDecision {
                verdict: Lattice::Deny,
                reason: Some(dos_consent::Refusal::MalformedRequest),
                detail: None,
                asks: Vec::new(),
                relied_on: Vec::new(),
            });
        };
        let b = &*self.backend;
        Some(decide(&action, needs.as_ref(), b, b, (self.clock)()))
    }
}

fn refusal(d: &ConsentDecision) -> Verdict {
    let mut reason = d.reason_text();
    if !d.asks.is_empty() {
        reason.push_str("; consent needed from: ");
        reason.push_str(&d.asks.join(", "));
    }
    reason.push_str(" (an approval is not a consent)");
    Verdict::Deny { reason }
}

impl DecisionEngine for ConsentEngine {
    fn decide(&self, req: &CallRequest, approval: Option<&str>) -> Result<Verdict, EngineError> {
        let v = self.inner.decide(req, approval)?;
        if matches!(v, Verdict::Deny { .. }) {
            return Ok(v);
        }
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let Some(d) = self.gate(req) else {
            return Ok(v);
        };
        if d.verdict != Lattice::Allow {
            return Ok(refusal(&d));
        }
        Ok(match v {
            Verdict::Allow { reason } => {
                if consume(&*self.backend, &d) {
                    Verdict::Allow {
                        reason: format!("{reason}; consent valid"),
                    }
                } else {
                    Verdict::Deny {
                        reason:
                            "DEFER(consent_missing): uses_exhausted (consent used concurrently)"
                                .into(),
                    }
                }
            }
            // The policy still wants a human approval; the consent is spent only when the
            // call is finally allowed.
            other => other,
        })
    }

    fn static_decision(
        &self,
        server: &str,
        tool: &str,
        hints: &[String],
    ) -> Result<StaticVerdict, EngineError> {
        self.inner.static_decision(server, tool, hints)
    }

    fn hide_denied_tools(&self) -> bool {
        self.inner.hide_denied_tools()
    }
}

/// An in-process consent backend: the registry and every store behind one mutex. The use log
/// is atomic under that mutex. For a single gateway process and for tests; a shared consent
/// service implements the same traits over its durable store.
#[derive(Default)]
pub struct MemoryConsent {
    pub state: Mutex<MemoryState>,
}

#[derive(Default, Clone)]
pub struct MemoryState {
    pub principals: Vec<(String, dos_consent::PrincipalEntry)>,
    pub idps: Vec<(String, [u8; 32])>,
    pub attestors: Vec<(String, [u8; 32])>,
    pub threshold: usize,
    /// `false` makes every decision DEFER(consent_sources_stale).
    pub current: bool,
    pub consents: Vec<dos_consent::SignedConsent>,
    pub manifests: Vec<dos_consent::SignedDisclosure>,
    pub capacities: Vec<dos_consent::SignedCapacity>,
    pub revocations: Vec<dos_consent::ReceivedRevocation>,
    pub disavowals: Vec<dos_consent::ReceivedDisavowal>,
    pub findings: Vec<dos_consent::FraudFinding>,
    pub uses: Vec<(String, u64)>,
}

use dos_core::store::StoreError;

impl MemoryConsent {
    pub fn new(state: MemoryState) -> Self {
        MemoryConsent {
            state: Mutex::new(state),
        }
    }
    fn with<T>(&self, f: impl FnOnce(&mut MemoryState) -> T) -> T {
        f(&mut self.state.lock().unwrap_or_else(|e| e.into_inner()))
    }
}

impl Registry for MemoryConsent {
    fn principal(
        &self,
        kid: &str,
        _now: i64,
    ) -> Result<Option<dos_consent::PrincipalEntry>, StoreError> {
        Ok(self.with(|s| {
            s.principals
                .iter()
                .find(|(k, _)| k == kid)
                .map(|(_, e)| e.clone())
        }))
    }
    fn identity_provider(&self, kid: &str, _now: i64) -> Result<Option<[u8; 32]>, StoreError> {
        Ok(self.with(|s| s.idps.iter().find(|(k, _)| k == kid).map(|(_, v)| *v)))
    }
    fn fraud_attestors(&self) -> Result<dos_consent::gate::Attestors, StoreError> {
        Ok(self.with(|s| (s.attestors.clone(), s.threshold)))
    }
}

impl ConsentSources for MemoryConsent {
    fn current(&self, _now: i64) -> Result<bool, StoreError> {
        Ok(self.with(|s| s.current))
    }
    fn consents(
        &self,
        person: &str,
        fp: &str,
        scope: &str,
    ) -> Result<Vec<dos_consent::SignedConsent>, StoreError> {
        Ok(self.with(|s| {
            s.consents
                .iter()
                .filter(|c| {
                    c.body.person == person
                        && (c.body.binding.subject() == fp || c.body.binding.subject() == scope)
                })
                .cloned()
                .collect()
        }))
    }
    fn manifest(&self, digest: &str) -> Result<Option<dos_consent::SignedDisclosure>, StoreError> {
        Ok(self.with(|s| {
            s.manifests
                .iter()
                .find(|m| m.body.digest().ok().as_deref() == Some(digest))
                .cloned()
        }))
    }
    fn capacities(&self, person: &str) -> Result<Vec<dos_consent::SignedCapacity>, StoreError> {
        Ok(self.with(|s| {
            s.capacities
                .iter()
                .filter(|c| c.body.person == person)
                .cloned()
                .collect()
        }))
    }
    fn revocations(&self, id: &str) -> Result<Vec<dos_consent::ReceivedRevocation>, StoreError> {
        Ok(self.with(|s| {
            s.revocations
                .iter()
                .filter(|r| r.body.consent_id == id)
                .cloned()
                .collect()
        }))
    }
    fn disavowals(&self, person: &str) -> Result<Vec<dos_consent::ReceivedDisavowal>, StoreError> {
        Ok(self.with(|s| {
            s.disavowals
                .iter()
                .filter(|d| d.body.person == person)
                .cloned()
                .collect()
        }))
    }
    fn fraud_findings(&self, id: &str) -> Result<Vec<dos_consent::FraudFinding>, StoreError> {
        Ok(self.with(|s| {
            s.findings
                .iter()
                .filter(|f| f.consent_id == id)
                .cloned()
                .collect()
        }))
    }
    fn uses(&self, id: &str) -> Result<u64, StoreError> {
        Ok(self.with(|s| s.uses.iter().find(|(k, _)| k == id).map_or(0, |(_, n)| *n)))
    }
}

impl UseLog for MemoryConsent {
    fn try_use(&self, id: &str, max: u64) -> Result<bool, StoreError> {
        Ok(self.with(|s| {
            let n = s.uses.iter().position(|(k, _)| k == id);
            let i = match n {
                Some(i) => i,
                None => {
                    s.uses.push((id.to_owned(), 0));
                    s.uses.len() - 1
                }
            };
            match s.uses.get_mut(i) {
                Some((_, c)) if *c < max => {
                    *c += 1;
                    true
                }
                _ => false,
            }
        }))
    }
}
