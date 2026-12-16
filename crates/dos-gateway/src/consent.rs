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

use std::sync::atomic::{AtomicI64, Ordering};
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
    clock: Arc<HighWaterClock>,
    /// Serializes decide-and-consume, so two calls cannot both spend the last use.
    lock: Mutex<()>,
}

/// A monotonic clock: never earlier than a time it already returned. Every consent decision
/// reads it, so a revocation or disavowal effective at a time already seen stays effective
/// when the wall clock steps back (as the PEP's high-water clock does for expiry).
pub struct HighWaterClock {
    source: Arc<dyn Fn() -> i64 + Send + Sync>,
    high: AtomicI64,
}

impl HighWaterClock {
    pub fn new(source: Arc<dyn Fn() -> i64 + Send + Sync>) -> Self {
        HighWaterClock {
            source,
            high: AtomicI64::new(i64::MIN),
        }
    }

    /// The system clock (Unix milliseconds) behind a high-water mark.
    pub fn system() -> Self {
        Self::new(Arc::new(now_ms))
    }

    /// `max(source(), every value returned before)`.
    pub fn now(&self) -> i64 {
        let t = (self.source)();
        let prev = self.high.fetch_max(t, Ordering::SeqCst);
        prev.max(t)
    }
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
            clock: Arc::new(HighWaterClock::system()),
            lock: Mutex::new(()),
        }
    }

    /// Replaces the time source (tests); it is wrapped in a high-water clock.
    pub fn with_clock(mut self, clock: Arc<dyn Fn() -> i64 + Send + Sync>) -> Self {
        self.clock = Arc::new(HighWaterClock::new(clock));
        self
    }

    /// Shares a high-water clock with the consent backend, so received revocations and
    /// disavowals are stamped no earlier than any time a decision already used.
    pub fn with_high_water(mut self, clock: Arc<HighWaterClock>) -> Self {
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
        Some(decide(&action, needs.as_ref(), b, b, self.clock.now()))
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
            // Spend timing: the uses are recorded here, at decide, before the executor writes
            // the audit entry and forwards the call. That is the fail-closed order: if the
            // release then fails, the consent is burned and the person must consent again,
            // but no consent can ever be used twice, and no effect can run without its use
            // recorded first (spec section 5). Reserving here and committing after release
            // would need a release callback in the executor seam (owner item E-B1).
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
    clock: Option<Arc<HighWaterClock>>,
    durable: Option<Arc<FileUseLog>>,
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
            clock: None,
            durable: None,
        }
    }

    /// Keeps the use counts in a durable append-only log instead of memory, so a restart
    /// cannot give a used-up consent a second use. `MemoryState::uses` is then ignored.
    pub fn with_use_log(mut self, log: Arc<FileUseLog>) -> Self {
        self.durable = Some(log);
        self
    }

    /// Stamps received revocations and disavowals with at least this clock's high-water mark.
    pub fn with_clock(mut self, clock: Arc<HighWaterClock>) -> Self {
        self.clock = Some(clock);
        self
    }

    fn stamp(&self, received_ms: i64) -> i64 {
        self.clock
            .as_ref()
            .map_or(received_ms, |c| received_ms.max(c.now()))
    }

    /// Stores a revocation. Its receipt time is raised to the high-water mark, so its
    /// effective time is max(stated, received, high-water): never earlier than a decision
    /// already made.
    pub fn receive_revocation(&self, mut r: dos_consent::ReceivedRevocation) {
        r.received_ms = self.stamp(r.received_ms);
        self.with(|s| s.revocations.push(r));
    }

    /// Stores a duress disavowal, stamped as [`Self::receive_revocation`].
    pub fn receive_disavowal(&self, mut d: dos_consent::ReceivedDisavowal) {
        d.received_ms = self.stamp(d.received_ms);
        self.with(|s| s.disavowals.push(d));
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
        if let Some(d) = &self.durable {
            return d.uses(id);
        }
        Ok(self.with(|s| s.uses.iter().find(|(k, _)| k == id).map_or(0, |(_, n)| *n)))
    }
}

impl UseLog for MemoryConsent {
    fn try_use(&self, id: &str, max: u64) -> Result<bool, StoreError> {
        if let Some(d) = &self.durable {
            return d.try_use(id, max);
        }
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

    fn try_use_all(&self, uses: &[(&str, u64)]) -> Result<bool, StoreError> {
        if let Some(d) = &self.durable {
            return d.try_use_all(uses);
        }
        Ok(self.with(|s| {
            let count = |s: &MemoryState, id: &str| {
                s.uses.iter().find(|(k, _)| k == id).map_or(0, |(_, n)| *n)
            };
            // a consent listed twice needs two uses left
            let want = |id: &str| uses.iter().filter(|(k, _)| *k == id).count() as u64;
            if !uses
                .iter()
                .all(|(id, max)| count(s, id).saturating_add(want(id)) <= *max)
            {
                return false;
            }
            for (id, _) in uses {
                match s.uses.iter_mut().find(|(k, _)| k == id) {
                    Some((_, n)) => *n += 1,
                    None => s.uses.push(((*id).to_owned(), 1)),
                }
            }
            true
        }))
    }
}

/// A durable consent use log: one append-only file, one line per spend
/// (`use <id> <id> ...\n`, all the consents one ALLOW relied on), flushed with `fsync` before
/// a use is reported. Opening it replays the file, so a restarted gateway knows every use
/// already made. A torn last line (a crash before the `fsync` returned) is ignored: the call
/// that wrote it never got its ALLOW. Any other unreadable line makes the log refuse to open
/// (fail closed: every consent decision is then refused until an operator repairs it).
pub struct FileUseLog {
    inner: Mutex<(std::fs::File, std::collections::BTreeMap<String, u64>)>,
    /// Set after a failed append: the file may hold a partial line, so every later spend is
    /// refused until the log is reopened (which drops a torn tail).
    broken: std::sync::atomic::AtomicBool,
}

fn id_ok(id: &str) -> bool {
    !id.is_empty() && id.len() <= 128 && id.bytes().all(|b| b.is_ascii_alphanumeric())
}

impl FileUseLog {
    pub fn open(path: &std::path::Path) -> Result<Self, StoreError> {
        let text = match std::fs::read(path) {
            Ok(b) => String::from_utf8(b).map_err(|_| StoreError::Unavailable)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(_) => return Err(StoreError::Unavailable),
        };
        let mut counts = std::collections::BTreeMap::new();
        let keep = text.rfind('\n').map_or(0, |i| i + 1);
        for line in text[..keep].split('\n').filter(|l| !l.is_empty()) {
            let mut parts = line.split(' ');
            if parts.next() != Some("use") {
                return Err(StoreError::Unavailable);
            }
            for id in parts {
                if !id_ok(id) {
                    return Err(StoreError::Unavailable);
                }
                *counts.entry(id.to_owned()).or_insert(0) += 1;
            }
        }
        if keep != text.len() {
            // drop the torn tail so the next append starts a fresh line
            let w = std::fs::OpenOptions::new()
                .write(true)
                .open(path)
                .map_err(|_| StoreError::Unavailable)?;
            w.set_len(keep as u64)
                .and_then(|()| w.sync_all())
                .map_err(|_| StoreError::Unavailable)?;
        }
        let f = std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(path)
            .map_err(|_| StoreError::Unavailable)?;
        Ok(FileUseLog {
            inner: Mutex::new((f, counts)),
            broken: std::sync::atomic::AtomicBool::new(false),
        })
    }

    /// Uses recorded for `id`.
    pub fn uses(&self, id: &str) -> Result<u64, StoreError> {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Ok(g.1.get(id).copied().unwrap_or(0))
    }
}

impl UseLog for FileUseLog {
    fn try_use(&self, id: &str, max: u64) -> Result<bool, StoreError> {
        self.try_use_all(&[(id, max)])
    }

    fn try_use_all(&self, uses: &[(&str, u64)]) -> Result<bool, StoreError> {
        use std::io::Write;
        if uses.iter().any(|(id, _)| !id_ok(id)) {
            return Err(StoreError::InvalidInput);
        }
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if self.broken.load(Ordering::SeqCst) {
            return Err(StoreError::Unavailable);
        }
        let (f, counts) = &mut *g;
        // a consent listed twice needs two uses left
        let mut want = std::collections::BTreeMap::<&str, u64>::new();
        for (id, _) in uses {
            *want.entry(id).or_insert(0) += 1;
        }
        let room = uses.iter().all(|(id, max)| {
            counts
                .get(*id)
                .copied()
                .unwrap_or(0)
                .saturating_add(want.get(id).copied().unwrap_or(1))
                <= *max
        });
        if !room {
            return Ok(false);
        }
        let mut line = String::from("use");
        for (id, _) in uses {
            line.push(' ');
            line.push_str(id);
        }
        line.push('\n');
        if f.write_all(line.as_bytes())
            .and_then(|()| f.sync_data())
            .is_err()
        {
            self.broken.store(true, Ordering::SeqCst);
            return Err(StoreError::Unavailable);
        }
        for (id, _) in uses {
            *counts.entry((*id).to_owned()).or_insert(0) += 1;
        }
        Ok(true)
    }
}
