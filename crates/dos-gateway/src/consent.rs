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

use std::sync::atomic::{AtomicU64, Ordering};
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
pub trait ConsentBackend: Registry + ConsentSources + UseLog + Send + Sync {
    /// The latest receipt stamp of a stored revocation or disavowal. A decision is never made
    /// at an earlier time than this, so what was received stays in effect whatever the
    /// deciding process's clock reads (a restart with an earlier clock, another process).
    fn time_floor(&self) -> Result<i64, StoreError> {
        Ok(i64::MIN)
    }
}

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

/// How far ahead of the trusted projection a clock reading may be: 5 minutes, the E13.3 clock
/// bound (as `MAX_DETERMINATION_SKEW_MS` of the revocation registry).
pub const MAX_CLOCK_SKEW_MS: i64 = 5 * 60 * 1000;

/// The largest clock reading accepted: 2^53 - 1 ms, as the minter's `MAX_SAFE_MS`.
pub const MAX_SAFE_MS: i64 = 9_007_199_254_740_991;

/// Why a clock reading was not used. The decision that read it is refused
/// (`DEFER(consent_sources_stale)`, with this text in the reason, so the audit log has it)
/// and the high-water mark is not raised.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClockRefused {
    /// Negative or above [`MAX_SAFE_MS`].
    OutOfRange(i64),
    /// More than [`MAX_CLOCK_SKEW_MS`] (plus a 0.1% drift allowance) ahead of the time this
    /// process trusts plus the monotonic time elapsed since.
    Ahead { reading: i64, bound: i64 },
    /// The new high-water mark could not be written durably.
    NotPersisted,
}

impl ClockRefused {
    pub fn text(&self) -> String {
        match self {
            ClockRefused::OutOfRange(r) => format!("clock reading {r} out of range"),
            ClockRefused::Ahead { reading, bound } => {
                format!("clock reading {reading} ahead of the trusted bound {bound}")
            }
            ClockRefused::NotPersisted => "high-water mark not persisted".into(),
        }
    }
}

#[derive(Default)]
struct Mark {
    /// The highest time used (and persisted, for a persistent clock).
    high: Option<i64>,
    /// `(time, monotonic ms)`: the trusted projection is `time + elapsed`. Set by the first
    /// accepted reading of this process; only ever lowered, so it cannot creep ahead.
    base: Option<(i64, i64)>,
}

/// A monotonic, durable, sanity-checked clock. Every consent decision reads it.
///
/// - It never returns a time earlier than one it already returned, so a revocation or a
///   disavowal effective at a time already seen stays effective when the wall clock steps
///   back (as the PEP's and the minter's high-water clocks do for expiry).
/// - A persistent clock ([`Self::persistent`]) writes the mark to a file (write, `fsync`,
///   rename) before the mark is used, and a restart loads it: a restart with an earlier
///   clock does not go back either. An unreadable or corrupt mark file refuses to start.
/// - A reading outside `0..=MAX_SAFE_MS`, or more than [`MAX_CLOCK_SKEW_MS`] ahead of the
///   trusted projection (the time this process trusts plus the monotonic time since, plus
///   0.1% for drift), is refused and never raises the mark ([`ClockRefused`]). The first
///   reading after a start has no projection (the downtime is unknown) and is only range
///   checked; an in-range far-future first reading still raises the mark (E13.3, open).
pub struct HighWaterClock {
    source: Arc<dyn Fn() -> i64 + Send + Sync>,
    mono: Arc<dyn Fn() -> i64 + Send + Sync>,
    path: Option<std::path::PathBuf>,
    state: Mutex<Mark>,
    refused: AtomicU64,
}

impl HighWaterClock {
    pub fn new(source: Arc<dyn Fn() -> i64 + Send + Sync>) -> Self {
        let start = std::time::Instant::now();
        HighWaterClock {
            source,
            mono: Arc::new(move || i64::try_from(start.elapsed().as_millis()).unwrap_or(i64::MAX)),
            path: None,
            state: Mutex::new(Mark::default()),
            refused: AtomicU64::new(0),
        }
    }

    /// The system clock (Unix milliseconds) behind a high-water mark.
    pub fn system() -> Self {
        Self::new(Arc::new(now_ms))
    }

    /// A clock whose high-water mark is kept in `path` (put it next to the use log). A
    /// missing file is a first start; an unreadable or corrupt one is `Err` (do not run).
    pub fn persistent(
        source: Arc<dyn Fn() -> i64 + Send + Sync>,
        path: &std::path::Path,
    ) -> Result<Self, StoreError> {
        let high = load_mark(path)?;
        let mut c = Self::new(source);
        c.path = Some(path.to_owned());
        c.state = Mutex::new(Mark { high, base: None });
        Ok(c)
    }

    /// Replaces the monotonic time source (milliseconds; tests).
    pub fn with_monotonic(mut self, mono: Arc<dyn Fn() -> i64 + Send + Sync>) -> Self {
        self.mono = mono;
        self
    }

    /// The trusted time: `max(reading, every time returned before)`, or the reason the
    /// reading was refused (the mark is then unchanged).
    pub fn try_now(&self) -> Result<i64, ClockRefused> {
        let r = (self.source)();
        if !(0..=MAX_SAFE_MS).contains(&r) {
            self.refused.fetch_add(1, Ordering::SeqCst);
            return Err(ClockRefused::OutOfRange(r));
        }
        let m = (self.mono)();
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let proj = g.base.map(|(b, bm)| {
            let e = m.saturating_sub(bm).max(0);
            (b.saturating_add(e), e)
        });
        if let Some((p, e)) = proj {
            let bound = p.saturating_add(e / 1000).saturating_add(MAX_CLOCK_SKEW_MS);
            if r > bound {
                self.refused.fetch_add(1, Ordering::SeqCst);
                return Err(ClockRefused::Ahead { reading: r, bound });
            }
        }
        let t = g.high.map_or(r, |h| h.max(r));
        if g.high != Some(t) {
            if let Some(p) = &self.path
                && store_mark(p, t).is_err()
            {
                self.refused.fetch_add(1, Ordering::SeqCst);
                return Err(ClockRefused::NotPersisted);
            }
            g.high = Some(t);
        }
        match proj {
            None => g.base = Some((t, m)),
            Some((p, _)) if t < p => g.base = Some((t, m)),
            Some(_) => {}
        }
        Ok(t)
    }

    /// As [`Self::try_now`], for stamping: a refused reading gives the current mark
    /// (`i64::MIN` if there is none yet). Decisions use `try_now`.
    pub fn now(&self) -> i64 {
        self.try_now()
            .unwrap_or_else(|_| self.mark().unwrap_or(i64::MIN))
    }

    /// The high-water mark, without reading the clock.
    pub fn mark(&self) -> Option<i64> {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).high
    }

    /// How many readings were refused since start.
    pub fn refused(&self) -> u64 {
        self.refused.load(Ordering::SeqCst)
    }
}

fn load_mark(path: &std::path::Path) -> Result<Option<i64>, StoreError> {
    let text = match std::fs::read(path) {
        Ok(b) => String::from_utf8(b).map_err(|_| StoreError::Unavailable)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(StoreError::Unavailable),
    };
    let n = text
        .strip_prefix("hw ")
        .and_then(|s| s.strip_suffix('\n'))
        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse::<i64>().ok())
        .filter(|n| (0..=MAX_SAFE_MS).contains(n))
        .ok_or(StoreError::Unavailable)?;
    Ok(Some(n))
}

fn store_mark(path: &std::path::Path, t: i64) -> std::io::Result<()> {
    use std::io::Write;
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = std::path::PathBuf::from(tmp);
    let mut f = std::fs::File::create(&tmp)?;
    f.write_all(format!("hw {t}\n").as_bytes())?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, path)?;
    #[cfg(unix)]
    if let Some(dir) = path.parent() {
        std::fs::File::open(if dir.as_os_str().is_empty() {
            std::path::Path::new(".")
        } else {
            dir
        })?
        .sync_all()?;
    }
    Ok(())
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
        self.gate_noted(req).map(|(d, _)| d)
    }

    /// As [`Self::gate`], with why the decision time was refused, if it was.
    fn gate_noted(&self, req: &CallRequest) -> Option<(ConsentDecision, Option<String>)> {
        let needs = match self.requirements.requirement(req) {
            Requirement::NotNeeded => return None,
            Requirement::Needs(n) => Some(n),
            Requirement::Unknown => None,
        };
        let Some(action) = canonical_action(&self.client, req) else {
            let d = ConsentDecision {
                verdict: Lattice::Deny,
                reason: Some(dos_consent::Refusal::MalformedRequest),
                detail: None,
                asks: Vec::new(),
                relied_on: Vec::new(),
            };
            return Some((d, None));
        };
        let b = &*self.backend;
        Some(match self.time() {
            Ok(t) => (decide(&action, needs.as_ref(), b, b, t), None),
            Err(note) => (stale(), Some(note)),
        })
    }

    /// The decision time: the high-water clock, raised to the backend's receipt floor. `Err`
    /// (a refused clock reading or an unreadable floor) refuses the decision.
    fn time(&self) -> Result<i64, String> {
        let t = self.clock.try_now().map_err(|e| e.text())?;
        let floor = self
            .backend
            .time_floor()
            .map_err(|e| format!("receipt floor: {}", e.code()))?;
        Ok(t.max(floor))
    }
}

fn stale() -> ConsentDecision {
    ConsentDecision {
        verdict: Lattice::Defer,
        reason: Some(dos_consent::Refusal::SourcesStale),
        detail: None,
        asks: Vec::new(),
        relied_on: Vec::new(),
    }
}

fn refusal(d: &ConsentDecision, note: Option<&str>) -> Verdict {
    let mut reason = d.reason_text();
    if let Some(n) = note {
        reason.push_str(" (");
        reason.push_str(n);
        reason.push(')');
    }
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
        let Some((d, note)) = self.gate_noted(req) else {
            return Ok(v);
        };
        if d.verdict != Lattice::Allow {
            // a refused clock reading is named in the reason, so the audit log records it
            return Ok(refusal(&d, note.as_deref()));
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
    /// Durable receipt log of revocations and disavowals ([`Self::with_receipt_log`]).
    receipts: Option<Mutex<LineFile>>,
    /// A receipt could not be persisted or the receipt log could not be read: every
    /// decision is `DEFER(consent_sources_stale)` (fail closed) for the life of this backend.
    poisoned: std::sync::atomic::AtomicBool,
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
            receipts: None,
            poisoned: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Keeps received revocations and disavowals, with their receipt stamps, in a durable
    /// append-only file (one line each, `fsync` before the receipt counts as stored), and
    /// loads the ones already there. Several backends may share the file: each read first
    /// takes the file's OS lock and loads what the others appended. An unreadable file or
    /// line is `Err` (do not run). Revocation state then survives a restart, and the
    /// backend's [`ConsentBackend::time_floor`] keeps it in effect whatever the clock reads.
    pub fn with_receipt_log(mut self, path: &std::path::Path) -> Result<Self, StoreError> {
        let mut lf = LineFile::open(path)?;
        let got = lf
            .locked(|text| parse_receipts(text).map(|r| (None, r)))
            .map_err(|_| StoreError::Unavailable)?;
        self.with(|s| Self::load(s, got));
        self.receipts = Some(Mutex::new(lf));
        Ok(self)
    }

    fn load(s: &mut MemoryState, got: Vec<Receipt>) {
        for r in got {
            match r {
                Receipt::Rev(r) => s.revocations.push(r),
                Receipt::Dis(d) => s.disavowals.push(d),
            }
        }
    }

    /// Loads receipts other backends appended to the shared receipt log.
    fn refresh(&self) -> Result<(), StoreError> {
        if self.poisoned.load(Ordering::SeqCst) {
            return Err(StoreError::Unavailable);
        }
        let Some(rl) = &self.receipts else {
            return Ok(());
        };
        let mut lf = rl.lock().unwrap_or_else(|e| e.into_inner());
        match lf.locked(|text| parse_receipts(text).map(|r| (None, r))) {
            Ok(got) => {
                self.with(|s| Self::load(s, got));
                Ok(())
            }
            Err(e) => {
                if e.poison {
                    self.poisoned.store(true, Ordering::SeqCst);
                }
                Err(StoreError::Unavailable)
            }
        }
    }

    /// Stores a receipt: durably first when there is a receipt log. If that fails the
    /// receipt still applies in this process, and the backend is poisoned (every decision
    /// DEFER) because a restart would not know it.
    fn store(&self, r: Receipt) {
        if let Some(rl) = &self.receipts {
            let mut lf = rl.lock().unwrap_or_else(|e| e.into_inner());
            let line = receipt_line(&r);
            match lf.locked(|text| parse_receipts(text).map(|got| (Some(line), got))) {
                Ok(got) => self.with(|s| Self::load(s, got)),
                Err(_) => self.poisoned.store(true, Ordering::SeqCst),
            }
        }
        self.with(|s| Self::load(s, vec![r]));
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

    /// The receipt stamp: the clock's trusted time, or the stated receipt time if it is
    /// later but at most [`MAX_CLOCK_SKEW_MS`] ahead (a far-future stamp would raise every
    /// decision's time floor). Without a clock (or before its first trusted reading) the
    /// stated time is kept.
    fn stamp(&self, received_ms: i64) -> i64 {
        let Some(c) = &self.clock else {
            return received_ms;
        };
        let now = match c.try_now() {
            Ok(t) => t,
            Err(_) => match c.mark() {
                Some(m) => m,
                None => return received_ms,
            },
        };
        received_ms
            .min(now.saturating_add(MAX_CLOCK_SKEW_MS))
            .max(now)
    }

    /// Stores a revocation (durably first, with a receipt log). Its receipt time is raised to
    /// the high-water mark, so its effective time is max(stated, received, high-water):
    /// never earlier than a decision already made.
    pub fn receive_revocation(&self, mut r: dos_consent::ReceivedRevocation) {
        r.received_ms = self.stamp(r.received_ms);
        self.store(Receipt::Rev(r));
    }

    /// Stores a duress disavowal, stamped as [`Self::receive_revocation`].
    pub fn receive_disavowal(&self, mut d: dos_consent::ReceivedDisavowal) {
        d.received_ms = self.stamp(d.received_ms);
        self.store(Receipt::Dis(d));
    }
    fn with<T>(&self, f: impl FnOnce(&mut MemoryState) -> T) -> T {
        f(&mut self.state.lock().unwrap_or_else(|e| e.into_inner()))
    }
}

impl ConsentBackend for MemoryConsent {
    fn time_floor(&self) -> Result<i64, StoreError> {
        self.refresh()?;
        Ok(self.with(|s| {
            let r = s.revocations.iter().map(|r| r.received_ms);
            let d = s.disavowals.iter().map(|d| d.received_ms);
            r.chain(d).max().unwrap_or(i64::MIN)
        }))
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
        self.refresh()?;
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
        self.refresh()?;
        Ok(self.with(|s| {
            s.revocations
                .iter()
                .filter(|r| r.body.consent_id == id)
                .cloned()
                .collect()
        }))
    }
    fn disavowals(&self, person: &str) -> Result<Vec<dos_consent::ReceivedDisavowal>, StoreError> {
        self.refresh()?;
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

/// An append-only file of lines shared by several handles (several gateway processes). Every
/// access takes an exclusive OS lock on the file (`File::lock`), reads the complete lines
/// appended since this handle's last read, and may append one line with `fsync`, then
/// unlocks. A lock failure refuses.
struct LineFile {
    file: std::fs::File,
    offset: u64,
}

/// Why a [`LineFile`] access failed, and whether the file may now hold a partial line or
/// unparsed state (then the owner refuses every later access until it is reopened).
struct LineError {
    poison: bool,
}

impl LineFile {
    fn open(path: &std::path::Path) -> Result<Self, StoreError> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)
            .map_err(|_| StoreError::Unavailable)?;
        Ok(LineFile { file, offset: 0 })
    }

    /// Under the lock: reads the new complete lines (a torn tail, left by a writer that
    /// crashed before its `fsync` returned and so never reported success, is cut), passes
    /// them to `f`, and appends the line `f` returns, if any, with `fsync`.
    fn locked<T>(
        &mut self,
        f: impl FnOnce(&str) -> Result<(Option<String>, T), StoreError>,
    ) -> Result<T, LineError> {
        use std::io::{Read, Seek, SeekFrom, Write};
        let LineFile { file, offset } = self;
        file.lock().map_err(|_| LineError { poison: false })?;
        struct Unlock<'a>(&'a std::fs::File);
        impl Drop for Unlock<'_> {
            fn drop(&mut self) {
                let _ = self.0.unlock();
            }
        }
        let _unlock = Unlock(file);
        let mut h: &std::fs::File = file;
        let io = |_| LineError { poison: false };
        h.seek(SeekFrom::Start(*offset)).map_err(io)?;
        let mut buf = Vec::new();
        h.read_to_end(&mut buf).map_err(io)?;
        let keep = buf.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
        if keep != buf.len() {
            file.set_len(*offset + keep as u64)
                .and_then(|()| file.sync_all())
                .map_err(io)?;
            buf.truncate(keep);
        }
        let text = String::from_utf8(buf).map_err(|_| LineError { poison: true })?;
        let (line, out) = f(&text).map_err(|_| LineError { poison: true })?;
        *offset += keep as u64;
        if let Some(line) = line {
            let w = h
                .seek(SeekFrom::Start(*offset))
                .and_then(|_| h.write_all(line.as_bytes()))
                .and_then(|()| file.sync_data());
            if w.is_err() {
                return Err(LineError { poison: true });
            }
            *offset += line.len() as u64;
        }
        Ok(out)
    }
}

/// A durable consent use log: one append-only file, one line per spend
/// (`use <id> <id> ...\n`, all the consents one ALLOW relied on), flushed with `fsync` before
/// a use is reported. Several handles (gateway processes) may share one file: every spend
/// and every count takes an exclusive OS lock on it and first reads the lines the others
/// appended, so the capacity check is against every use made through any handle. A torn
/// last line (a crash before the `fsync` returned) is cut: the call that wrote it never got
/// its ALLOW. Any other unreadable line refuses (fail closed: every consent decision is then
/// refused until an operator repairs the file).
///
/// After a failed append or an unreadable line the log is `broken` for the life of this
/// handle: the file may hold a partial line or a line this handle did not count, so every
/// later spend and count is refused until it is reopened (which cuts a torn tail and
/// re-reads everything). This is deliberate: it can refuse too much, never allow more.
pub struct FileUseLog {
    inner: Mutex<(LineFile, std::collections::BTreeMap<String, u64>)>,
    broken: std::sync::atomic::AtomicBool,
}

fn id_ok(id: &str) -> bool {
    !id.is_empty() && id.len() <= 128 && id.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// Adds the uses of complete `use` lines to `counts`; any other line is an error.
fn count_lines(
    text: &str,
    counts: &mut std::collections::BTreeMap<String, u64>,
) -> Result<(), StoreError> {
    for line in text.split('\n').filter(|l| !l.is_empty()) {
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
    Ok(())
}

impl FileUseLog {
    pub fn open(path: &std::path::Path) -> Result<Self, StoreError> {
        let mut lf = LineFile::open(path)?;
        let mut counts = std::collections::BTreeMap::new();
        lf.locked(|text| count_lines(text, &mut counts).map(|()| (None, ())))
            .map_err(|_| StoreError::Unavailable)?;
        Ok(FileUseLog {
            inner: Mutex::new((lf, counts)),
            broken: std::sync::atomic::AtomicBool::new(false),
        })
    }

    /// Uses recorded for `id` through every handle of the file.
    pub fn uses(&self, id: &str) -> Result<u64, StoreError> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if self.broken.load(Ordering::SeqCst) {
            return Err(StoreError::Unavailable);
        }
        let (lf, counts) = &mut *g;
        self.fail(lf.locked(|text| count_lines(text, counts).map(|()| (None, ()))))?;
        Ok(counts.get(id).copied().unwrap_or(0))
    }

    fn fail<T>(&self, r: Result<T, LineError>) -> Result<T, StoreError> {
        r.map_err(|e| {
            if e.poison {
                self.broken.store(true, Ordering::SeqCst);
            }
            StoreError::Unavailable
        })
    }
}

impl UseLog for FileUseLog {
    fn try_use(&self, id: &str, max: u64) -> Result<bool, StoreError> {
        self.try_use_all(&[(id, max)])
    }

    fn try_use_all(&self, uses: &[(&str, u64)]) -> Result<bool, StoreError> {
        if uses.iter().any(|(id, _)| !id_ok(id)) {
            return Err(StoreError::InvalidInput);
        }
        if uses.is_empty() {
            return Ok(true); // nothing to spend: no line, no lock
        }
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if self.broken.load(Ordering::SeqCst) {
            return Err(StoreError::Unavailable);
        }
        let (lf, counts) = &mut *g;
        // a consent listed twice needs two uses left
        let mut want = std::collections::BTreeMap::<&str, u64>::new();
        for (id, _) in uses {
            *want.entry(id).or_insert(0) += 1;
        }
        let mut line = String::from("use");
        for (id, _) in uses {
            line.push(' ');
            line.push_str(id);
        }
        line.push('\n');
        let spent = self.fail(lf.locked(|text| {
            count_lines(text, counts)?;
            let room = uses.iter().all(|(id, max)| {
                counts
                    .get(*id)
                    .copied()
                    .unwrap_or(0)
                    .saturating_add(want.get(id).copied().unwrap_or(1))
                    <= *max
            });
            Ok((room.then_some(line), room))
        }))?;
        if spent {
            for (id, _) in uses {
                *counts.entry((*id).to_owned()).or_insert(0) += 1;
            }
        }
        Ok(spent)
    }
}

fn hex_enc(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn hex_dec(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

fn hex_str(s: &str) -> Option<String> {
    String::from_utf8(hex_dec(s)?).ok()
}

fn sig_dec(s: &str) -> Option<dos_core::sign::Signature> {
    let b: [u8; 64] = hex_dec(s)?.try_into().ok()?;
    dos_core::sign::Signature::from_bytes(&b).ok()
}

fn ms_dec(s: &str) -> Option<i64> {
    let ok = !s.is_empty()
        && s.bytes()
            .enumerate()
            .all(|(i, b)| b.is_ascii_digit() || (i == 0 && b == b'-'));
    if ok { s.parse().ok() } else { None }
}

/// A received revocation or disavowal, as stored in the receipt log.
enum Receipt {
    Rev(dos_consent::ReceivedRevocation),
    Dis(dos_consent::ReceivedDisavowal),
}

/// One receipt-log line: `rev <hex id> <hex person> <stated> <received> <hex sig>` or
/// `dis <hex person> all|one:<hex id> <received> <hex sig>`, newline-terminated.
fn receipt_line(r: &Receipt) -> String {
    match r {
        Receipt::Rev(r) => format!(
            "rev {} {} {} {} {}\n",
            hex_enc(r.body.consent_id.as_bytes()),
            hex_enc(r.body.person.as_bytes()),
            r.body.stated_ms,
            r.received_ms,
            hex_enc(&r.signature.to_bytes())
        ),
        Receipt::Dis(d) => format!(
            "dis {} {} {} {}\n",
            hex_enc(d.body.person.as_bytes()),
            match &d.body.scope {
                dos_consent::DisavowScope::All => "all".to_owned(),
                dos_consent::DisavowScope::One(id) => format!("one:{}", hex_enc(id.as_bytes())),
            },
            d.received_ms,
            hex_enc(&d.signature.to_bytes())
        ),
    }
}

fn parse_receipt(line: &str) -> Option<Receipt> {
    let p: Vec<&str> = line.split(' ').collect();
    match p.as_slice() {
        ["rev", id, person, stated, received, sig] => {
            Some(Receipt::Rev(dos_consent::ReceivedRevocation {
                body: dos_consent::Revocation {
                    consent_id: hex_str(id)?,
                    person: hex_str(person)?,
                    stated_ms: ms_dec(stated)?,
                },
                signature: sig_dec(sig)?,
                received_ms: ms_dec(received)?,
            }))
        }
        ["dis", person, scope, received, sig] => {
            let scope = match *scope {
                "all" => dos_consent::DisavowScope::All,
                s => dos_consent::DisavowScope::One(hex_str(s.strip_prefix("one:")?)?),
            };
            Some(Receipt::Dis(dos_consent::ReceivedDisavowal {
                body: dos_consent::Disavowal {
                    person: hex_str(person)?,
                    scope,
                },
                signature: sig_dec(sig)?,
                received_ms: ms_dec(received)?,
            }))
        }
        _ => None,
    }
}

fn parse_receipts(text: &str) -> Result<Vec<Receipt>, StoreError> {
    text.split('\n')
        .filter(|l| !l.is_empty())
        .map(|l| parse_receipt(l).ok_or(StoreError::Unavailable))
        .collect()
}
