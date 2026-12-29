//! Decision OS gateway wiring: the policy engine as the executor's `DecisionEngine`,
//! file-backed approvals, learned choices and the signed audit log, assembled into a
//! [`dos_exec::Proxy`]. Design: `design/exec-wire.md`. Every error refuses.
#![forbid(unsafe_code)]

mod approvals;
pub mod consent;
mod engine;
pub mod hostenv;
pub mod model;
pub mod trusted;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use dos_audit::FileSink;
use dos_decision::{GatewayPolicy, parse_policy};
use dos_exec::{CoreAudit, DecisionEngine, Proxy};

pub use approvals::FileApprovals;
pub use consent::{
    ClockRefused, ConsentBackend, ConsentEngine, ConsentRequirements, FileUseLog, HighWaterClock,
    MAX_CLOCK_SKEW_MS, MemoryConsent, Requirement, RequirementTable,
};
pub use engine::{PolicyEngine, approval_matches, call_fingerprint, to_py};

/// Everything a gateway proxy needs.
pub struct GatewaySettings {
    /// Audit signing key.
    pub secret: [u8; 32],
    /// The parsed policy, or why it could not be loaded (every call is then denied).
    pub policy: Result<GatewayPolicy, String>,
    pub audit: PathBuf,
    pub lock: Option<PathBuf>,
    /// Where `Ask` approvals live; `None` refuses every `Ask`.
    pub approvals: Option<PathBuf>,
    /// Remembered "always allow/deny" choices.
    pub learned: Option<PathBuf>,
    /// The client name the policy's `client` globs match.
    pub client: String,
    pub server_name: String,
}

/// Reads and parses a policy file. A missing file is the default policy unless `required`.
pub fn load_policy(path: &Path, required: bool) -> Result<GatewayPolicy, String> {
    if !required && !path.exists() {
        return Ok(GatewayPolicy::default());
    }
    let text =
        std::fs::read_to_string(path).map_err(|e| format!("policy {}: {e}", path.display()))?;
    parse_policy(&text, &path.display().to_string()).map_err(|e| format!("policy: {e}"))
}

impl GatewaySettings {
    /// Settings for a gateway home (`policy.toml`, `audit.jsonl`, `keys/audit.key` created on
    /// first use, `locks/audit.lock`, `approvals/`, `learned.json`). A broken policy does not
    /// fail here: it makes the engine deny everything. Only an unusable key fails.
    pub fn from_home(
        home: &dos_ui::home::Home,
        client: &str,
        server_name: &str,
    ) -> Result<Self, String> {
        let secret = dos_ui::home::ensure_key(home)?;
        Ok(GatewaySettings {
            secret,
            policy: load_policy(&home.policy(), false),
            audit: home.audit(),
            lock: Some(home.lock()),
            approvals: Some(home.approvals()),
            learned: Some(home.learned()),
            client: client.to_owned(),
            server_name: server_name.to_owned(),
        })
    }
}

/// Which path an allowed MCP call takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum GatePath {
    /// The policy verdict alone, then forward. The default until the flip of
    /// `design/trusted-path.md` (plan PR 13), which the owner decides (see `ESCALATION.md`).
    #[default]
    Legacy,
    /// Minter (asks the policy itself), kernel decision, then the PEP
    /// (`trusted::TrustedPath`). Chosen with `--path trusted`.
    Trusted,
}

impl GatePath {
    /// `trusted` or `legacy`; anything else is `None`.
    pub fn parse(s: &str) -> Option<GatePath> {
        match s {
            "trusted" => Some(GatePath::Trusted),
            "legacy" => Some(GatePath::Legacy),
            _ => None,
        }
    }
}

/// The consent gate wiring: attested requirements and the consent service's backend.
pub struct ConsentWiring {
    pub requirements: Arc<dyn ConsentRequirements>,
    pub backend: Arc<dyn ConsentBackend>,
}

/// Opens the signed audit log at `audit` (with its lock file).
pub fn open_audit(
    audit: &Path,
    secret: &[u8; 32],
    lock: Option<&Path>,
) -> Result<FileSink, String> {
    let sink = FileSink::open(audit, secret).map_err(|e| {
        format!(
            "cannot open the audit log {}: {}",
            audit.display(),
            e.code()
        )
    })?;
    Ok(match lock {
        Some(l) => sink.with_lock_path(l),
        None => sink,
    })
}

/// The policy engine of `s` and its `Ask` timeout.
fn engine_of(s: &GatewaySettings) -> (Arc<PolicyEngine>, Duration) {
    let (policy, ask_timeout) = match &s.policy {
        Ok(p) => {
            let t = Duration::from_secs_f64(p.ask_timeout_seconds.clamp(1.0, 86_400.0));
            (Ok(p.clone()), t)
        }
        Err(e) => (Err(e.clone()), Duration::from_secs(1)),
    };
    let mut engine = PolicyEngine::from_loaded(policy, s.client.clone());
    if let Some(l) = &s.learned {
        engine = engine.with_learned_file(l);
    }
    (Arc::new(engine), ask_timeout)
}

/// `engine` with the consent gate in front of it, if there is one.
fn with_consent(
    s: &GatewaySettings,
    engine: Arc<PolicyEngine>,
    consent: Option<ConsentWiring>,
) -> Arc<dyn DecisionEngine> {
    match consent {
        None => engine,
        Some(c) => Arc::new(ConsentEngine::new(
            engine,
            c.requirements,
            c.backend,
            s.client.clone(),
        )),
    }
}

/// The trusted path for `s`: kernel key and persistent spent store in
/// `<dir of the audit log>/kernel`, the PEP writing to the same signed log, and `engine` as
/// the policy the minter asks.
fn trusted_path_of(
    s: &GatewaySettings,
    engine: Arc<dyn DecisionEngine>,
) -> Result<trusted::TrustedPath, String> {
    let pep_sink = open_audit(&s.audit, &s.secret, s.lock.as_deref())?;
    trusted::TrustedPath::open(&trusted::kernel_dir(&s.audit), pep_sink, &s.client, engine)
}

/// Builds the proxy on the default path (see [`build_proxy_with`]).
pub fn build_proxy(s: GatewaySettings) -> Result<Proxy, String> {
    build(s, GatePath::default(), None)
}

/// Builds the proxy: policy engine, signed audit, approvals, and on [`GatePath::Trusted`] the
/// minter, kernel and PEP. `Err` (the log, the kernel key or the spent store cannot be
/// opened) means no proxy, so nothing runs without them.
pub fn build_proxy_with(s: GatewaySettings, path: GatePath) -> Result<Proxy, String> {
    build(s, path, None)
}

/// As [`build_proxy`], with the consent gate (consent v2) in the decision path: a call whose
/// requirements need consent runs only with a valid consent record, whatever the policy
/// says (`design/consent.md`).
pub fn build_proxy_with_consent(s: GatewaySettings, c: ConsentWiring) -> Result<Proxy, String> {
    build(s, GatePath::default(), Some(c))
}

/// As [`build_proxy_with`], with the consent gate in the decision path.
pub fn build_proxy_with_consent_on(
    s: GatewaySettings,
    path: GatePath,
    c: ConsentWiring,
) -> Result<Proxy, String> {
    build(s, path, Some(c))
}

fn build(
    s: GatewaySettings,
    path: GatePath,
    consent: Option<ConsentWiring>,
) -> Result<Proxy, String> {
    let sink = open_audit(&s.audit, &s.secret, s.lock.as_deref())?;
    let (policy, ask_timeout) = engine_of(&s);
    let (engine, mediator): (Arc<dyn DecisionEngine>, _) = match path {
        GatePath::Legacy => (with_consent(&s, policy, consent), None),
        GatePath::Trusted => {
            // The minter is the one decision that counts on this path, so it asks the
            // consent-wrapped engine: a call that needs consent is never signed without a
            // valid consent record, and the use is spent there, once. The proxy's own
            // pre-check asks the policy alone; if it also spent the use, a one-use consent
            // would be gone before the minter asked.
            let tp = trusted_path_of(&s, with_consent(&s, Arc::clone(&policy), consent))?;
            // The minter accepts only approvals from this gateway's own store.
            let tp = match &s.approvals {
                Some(dir) => tp.with_approvals(dir, ask_timeout + trusted::APPROVAL_SLACK),
                None => tp,
            };
            (policy, Some(tp))
        }
    };
    let mut proxy = Proxy::new(engine, &s.server_name).with_audit(Arc::new(CoreAudit::new(sink)));
    if let Some(dir) = s.approvals {
        let fa = FileApprovals::new(dir, ask_timeout);
        // On the trusted path the minter checks the approved record, spends its id once and
        // removes it; on the legacy path the proxy removes it as before.
        let fa = if mediator.is_some() {
            fa.keeping_approved()
        } else {
            fa
        };
        proxy = proxy.with_approvals(Arc::new(fa));
    }
    if let Some(m) = mediator {
        proxy = proxy.with_mediator(Arc::new(m));
    }
    Ok(proxy)
}

/// Builds the model proxy (`decision-os model-proxy`) for `upstream` (`http://host:port[/base]`).
/// It always runs on the trusted path. `Err` (bad upstream, the log, the kernel key or the
/// spent store cannot be opened) means no proxy.
pub fn build_model_proxy(
    s: GatewaySettings,
    upstream: &str,
) -> Result<Arc<model::ModelProxy>, String> {
    model_proxy(s, upstream, None)
}

/// As [`build_model_proxy`], with the consent gate in the minter's decision path.
pub fn build_model_proxy_with_consent(
    s: GatewaySettings,
    upstream: &str,
    c: ConsentWiring,
) -> Result<Arc<model::ModelProxy>, String> {
    model_proxy(s, upstream, Some(c))
}

fn model_proxy(
    s: GatewaySettings,
    upstream: &str,
    consent: Option<ConsentWiring>,
) -> Result<Arc<model::ModelProxy>, String> {
    let upstream = model::Upstream::parse(upstream)?;
    let sink = open_audit(&s.audit, &s.secret, s.lock.as_deref())?;
    let (policy, _) = engine_of(&s);
    // The minter asks the consent-wrapped engine (see `build`).
    let path = trusted_path_of(&s, with_consent(&s, policy, consent))?;
    Ok(Arc::new(model::ModelProxy {
        upstream,
        path,
        audit: Arc::new(CoreAudit::new(sink)),
    }))
}
