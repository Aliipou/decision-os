//! Decision OS gateway wiring: the policy engine as the executor's `DecisionEngine`,
//! file-backed approvals, learned choices and the signed audit log, assembled into a
//! [`dos_exec::Proxy`]. Design: `design/exec-wire.md`. Every error refuses.
#![forbid(unsafe_code)]

mod approvals;
pub mod consent;
mod engine;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use dos_audit::FileSink;
use dos_decision::{GatewayPolicy, parse_policy};
use dos_exec::{CoreAudit, Proxy};

pub use approvals::FileApprovals;
pub use consent::{
    ClockRefused, ConsentBackend, ConsentEngine, ConsentRequirements, FileUseLog, HighWaterClock,
    MAX_CLOCK_SKEW_MS, MemoryConsent, Requirement, RequirementTable,
};
pub use engine::{PolicyEngine, to_py};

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

/// Builds the proxy: policy engine, signed audit, approvals. `Err` (the log cannot be opened)
/// means no proxy, so nothing runs without an audit trail.
pub fn build_proxy(s: GatewaySettings) -> Result<Proxy, String> {
    build(s, None)
}

/// The consent gate wiring: attested requirements and the consent service's backend.
pub struct ConsentWiring {
    pub requirements: Arc<dyn ConsentRequirements>,
    pub backend: Arc<dyn ConsentBackend>,
}

/// As [`build_proxy`], with the consent gate (consent v2) in the decision path: a call whose
/// requirements need consent runs only with a valid consent record, whatever the policy
/// says (`design/consent.md`).
pub fn build_proxy_with_consent(s: GatewaySettings, c: ConsentWiring) -> Result<Proxy, String> {
    build(s, Some(c))
}

fn build(s: GatewaySettings, consent: Option<ConsentWiring>) -> Result<Proxy, String> {
    let mut sink = FileSink::open(&s.audit, &s.secret).map_err(|e| {
        format!(
            "cannot open the audit log {}: {}",
            s.audit.display(),
            e.code()
        )
    })?;
    if let Some(lock) = s.lock {
        sink = sink.with_lock_path(lock);
    }
    let (policy, ask_timeout) = match s.policy {
        Ok(p) => {
            let t = Duration::from_secs_f64(p.ask_timeout_seconds.clamp(1.0, 86_400.0));
            (Ok(p), t)
        }
        Err(e) => (Err(e), Duration::from_secs(1)),
    };
    let client = s.client.clone();
    let mut engine = PolicyEngine::from_loaded(policy, s.client);
    if let Some(l) = s.learned {
        engine = engine.with_learned_file(l);
    }
    let engine: Arc<dyn dos_exec::DecisionEngine> = match consent {
        None => Arc::new(engine),
        Some(c) => Arc::new(ConsentEngine::new(
            Arc::new(engine),
            c.requirements,
            c.backend,
            client,
        )),
    };
    let mut proxy = Proxy::new(engine, &s.server_name).with_audit(Arc::new(CoreAudit::new(sink)));
    if let Some(dir) = s.approvals {
        proxy = proxy.with_approvals(Arc::new(FileApprovals::new(dir, ask_timeout)));
    }
    Ok(proxy)
}
