//! Decision OS gateway wiring: the policy engine as the executor's `DecisionEngine`,
//! file-backed approvals, learned choices and the signed audit log, assembled into a
//! [`dos_exec::Proxy`]. Design: `design/exec-wire.md`. Every error refuses.
#![forbid(unsafe_code)]

mod approvals;
mod budget;
mod engine;
pub mod selfprotect;
mod spell;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use dos_audit::FileSink;
use dos_decision::{GatewayPolicy, check_observe_window, parse_policy};
use dos_exec::{CoreAudit, Proxy};

pub use approvals::FileApprovals;
pub use engine::{PolicyEngine, to_py, today};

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
    /// Paths the agent may never touch through any tool (self-protection): the gateway home
    /// and the client configs. The files named above are always added.
    pub protect: Vec<PathBuf>,
}

impl GatewaySettings {
    /// The startup banner when enforcement is off (observe mode), else `None`.
    pub fn banner(&self) -> Option<String> {
        let p = self.policy.as_ref().ok()?;
        if p.mode != dos_decision::Mode::Observe || check_observe_window(p, today()).is_err() {
            return None;
        }
        Some(format!(
            "WARNING: ENFORCEMENT IS OFF (observe mode until {}): calls that would ask are allowed and only logged; deny rules and self-protection still deny",
            p.observe_until.map_or_else(String::new, |d| d.to_string())
        ))
    }
}

/// Reads and parses a policy file. A missing file is the default policy unless `required`.
pub fn load_policy(path: &Path, required: bool) -> Result<GatewayPolicy, String> {
    if !required && !path.exists() {
        return Ok(GatewayPolicy::default());
    }
    let text =
        std::fs::read_to_string(path).map_err(|e| format!("policy {}: {e}", path.display()))?;
    let p = parse_policy(&text, &path.display().to_string()).map_err(|e| format!("policy: {e}"))?;
    check_observe_window(&p, today()).map_err(|e| format!("policy: {e}"))?;
    Ok(p)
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
        dos_ui::home::prepare(home)?;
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
            protect: vec![home.0.clone()],
        })
    }
}

/// Where the observe-expiry clock high-water mark lives: next to the audit log
/// (`<audit>.clock`), like its anchor. Self-protected.
pub fn observe_clock_path(audit: &Path) -> PathBuf {
    let mut p = audit.to_path_buf().into_os_string();
    p.push(".clock");
    PathBuf::from(p)
}

/// Builds the proxy: policy engine, signed audit, approvals. `Err` (the log cannot be opened)
/// means no proxy, so nothing runs without an audit trail.
pub fn build_proxy(s: GatewaySettings) -> Result<Proxy, String> {
    let mut protect = s.protect.clone();
    protect.push(s.audit.clone());
    let mut anchor = s.audit.clone().into_os_string();
    anchor.push(".anchor");
    protect.push(PathBuf::from(anchor));
    let clock = observe_clock_path(&s.audit);
    protect.push(clock.clone());
    protect.push(engine::clock_tmp(&clock));
    protect.extend(s.lock.iter().cloned());
    protect.extend(s.approvals.iter().cloned());
    protect.extend(s.learned.iter().cloned());
    // The gateway binary itself: replacing it replaces the guard.
    if let Ok(exe) = std::env::current_exe() {
        protect.push(exe);
    }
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
    let mut engine = PolicyEngine::from_loaded(policy, s.client)
        .with_protection(&protect)
        .with_clock_file(clock);
    if let Some(l) = s.learned {
        engine = engine.with_learned_file(l);
    }
    let mut proxy =
        Proxy::new(Arc::new(engine), &s.server_name).with_audit(Arc::new(CoreAudit::new(sink)));
    if let Some(dir) = s.approvals {
        proxy = proxy.with_approvals(Arc::new(FileApprovals::new(dir, ask_timeout)));
    }
    Ok(proxy)
}
