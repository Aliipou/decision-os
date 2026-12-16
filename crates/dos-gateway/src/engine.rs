//! `PolicyEngine`: the gateway policy (`dos-decision`) as the executor's `DecisionEngine`.

use dos_decision::{
    Call, CivilDate, Decision, FixedEnv, Flavor, GatewayPolicy, Mode, Source, Value as PyValue,
    check_observe_window, evaluate,
};
use dos_exec::{CallRequest, DecisionEngine, EngineError, StaticVerdict, Verdict};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicI64, Ordering};

use crate::selfprotect::SelfProtection;

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0))
}

/// Today (UTC) from the host clock.
pub fn today() -> CivilDate {
    CivilDate::from_unix_secs(now_secs())
}

const DAY_SECS: i64 = 86_400;

/// A monotonic high-water mark of the host clock, persisted in a small file (decimal Unix
/// seconds) so that rolling the clock back, even across a restart, cannot re-open an expired
/// observe window. Observe expiry is judged against this mark, never the raw clock.
struct ObserveClock {
    path: std::path::PathBuf,
    /// The highest time seen (this process or the file). `i64::MIN` when unusable.
    high: AtomicI64,
    /// The day last written to the file.
    written_day: AtomicI64,
    /// The file exists but cannot be read or parsed: observe mode is then off (fail closed).
    bad: bool,
    /// Why the mark could not be saved, if it could not: observe mode is then off, and every
    /// verdict's reason (so every audit entry) says so until a save succeeds.
    failed: std::sync::Mutex<Option<String>>,
}

/// The temporary file the clock is written through (`<clock>.tmp`), protected like the clock.
pub fn clock_tmp(clock: &std::path::Path) -> std::path::PathBuf {
    let mut t = clock.to_path_buf().into_os_string();
    t.push(".tmp");
    std::path::PathBuf::from(t)
}

impl ObserveClock {
    /// Why observe is off because of the clock (unreadable mark, or a save that failed), for
    /// the audit. A poisoned lock still yields its value: the note must never be lost.
    fn failure(&self) -> Option<String> {
        if self.bad {
            return Some(format!(
                "observe clock {} unreadable, observe mode off",
                self.path.display()
            ));
        }
        self.failed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn open(path: std::path::PathBuf) -> Self {
        let (stored, bad) = match std::fs::read_to_string(&path) {
            Ok(t) => match t.trim().parse::<i64>() {
                Ok(v) => (v, false),
                Err(_) => (i64::MIN, true),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (i64::MIN, false),
            Err(_) => (i64::MIN, true),
        };
        if bad {
            eprintln!(
                "decision-os: observe clock {} is unreadable; observe mode stays off (fail-closed)",
                path.display()
            );
        }
        let c = ObserveClock {
            path,
            high: AtomicI64::new(stored),
            written_day: AtomicI64::new(stored.div_euclid(DAY_SECS)),
            bad,
            failed: std::sync::Mutex::new(None),
        };
        c.tick();
        c
    }

    /// Raises the mark to now and persists it once per new day. Returns the mark.
    fn tick(&self) -> i64 {
        let now = now_secs();
        let high = self.high.fetch_max(now, Ordering::SeqCst).max(now);
        let day = high.div_euclid(DAY_SECS);
        if !self.bad && self.written_day.fetch_max(day, Ordering::SeqCst) < day {
            // Another proxy may have written a later mark: keep the larger one.
            let on_disk = std::fs::read_to_string(&self.path)
                .ok()
                .and_then(|t| t.trim().parse::<i64>().ok())
                .unwrap_or(i64::MIN);
            let v = high.max(on_disk);
            self.high.fetch_max(v, Ordering::SeqCst);
            let tmp = clock_tmp(&self.path);
            let saved = std::fs::write(&tmp, v.to_string())
                .and_then(|()| std::fs::rename(&tmp, &self.path));
            let note = saved.err().map(|e| {
                // Retry on the next call rather than only the next day.
                self.written_day.store(day - 1, Ordering::SeqCst);
                let m = format!("observe clock {} not saved: {e}", self.path.display());
                eprintln!("decision-os: {m}; observe mode is off until it is (fail-closed)");
                m
            });
            *self
                .failed
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = note;
        }
        self.high.load(Ordering::SeqCst).max(high)
    }
}

pub struct PolicyEngine {
    policy: GatewayPolicy,
    client: String,
    env: FixedEnv,
    learned_file: Option<std::path::PathBuf>,
    /// Why the policy could not be loaded; every decision is then `Deny`.
    broken: Option<String>,
    protection: Option<SelfProtection>,
    clock: Option<ObserveClock>,
}

impl PolicyEngine {
    /// `client` is the name the policy's `client` globs match (for example `claude-code`).
    pub fn new(policy: GatewayPolicy, client: impl Into<String>) -> Self {
        let flavor = if cfg!(windows) {
            Flavor::Nt
        } else {
            Flavor::Posix
        };
        // Observe mode suspends enforcement, so it needs a live window (design/safety.md).
        let broken = check_observe_window(&policy, today())
            .err()
            .map(|e| format!("policy error (fail-closed): {e}"));
        PolicyEngine {
            policy,
            client: client.into(),
            env: FixedEnv {
                flavor,
                vars: std::env::vars().collect(),
            },
            learned_file: None,
            broken,
            protection: None,
            clock: None,
        }
    }

    /// Judges observe expiry against a clock high-water mark kept in `path` (created or
    /// raised as needed), so a clock rolled back after `observe_until` does not re-open the
    /// window. An unreadable or corrupt file turns observe mode off.
    pub fn with_clock_file(mut self, path: impl Into<std::path::PathBuf>) -> Self {
        self.clock = Some(ObserveClock::open(path.into()));
        self
    }

    /// The date observe expiry is judged on: the clock high-water mark when there is one.
    /// None (observe off) when the mark is unreadable or could not be saved.
    fn observe_today(&self) -> Option<CivilDate> {
        match &self.clock {
            None => Some(today()),
            Some(c) => {
                let t = c.tick();
                c.failure().is_none().then(|| CivilDate::from_unix_secs(t))
            }
        }
    }

    /// Turns on self-protection for these paths (the gateway home, client configs, ...).
    pub fn with_protection(mut self, paths: &[std::path::PathBuf]) -> Self {
        let env = self.env.clone();
        self.protection = Some(SelfProtection::new(paths, env));
        self
    }

    /// An engine for a policy that could not be loaded: denies every call, and the audit
    /// records why. Matches `design/decision.md` ("No policy loaded: Deny").
    pub fn fail_closed(error: impl std::fmt::Display, client: impl Into<String>) -> Self {
        let mut e = Self::new(GatewayPolicy::default(), client);
        e.broken = Some(format!("policy error (fail-closed): {error}"));
        e
    }

    /// The engine for a loaded policy, or the deny-all engine if loading failed.
    pub fn from_loaded(policy: Result<GatewayPolicy, String>, client: impl Into<String>) -> Self {
        match policy {
            Ok(p) => Self::new(p, client),
            Err(e) => Self::fail_closed(e, client),
        }
    }

    /// Parses `text` (`origin` names it in errors); never fails, see [`Self::fail_closed`].
    pub fn from_policy_text(text: &str, origin: &str, client: impl Into<String>) -> Self {
        Self::from_loaded(
            dos_decision::parse_policy(text, origin).map_err(|e| format!("policy: {e}")),
            client,
        )
    }

    /// Reads remembered "always allow/deny" choices from `path` on every decision.
    pub fn with_learned_file(mut self, path: impl Into<std::path::PathBuf>) -> Self {
        self.learned_file = Some(path.into());
        self
    }

    /// The learned choices. `Err` (corrupt, BOM-prefixed, oversize or unreadable file) puts the
    /// engine in a degraded, fail-closed mode: nothing the policy would Allow runs (a damaged
    /// file must never lift an "always deny"); a call the policy would Ask about still asks a
    /// human, a Deny stays a Deny, observe mode does not apply. A missing file is no choices.
    fn learned(&self) -> Result<Vec<(String, String)>, String> {
        match self.learned_file.as_deref() {
            None => Ok(Vec::new()),
            Some(p) => dos_ui::learned::load_checked(p).inspect_err(|e| {
                eprintln!(
                    "decision-os: learned choices unusable, no call is allowed without a human (fail-closed): {e}"
                );
            }),
        }
    }

    /// Observe is on only while its window is open; once `observe_until` passes the engine
    /// enforces again, the safe direction.
    fn observing(&self) -> bool {
        self.policy.mode == Mode::Observe
            && self
                .observe_today()
                .is_some_and(|d| check_observe_window(&self.policy, d).is_ok())
    }
}

/// serde_json to the policy engine's Python-shaped value.
pub fn to_py(v: &Value) -> PyValue {
    match v {
        Value::Null => PyValue::Null,
        Value::Bool(b) => PyValue::Bool(*b),
        Value::Number(n) => match (n.as_i64(), n.as_u64()) {
            (Some(i), _) => PyValue::Int(i128::from(i)),
            (None, Some(u)) => PyValue::Int(i128::from(u)),
            _ => n.as_f64().map_or(PyValue::Null, PyValue::Float),
        },
        Value::String(s) => PyValue::Str(s.clone()),
        Value::Array(a) => PyValue::Array(a.iter().map(to_py).collect()),
        Value::Object(m) => PyValue::Object(m.iter().map(|(k, x)| (k.clone(), to_py(x))).collect()),
    }
}

/// Hex of the first 8 bytes of a digest of "this exact call".
fn call_tag(req: &CallRequest) -> String {
    let mut h = Sha256::new();
    for part in [req.server.as_str(), req.tool.as_str()] {
        h.update(part.as_bytes());
        h.update([0u8]);
    }
    h.update(Value::Object(req.arguments.clone()).to_string().as_bytes());
    let d = h.finalize();
    d.iter().take(8).map(|b| format!("{b:02x}")).collect()
}

/// A fresh id for one pending `Ask`: `ask-<call tag>-<nonce>`. The tag binds it to the exact
/// call; the nonce (process id, counter, clock, hashed) makes every pending Ask its own
/// record, so one human approval releases exactly one call (RT-GW-02).
fn new_approval_id(req: &CallRequest) -> String {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let mut h = Sha256::new();
    h.update(std::process::id().to_le_bytes());
    h.update(n.to_le_bytes());
    h.update(nanos.to_le_bytes());
    h.update(call_tag(req).as_bytes());
    let nonce: String = h
        .finalize()
        .iter()
        .take(8)
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("ask-{}-{nonce}", call_tag(req))
}

/// Whether `id` is an approval id issued for this exact call.
fn approval_matches(req: &CallRequest, id: &str) -> bool {
    let Some(rest) = id.strip_prefix(&format!("ask-{}-", call_tag(req))) else {
        return false;
    };
    rest.len() == 16 && rest.bytes().all(|b| b.is_ascii_hexdigit())
}

/// `v` with `note` appended to its reason (so the audit entry carries it).
fn annotate(v: Verdict, note: &str) -> Verdict {
    match v {
        Verdict::Allow { reason } => Verdict::Allow {
            reason: format!("{reason} [{note}]"),
        },
        Verdict::Deny { reason } => Verdict::Deny {
            reason: format!("{reason} [{note}]"),
        },
        Verdict::Ask {
            reason,
            approval_id,
        } => Verdict::Ask {
            reason: format!("{reason} [{note}]"),
            approval_id,
        },
    }
}

impl PolicyEngine {
    fn decide_inner(
        &self,
        req: &CallRequest,
        approval: Option<&str>,
    ) -> Result<Verdict, EngineError> {
        if let Some(reason) = &self.broken {
            return Ok(Verdict::Deny {
                reason: reason.clone(),
            });
        }
        // Keep the clock high-water mark moving in enforce mode too, so a later switch to
        // observe with a rolled-back clock is caught.
        if let Some(c) = &self.clock {
            c.tick();
        }
        if let Some(why) = self
            .protection
            .as_ref()
            .and_then(|p| p.check(&req.tool, &req.arguments))
        {
            return Ok(Verdict::Deny {
                reason: format!("self-protection (not overridable): {why}"),
            });
        }
        let (learned, degraded) = match self.learned() {
            Ok(l) => (l, None),
            Err(e) => (Vec::new(), Some(e)),
        };
        let args = to_py(&Value::Object(req.arguments.clone()));
        // A server's readOnlyHint is its own claim: it counts only under trust_annotations.
        let hints = self.policy.admitted_hints(&req.server, &req.hints);
        let call = Call {
            client: &self.client,
            server: &req.server,
            tool: &req.tool,
            model: None,
            args: Some(&args),
            hints: &hints,
        };
        let m = evaluate(&self.policy, &call, &learned, &self.env);
        if let Some(e) = &degraded {
            if m.decision == Decision::Allow {
                return Ok(Verdict::Deny {
                    reason: format!("learned choices unusable (fail-closed): {e}"),
                });
            }
        } else if m.decision == Decision::Ask && self.observing() {
            // Observe only turns an Ask into a logged Allow; a Deny (an explicit rule, a
            // learned "always deny", the profile) stays a Deny (owner rule, PR #16/#17).
            return Ok(Verdict::Allow {
                reason: format!(
                    "observe mode, would have {}: {}",
                    m.decision.as_str(),
                    m.reason
                ),
            });
        }
        Ok(match m.decision {
            Decision::Allow => Verdict::Allow { reason: m.reason },
            Decision::Deny => Verdict::Deny { reason: m.reason },
            Decision::Ask => {
                // An approval only counts for the exact call it was issued for.
                if approval.is_some_and(|a| approval_matches(req, a)) {
                    Verdict::Allow {
                        reason: format!("approved by you ({})", m.reason),
                    }
                } else {
                    Verdict::Ask {
                        reason: m.reason,
                        approval_id: new_approval_id(req),
                    }
                }
            }
        })
    }
}

impl DecisionEngine for PolicyEngine {
    fn decide(&self, req: &CallRequest, approval: Option<&str>) -> Result<Verdict, EngineError> {
        let v = self.decide_inner(req, approval)?;
        Ok(match self.clock.as_ref().and_then(ObserveClock::failure) {
            Some(note) => annotate(v, &note),
            None => v,
        })
    }

    fn static_decision(
        &self,
        server: &str,
        tool: &str,
        hints: &[String],
    ) -> Result<StaticVerdict, EngineError> {
        if self.broken.is_some() {
            return Ok(StaticVerdict::Deny);
        }
        let (learned, degraded) = match self.learned() {
            Ok(l) => (l, false),
            Err(_) => (Vec::new(), true),
        };
        let hints = self.policy.admitted_hints(server, hints);
        let call = Call {
            client: &self.client,
            server,
            tool,
            model: None,
            args: None,
            hints: &hints,
        };
        let m = evaluate(&self.policy, &call, &learned, &self.env);
        if self.observing() && !degraded {
            return Ok(StaticVerdict::Allow);
        }
        Ok(match m.decision {
            Decision::Allow if degraded => StaticVerdict::Deny,
            Decision::Allow => StaticVerdict::Allow,
            Decision::Ask => StaticVerdict::Ask,
            Decision::Deny => StaticVerdict::Deny,
        })
    }

    fn hide_denied_tools(&self) -> bool {
        self.policy.hide_denied_tools && !self.observing()
    }

    fn allows_server_request(&self, server: &str, method: &str) -> bool {
        if self.broken.is_some() {
            return false;
        }
        let call = Call {
            client: &self.client,
            server,
            tool: method,
            model: None,
            args: None,
            hints: &[],
        };
        // Only a policy rule that names this method exactly counts: no profile, learned
        // choice, observe mode or wildcard rule (`tool = "*"`) grants it.
        let first = self
            .policy
            .rules
            .iter()
            .find(|r| dos_decision::rule_matches(r, &call, &self.env));
        let m = evaluate(&self.policy, &call, &[], &self.env);
        m.source == Source::Policy
            && m.decision == Decision::Allow
            && first.is_some_and(|r| r.tool == method)
    }

    fn enforcement_off(&self) -> Option<String> {
        if !self.observing() {
            return None;
        }
        self.policy
            .observe_until
            .map(|d| format!("observe mode until {d}"))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    fn req(tool: &str) -> CallRequest {
        CallRequest {
            server: "s".into(),
            tool: tool.into(),
            arguments: serde_json::Map::new(),
            hints: vec!["hint:readonly".into()],
        }
    }

    #[test]
    fn a_broken_policy_denies_every_call_even_an_approved_one() {
        let e = PolicyEngine::from_policy_text("= nope", "p", "c");
        for approval in [None, Some("ask-0000"), Some("")] {
            match e.decide(&req("read_file"), approval).unwrap() {
                Verdict::Deny { reason } => assert!(reason.contains("fail-closed"), "{reason}"),
                v => panic!("{v:?}"),
            }
        }
        assert_eq!(
            e.static_decision("s", "read_file", &[]).unwrap(),
            StaticVerdict::Deny
        );
    }

    #[test]
    fn a_good_policy_is_not_broken() {
        let e = PolicyEngine::from_policy_text("profile = \"open\"", "p", "c");
        assert!(matches!(
            e.decide(&req("write_file"), None).unwrap(),
            Verdict::Allow { .. }
        ));
    }
}
