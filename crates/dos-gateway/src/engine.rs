//! `PolicyEngine`: the gateway policy (`dos-decision`) as the executor's `DecisionEngine`.

use dos_decision::{
    Call, CivilDate, Decision, FixedEnv, Flavor, GatewayPolicy, Mode, Source, Value as PyValue,
    check_observe_window, evaluate,
};
use dos_exec::{CallRequest, DecisionEngine, EngineError, StaticVerdict, Verdict};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::selfprotect::SelfProtection;

/// Today (UTC) from the host clock.
pub fn today() -> CivilDate {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0));
    CivilDate::from_unix_secs(secs)
}

pub struct PolicyEngine {
    policy: GatewayPolicy,
    client: String,
    env: FixedEnv,
    learned_file: Option<std::path::PathBuf>,
    /// Why the policy could not be loaded; every decision is then `Deny`.
    broken: Option<String>,
    protection: Option<SelfProtection>,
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
        self.policy.mode == Mode::Observe && check_observe_window(&self.policy, today()).is_ok()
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

impl DecisionEngine for PolicyEngine {
    fn decide(&self, req: &CallRequest, approval: Option<&str>) -> Result<Verdict, EngineError> {
        if let Some(reason) = &self.broken {
            return Ok(Verdict::Deny {
                reason: reason.clone(),
            });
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
        } else if self.observing() && m.decision != Decision::Allow {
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
