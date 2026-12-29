//! `PolicyEngine`: the gateway policy (`dos-decision`) as the executor's `DecisionEngine`.

use dos_decision::{
    Call, Decision, FixedEnv, Flavor, GatewayPolicy, Mode, Value as PyValue, evaluate,
};
use dos_exec::{CallRequest, DecisionEngine, EngineError, StaticVerdict, Verdict};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub struct PolicyEngine {
    policy: GatewayPolicy,
    client: String,
    env: FixedEnv,
    learned_file: Option<std::path::PathBuf>,
    /// Why the policy could not be loaded; every decision is then `Deny`.
    broken: Option<String>,
}

impl PolicyEngine {
    /// `client` is the name the policy's `client` globs match (for example `claude-code`).
    pub fn new(policy: GatewayPolicy, client: impl Into<String>) -> Self {
        let flavor = if cfg!(windows) {
            Flavor::Nt
        } else {
            Flavor::Posix
        };
        PolicyEngine {
            policy,
            client: client.into(),
            env: FixedEnv {
                flavor,
                // D-06: an allow-listed snapshot, never the whole process environment.
                vars: crate::hostenv::policy_path_vars(),
            },
            learned_file: None,
            broken: None,
        }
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

    fn observing(&self) -> bool {
        self.policy.mode == Mode::Observe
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

/// The fingerprint an approval is bound to: SHA-256 over the JCS form of
/// `{"client", "server", "tool", "args"}` with `args` round-tripped through strict I-JSON
/// (so `1.0` and `1` are the same call, as they are in the signed payload), first 16 bytes
/// as hex. The one function used both to issue an approval id and to check it.
/// `None` when the arguments are not exact I-JSON: such a call cannot be approved.
pub fn call_fingerprint(client: &str, req: &CallRequest) -> Option<String> {
    use dos_core::canon::{Value as Canon, parse_strict, to_jcs};
    let raw = serde_json::to_vec(&req.arguments).ok()?;
    let args = parse_strict(&raw).ok()?;
    let s = |v: &str| Canon::String(v.to_owned());
    let call = Canon::Object(vec![
        ("client".to_owned(), s(client)),
        ("server".to_owned(), s(&req.server)),
        ("tool".to_owned(), s(&req.tool)),
        ("args".to_owned(), args),
    ]);
    let bytes = to_jcs(&call).ok()?;
    let d = Sha256::digest(&bytes);
    Some(d.iter().take(16).map(|b| format!("{b:02x}")).collect())
}

/// A fresh id for one pending `Ask`: `ask-<call fingerprint>-<nonce>`. The fingerprint binds
/// it to the exact call and client; the nonce (process id, counter, clock, hashed) makes
/// every pending Ask its own record, so one human approval releases exactly one call
/// (RT-GW-02). `None`: the call cannot be bound (see [`call_fingerprint`]).
fn new_approval_id(client: &str, req: &CallRequest) -> Option<String> {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let tag = call_fingerprint(client, req)?;
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let mut h = Sha256::new();
    h.update(std::process::id().to_le_bytes());
    h.update(n.to_le_bytes());
    h.update(nanos.to_le_bytes());
    h.update(tag.as_bytes());
    let nonce: String = h
        .finalize()
        .iter()
        .take(8)
        .map(|b| format!("{b:02x}"))
        .collect();
    Some(format!("ask-{tag}-{nonce}"))
}

/// Whether `id` has the form of an approval id for this exact call. The form alone proves
/// nothing about a human: the trusted path also requires the approval record
/// (`trusted::ApprovalLedger`) and spends the id once.
pub fn approval_matches(client: &str, req: &CallRequest, id: &str) -> bool {
    let Some(tag) = call_fingerprint(client, req) else {
        return false;
    };
    let Some(rest) = id.strip_prefix(&format!("ask-{tag}-")) else {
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
        let (learned, degraded) = match self.learned() {
            Ok(l) => (l, None),
            Err(e) => (Vec::new(), Some(e)),
        };
        let args = to_py(&Value::Object(req.arguments.clone()));
        let call = Call {
            client: &self.client,
            server: &req.server,
            tool: &req.tool,
            model: None,
            args: Some(&args),
            hints: &req.hints,
        };
        let mut m = evaluate(&self.policy, &call, &learned, &self.env);
        if let Some(e) = &degraded {
            if m.decision == Decision::Allow {
                return Ok(Verdict::Deny {
                    reason: format!("learned choices unusable (fail-closed): {e}"),
                });
            }
        } else if self.observing() && m.decision != Decision::Allow {
            // Observe mode never turns a Deny or an Ask into an executed Allow
            // (design/trusted-path.md 6.7): the decision stands, the reason says so.
            eprintln!(
                "decision-os: observe mode is set, but a {} is still enforced",
                m.decision.as_str()
            );
            m.reason = format!(
                "observe mode does not lift a {}: {}",
                m.decision.as_str(),
                m.reason
            );
        }
        Ok(match m.decision {
            Decision::Allow => Verdict::Allow { reason: m.reason },
            Decision::Deny => Verdict::Deny { reason: m.reason },
            Decision::Ask => {
                // An approval only counts for the exact call it was issued for.
                if approval.is_some_and(|a| approval_matches(&self.client, req, a)) {
                    Verdict::Allow {
                        reason: format!("approved by you ({})", m.reason),
                    }
                } else {
                    match new_approval_id(&self.client, req) {
                        Some(approval_id) => Verdict::Ask {
                            reason: m.reason,
                            approval_id,
                        },
                        None => Verdict::Deny {
                            reason: format!(
                                "needs approval, but the arguments are not exact JSON and cannot be bound to one ({})",
                                m.reason
                            ),
                        },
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
        let call = Call {
            client: &self.client,
            server,
            tool,
            model: None,
            args: None,
            hints,
        };
        let m = evaluate(&self.policy, &call, &learned, &self.env);
        // Observe mode does not lift anything here either.
        Ok(match m.decision {
            Decision::Allow if degraded => StaticVerdict::Deny,
            Decision::Allow => StaticVerdict::Allow,
            Decision::Ask => StaticVerdict::Ask,
            Decision::Deny => StaticVerdict::Deny,
        })
    }

    fn hide_denied_tools(&self) -> bool {
        self.policy.hide_denied_tools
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
