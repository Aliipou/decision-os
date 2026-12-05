//! The constitution layers (`design/constitution.md`).
//!
//! Layer 0: axioms compiled in here, never read from disk, never overridden. Layer 1: the
//! owner's policy ([`crate::evaluate`] with no learned choices). Layer 2: learned choices,
//! subordinate to layer 1. [`decide`] runs layer 0 on the call, then layer 1, and lets
//! layer 2 act only where layer 1 leaves room: a lower layer never overrides a higher one.
//!
//! Closed world: an Allow is only ever a positive derivation (a layer-1 grant, or a learned
//! `allow` answering a layer-1 Ask). A missing or unrecognized fact never grants.
//!
//! Pure: no file, process or clock access.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use dos_core::defer::DeferReason;
use dos_core::verdict::Verdict;

use crate::eval::{Call, Source, evaluate, learned_key};
use crate::path::{PathEnv, normalize_path};
use crate::policy::{Decision, GatewayPolicy};
use crate::py::Value;

/// The compiled-in axioms, as `(id, text)`.
pub const AXIOMS: [(&str, &str); 4] = [
    (
        "A0.1",
        "no agent call may touch the gateway's control files (the gateway home)",
    ),
    (
        "A0.2",
        "observe mode, profiles, approvals and learned choices cannot suspend layer 0",
    ),
    (
        "A0.3",
        "a learned choice never overrides a policy deny; it only answers a policy ask, and disagreeing choices are DEFER rule_conflict",
    ),
    (
        "A0.4",
        "when no option is permissible the answer is DEFER no_permissible_option",
    ),
];

/// The gateway home as layer 0 sees it.
#[derive(Clone, Debug, Default)]
pub struct ControlPaths {
    /// `normalize_path(home)`, lowercased; empty means no home (nothing protected).
    root: String,
    /// The home's last path component, lowercased (`.decision-os`).
    name: String,
}

fn components(s: &str) -> impl Iterator<Item = &str> {
    s.split(['/', '\\']).filter(|c| !c.is_empty())
}

impl ControlPaths {
    pub fn new(home: &str, env: &dyn PathEnv) -> ControlPaths {
        let root = normalize_path(home, env)
            .to_lowercase()
            .trim_end_matches('/')
            .to_string();
        let name = components(&root).last().unwrap_or("").to_string();
        ControlPaths { root, name }
    }

    /// No protected home (for tests and the explicit-path `proxy` command).
    pub fn none() -> ControlPaths {
        ControlPaths::default()
    }

    /// Whether the string `s` names something inside the home: its normalized form is the
    /// home or under it, or any of its path components is the home's own name.
    pub fn covers(&self, s: &str, env: &dyn PathEnv) -> bool {
        if self.root.is_empty() {
            return false;
        }
        let n = normalize_path(s, env).to_lowercase();
        if n == self.root || n.starts_with(&format!("{}/", self.root)) {
            return true;
        }
        !self.name.is_empty() && components(&n).any(|c| c == self.name)
    }
}

/// The first string (member name or leaf, at any depth) of `v` inside the home.
pub fn touches_control<'a>(v: &'a Value, cp: &ControlPaths, env: &dyn PathEnv) -> Option<&'a str> {
    match v {
        Value::Str(s) => cp.covers(s, env).then_some(s.as_str()),
        Value::Array(items) => items.iter().find_map(|x| touches_control(x, cp, env)),
        Value::Object(members) => members.iter().find_map(|(k, x)| {
            if cp.covers(k, env) {
                Some(k.as_str())
            } else {
                touches_control(x, cp, env)
            }
        }),
        _ => None,
    }
}

/// Which layer decided.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Layer {
    Axioms,
    Policy,
    Learned,
}

impl Layer {
    pub const fn number(self) -> u8 {
        match self {
            Layer::Axioms => 0,
            Layer::Policy => 1,
            Layer::Learned => 2,
        }
    }
}

/// The layered decision for one call.
#[derive(Clone, Debug, PartialEq)]
pub struct Layered {
    pub decision: Decision,
    /// Set exactly when `decision` is `Ask` (a DEFER on the lattice).
    pub defer: Option<DeferReason>,
    pub layer: Layer,
    pub reason: String,
    pub purpose: String,
    pub redact: Vec<String>,
    pub source: Source,
}

/// The learned choices that apply to `call`, last entry per key, client key first.
fn learned_for(call: &Call<'_>, learned: &[(String, String)]) -> Vec<Decision> {
    let mut out = Vec::new();
    for key in [
        learned_key(call.client, call.server, call.tool),
        learned_key("*", call.server, call.tool),
    ] {
        let v = learned
            .iter()
            .rev()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| v.as_str());
        match v {
            Some("allow") => out.push(Decision::Allow),
            Some("deny") => out.push(Decision::Deny),
            _ => {}
        }
    }
    out
}

/// Layer 0, then layer 1, then layer 2 where layer 1 lets it act.
///
/// Guarantees (property-tested in `tests/constitution_props.rs`):
/// - a call touching the control files is `Deny` whatever layers 1 and 2 say;
/// - if layer 1 alone is `Deny`, the result is `Deny`;
/// - the result is less strict than layer 1 only when layer 1 is `Ask` and the learned
///   choices for the call are all `allow` (the owner's recorded answer to that Ask);
/// - learned choices that disagree are `Ask` with `rule_conflict`.
pub fn decide(
    policy: &GatewayPolicy,
    call: &Call<'_>,
    learned: &[(String, String)],
    control: &ControlPaths,
    env: &dyn PathEnv,
) -> Layered {
    let l1 = evaluate(policy, call, &[], env);
    if let Some(hit) = call.args.and_then(|a| touches_control(a, control, env)) {
        return Layered {
            decision: Decision::Deny,
            defer: None,
            layer: Layer::Axioms,
            reason: format!(
                "layer 0 (A0.1): the call names the gateway's own control files ({})",
                clip(hit)
            ),
            purpose: l1.purpose,
            redact: Vec::new(),
            source: Source::Policy,
        };
    }
    let policy_ask_reason = |l1: &crate::eval::Match| {
        if l1.source == Source::Profile && l1.purpose.ends_with(":unknown") {
            DeferReason::UnknownEffect
        } else {
            DeferReason::ConsentMissing
        }
    };
    if l1.decision == Decision::Deny {
        return Layered {
            decision: Decision::Deny,
            defer: None,
            layer: Layer::Policy,
            reason: l1.reason,
            purpose: l1.purpose,
            redact: Vec::new(),
            source: l1.source,
        };
    }
    let choices = learned_for(call, learned);
    let has_allow = choices.contains(&Decision::Allow);
    let has_deny = choices.contains(&Decision::Deny);
    let learned_reason = |d: Decision| {
        format!(
            "you chose 'always {}' for {}/{}",
            d.as_str(),
            call.server,
            call.tool
        )
    };
    if has_allow && has_deny {
        return Layered {
            decision: Decision::Ask,
            defer: Some(DeferReason::RuleConflict),
            layer: Layer::Learned,
            reason: format!(
                "remembered choices disagree for {}/{} (always allow and always deny)",
                call.server, call.tool
            ),
            purpose: l1.purpose,
            redact: l1.redact,
            source: Source::Learned,
        };
    }
    if has_deny {
        return Layered {
            decision: Decision::Deny,
            defer: None,
            layer: Layer::Learned,
            reason: learned_reason(Decision::Deny),
            purpose: l1.purpose,
            redact: Vec::new(),
            source: Source::Learned,
        };
    }
    if has_allow && l1.decision == Decision::Ask {
        return Layered {
            decision: Decision::Allow,
            defer: None,
            layer: Layer::Learned,
            reason: learned_reason(Decision::Allow),
            purpose: l1.purpose,
            redact: l1.redact,
            source: Source::Learned,
        };
    }
    let defer = (l1.decision == Decision::Ask).then(|| policy_ask_reason(&l1));
    Layered {
        decision: l1.decision,
        defer,
        layer: Layer::Policy,
        reason: l1.reason,
        purpose: l1.purpose,
        redact: l1.redact,
        source: l1.source,
    }
}

fn clip(s: &str) -> String {
    let mut out: String = s.chars().take(120).collect();
    if out.len() < s.len() {
        out.push_str("...");
    }
    out
}

/// A0.4: pick the first permitting option in the caller's order of preference. When no
/// option is permitting (or there is none) the answer is DEFER `no_permissible_option`:
/// never the least restrictive refused option.
pub fn select_permissible(options: &[Verdict]) -> Result<usize, DeferReason> {
    options
        .iter()
        .position(|v| v.is_permitting())
        .ok_or(DeferReason::NoPermissibleOption)
}
