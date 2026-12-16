//! The closed-world decision the live gateway uses (task/decide-tighten,
//! design/decide-tighten.md, design/theory-gap.md F1 and F8).
//!
//! [`evaluate`] stays the oracle-parity reference replayed by the conformance vectors.
//! [`evaluate_closed`] wraps it and only ever moves a verdict toward Ask: it never turns an Ask
//! or a Deny into an Allow.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::eval::{Call, Match, ToolKind, classify_tool, evaluate};
use crate::path::{PathEnv, has_parent_segment, is_pathlike, undefined_vars};
use crate::policy::{Decision, GatewayPolicy};
use crate::py::Value;

/// Hints a server supplies that would move a call toward allow. They are data, not a grant.
fn upgrades(hint: &str) -> bool {
    hint.eq_ignore_ascii_case("hint:readonly")
}

/// The first string anywhere in `v` with a `..` segment.
fn dotdot_leaf<'a>(v: &'a Value, env: &dyn PathEnv) -> Option<&'a str> {
    match v {
        Value::Str(s) => has_parent_segment(s, env).then_some(s.as_str()),
        Value::Array(items) => items.iter().find_map(|x| dotdot_leaf(x, env)),
        Value::Object(members) => members.iter().find_map(|(_, x)| dotdot_leaf(x, env)),
        _ => None,
    }
}

/// [`evaluate`] with closed-world defaults:
///
/// 1. a server's `hint:readonly` is dropped before classification, so it cannot upgrade an
///    unclassified tool to a read;
/// 2. a profile never allows a tool whose own name is unclassified (`open` included): Ask;
/// 3. an Allow (rule, learned choice or profile) for a call with a `..` segment in any string
///    argument becomes Ask (a symlink before the `..` can point anywhere).
///
/// Learned choices are looked up by [`evaluate`] for the caller's own client key (and the
/// legacy all-agents `*` key, ESCALATION.md E17); another agent's key is never consulted.
pub fn evaluate_closed(
    policy: &GatewayPolicy,
    call: &Call<'_>,
    learned: &[(String, String)],
    env: &dyn PathEnv,
) -> Match {
    let hints: Vec<String> = call
        .hints
        .iter()
        .filter(|h| !upgrades(h))
        .cloned()
        .collect();
    let sanitized = Call {
        hints: &hints,
        ..*call
    };
    let mut m = evaluate(policy, &sanitized, learned, env);
    if m.decision != Decision::Allow {
        return m;
    }
    if m.source == crate::eval::Source::Profile
        && classify_tool(call.tool, &[]) == ToolKind::Unknown
    {
        m.decision = Decision::Ask;
        m.reason = format!(
            "{} is unclassified; no profile allows an unknown tool without a rule (closed world)",
            call.tool
        );
        return m;
    }
    if let Some(leaf) = call.args.and_then(|a| dotdot_leaf(a, env)) {
        m.decision = Decision::Ask;
        m.reason = format!(
            "an argument ({leaf}) has a '..' segment, which may cross a symlink; it is never allowed without you ({})",
            m.reason
        );
    }
    m
}

/// Rule path patterns that use a variable (or `~`) the path environment does not define. Such a
/// pattern would silently never match; the gateway treats a non-empty list as a policy error
/// (every call denied), so a deny rule is never lost to a missing variable.
pub fn undefined_path_vars(policy: &GatewayPolicy, env: &dyn PathEnv) -> Vec<String> {
    let mut out = Vec::new();
    for rule in &policy.rules {
        for (name, pats) in &rule.args {
            for p in pats {
                if !is_pathlike(p) {
                    continue;
                }
                let missing = undefined_vars(p, env);
                if !missing.is_empty() {
                    out.push(format!(
                        "rule {} argument {name}: pattern {p} uses {} not set in [paths]",
                        rule.index,
                        missing.join(", ")
                    ));
                }
            }
        }
    }
    out
}
