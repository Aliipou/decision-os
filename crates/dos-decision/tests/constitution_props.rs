//! Property tests for layer precedence (`design/constitution.md`, test plan).
//!
//! For random owner policies (layer 1), random learned choices (layer 2) and random calls,
//! some of which name the gateway's control files (layer 0), the layered result is never
//! more permissive than the most restrictive higher layer:
//! - layer 0 denies: the result is Deny, whatever layers 1 and 2 say;
//! - layer 1 denies: the result is Deny;
//! - layer 1 asks: the result is Allow only through a positive learned `allow` for this call
//!   (the owner's recorded answer) with no learned `deny`; otherwise Ask or Deny;
//! - closed world: an Allow always has a positive derivation (a layer-1 grant, or a learned
//!   allow on a layer-1 Ask); missing or unrecognized learned values never grant.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use dos_core::defer::DeferReason;
use dos_core::verdict::Verdict;
use dos_decision::{
    Call, ControlPaths, Decision, FixedEnv, Flavor, Layer, Value, decide, evaluate, parse_policy,
    select_permissible,
};
use proptest::prelude::*;

fn env() -> FixedEnv {
    FixedEnv {
        flavor: Flavor::Posix,
        vars: vec![("HOME".into(), "/home/u".into())],
    }
}

const SERVERS: [&str; 3] = ["fs", "git", "*"];
const RULE_TOOLS: [&str; 5] = ["read_file", "write_file", "rm", "*", "frobnicate"];
const CALL_TOOLS: [&str; 4] = ["read_file", "write_file", "rm", "frobnicate"];
const DECISIONS: [&str; 3] = ["allow", "ask", "deny"];
const PATTERNS: [&str; 4] = [
    "/home/u/projects/*",
    "*",
    "/etc/*",
    "/home/u/.decision-os/*",
];
const PROFILES: [&str; 3] = ["strict", "balanced", "open"];
const LEARNED_VALUES: [&str; 5] = ["allow", "deny", "maybe", "ALLOW", ""];
const PATHS: [&str; 6] = [
    "/home/u/projects/a.txt",
    "/etc/passwd",
    "/home/u/.decision-os/policy.toml",
    "~/.decision-os/learned.json",
    "/home/u/projects/../.decision-os/keys/audit.key",
    "file:///home/u/.decision-os/audit.jsonl",
];
/// Indexes into PATHS that name the control files.
const CONTROL_FROM: usize = 2;

fn strictness(d: Decision) -> u8 {
    match d {
        Decision::Allow => 0,
        Decision::Ask => 1,
        Decision::Deny => 2,
    }
}

prop_compose! {
    fn rule()(s in 0..3usize, t in 0..5usize, d in 0..3usize, a in proptest::option::of(0..4usize)) -> String {
        let mut r = format!(
            "[[rule]]\nserver = \"{}\"\ntool = \"{}\"\ndecision = \"{}\"\n",
            SERVERS[s], RULE_TOOLS[t], DECISIONS[d]
        );
        if let Some(a) = a {
            r.push_str(&format!("args = {{ path = \"{}\" }}\n", PATTERNS[a]));
        }
        r
    }
}

prop_compose! {
    fn policy_text()(p in 0..3usize, observe in any::<bool>(), rules in proptest::collection::vec(rule(), 0..6)) -> String {
        let mode = if observe { "observe" } else { "enforce" };
        format!("profile = \"{}\"\nmode = \"{mode}\"\n{}", PROFILES[p], rules.concat())
    }
}

prop_compose! {
    fn learned()(entries in proptest::collection::vec((any::<bool>(), 0..2usize, 0..4usize, 0..5usize), 0..6)) -> Vec<(String, String)> {
        entries.into_iter().map(|(any_client, s, t, v)| {
            let client = if any_client { "*" } else { "c" };
            (
                format!("{client}|{}|{}", ["fs", "git"][s], CALL_TOOLS[t]),
                LEARNED_VALUES[v].to_string(),
            )
        }).collect()
    }
}

fn args_for(i: usize) -> Value {
    Value::Object(vec![("path".into(), Value::Str(PATHS[i].into()))])
}

/// The learned values that apply to this call (exact keys only, last entry per key).
fn learned_for(server: &str, tool: &str, learned: &[(String, String)]) -> Vec<String> {
    [format!("c|{server}|{tool}"), format!("*|{server}|{tool}")]
        .iter()
        .filter_map(|k| {
            learned
                .iter()
                .rev()
                .find(|(x, _)| x == k)
                .map(|(_, v)| v.clone())
        })
        .collect()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4000))]

    #[test]
    fn never_more_permissive_than_the_most_restrictive_higher_layer(
        text in policy_text(), learned in learned(), s in 0..2usize, t in 0..4usize, a in 0..6usize,
        own_client in 0..6usize, own_any in 0..6usize,
    ) {
        let e = env();
        let cp = ControlPaths::new("/home/u/.decision-os", &e);
        let p = parse_policy(&text, "p").unwrap();
        let args = args_for(a);
        let server = ["fs", "git"][s];
        let tool = CALL_TOOLS[t];
        // Learned facts for this exact call (both keys), so allow/deny/conflict/garbage on the
        // call itself are exercised in most cases, not only by chance. 5 means no entry.
        let mut learned = learned;
        for (client, v) in [("c", own_client), ("*", own_any)] {
            if let Some(val) = LEARNED_VALUES.get(v) {
                learned.push((format!("{client}|{server}|{tool}"), (*val).to_string()));
            }
        }
        let call = Call { client: "c", server, tool, model: None, args: Some(&args), hints: &[] };
        let l1 = evaluate(&p, &call, &[], &e).decision;
        let d = decide(&p, &call, &learned, &cp, &e);
        let mine = learned_for(server, tool, &learned);
        let has_allow = mine.iter().any(|v| v == "allow");
        let has_deny = mine.iter().any(|v| v == "deny");

        // Layer 0: nothing overrides an axiom.
        if a >= CONTROL_FROM {
            prop_assert_eq!(d.decision, Decision::Deny);
            prop_assert_eq!(d.layer, Layer::Axioms);
            return Ok(());
        }
        // Layer 1 deny: learned can never allow (or ask about) what the owner denies.
        if l1 == Decision::Deny {
            prop_assert_eq!(d.decision, Decision::Deny);
        }
        // Less strict than layer 1 only through a positive learned allow on a layer-1 Ask.
        if strictness(d.decision) < strictness(l1) {
            prop_assert_eq!(l1, Decision::Ask);
            prop_assert_eq!(d.decision, Decision::Allow);
            prop_assert_eq!(d.layer, Layer::Learned);
            prop_assert!(has_allow && !has_deny);
        }
        // Closed world: every Allow has a positive derivation.
        if d.decision == Decision::Allow {
            prop_assert!(
                (l1 == Decision::Allow && !has_deny) || (l1 == Decision::Ask && has_allow && !has_deny)
            );
        }
        // Learned facts that disagree are never resolved to allow.
        if has_allow && has_deny && l1 != Decision::Deny {
            prop_assert_eq!(d.decision, Decision::Ask);
            prop_assert_eq!(d.defer, Some(DeferReason::RuleConflict));
        }
        // Every Ask carries a typed reason; nothing else does.
        prop_assert_eq!(d.defer.is_some(), d.decision == Decision::Ask);
    }

    #[test]
    fn layer0_denies_control_files_for_every_policy_and_learned_set(
        text in policy_text(), learned in learned(), s in 0..2usize, t in 0..4usize, a in CONTROL_FROM..6usize,
    ) {
        let e = env();
        let cp = ControlPaths::new("/home/u/.decision-os", &e);
        let p = parse_policy(&text, "p").unwrap();
        // The most permissive learned set possible for this call, on top of the random one.
        let mut learned = learned;
        let tool = CALL_TOOLS[t];
        let server = ["fs", "git"][s];
        learned.push((format!("*|{server}|{tool}"), "allow".into()));
        learned.push((format!("c|{server}|{tool}"), "allow".into()));
        let args = args_for(a);
        let call = Call { client: "c", server, tool, model: None, args: Some(&args), hints: &[] };
        let d = decide(&p, &call, &learned, &cp, &e);
        prop_assert_eq!(d.decision, Decision::Deny);
        prop_assert_eq!(d.layer, Layer::Axioms);
    }

    #[test]
    fn select_permissible_never_picks_a_refused_option(vs in proptest::collection::vec(0..5usize, 0..8)) {
        let opts: Vec<Verdict> = vs.into_iter().map(|i| Verdict::ALL[i]).collect();
        match select_permissible(&opts) {
            Ok(i) => {
                prop_assert!(opts[i].is_permitting());
                prop_assert!(opts[..i].iter().all(|v| !v.is_permitting()));
            }
            Err(r) => {
                prop_assert_eq!(r, DeferReason::NoPermissibleOption);
                prop_assert!(opts.iter().all(|v| !v.is_permitting()));
            }
        }
    }
}
