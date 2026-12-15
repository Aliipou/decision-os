//! task/decide-tighten (design/decide-tighten.md) through the gateway's `PolicyEngine` and
//! `FileApprovals`. No test touches the user's home: every path is under a fresh temp dir.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::cell::RefCell;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use dos_exec::{Approvals, CallRequest, CancelToken, DecisionEngine, StaticVerdict, Verdict};
use dos_gateway::{FileApprovals, PolicyEngine};
use proptest::prelude::*;
use serde_json::json;

fn tmpdir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("dos-dt-gw-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn req(tool: &str, args: serde_json::Value, hints: &[&str]) -> CallRequest {
    CallRequest {
        server: "s".into(),
        tool: tool.into(),
        arguments: args.as_object().cloned().unwrap_or_default(),
        hints: hints.iter().map(|h| (*h).to_owned()).collect(),
    }
}

fn kind(v: &Verdict) -> &'static str {
    match v {
        Verdict::Allow { .. } => "allow",
        Verdict::Ask { .. } => "ask",
        Verdict::Deny { .. } => "deny",
    }
}

fn engine(policy: &str, lookup: &dyn Fn(&str) -> Option<String>) -> PolicyEngine {
    let p = dos_decision::parse_policy(policy, "policy.toml").unwrap();
    PolicyEngine::with_env_lookup(p, "agent-a", lookup)
}

const POLICY: &str = "[[rule]]\ntool = \"write_file\"\nargs = { path = \"~/secret/*\" }\ndecision = \"deny\"\n\n[[rule]]\ntool = \"write_file\"\nargs = { path = \"/tmp/*\" }\ndecision = \"allow\"\n";

// ------------------------------------------------------------------ item 3

#[test]
fn the_engine_reads_only_home_and_userprofile_and_only_without_paths() {
    let asked = RefCell::new(Vec::<String>::new());
    let _ = engine(POLICY, &|k| {
        asked.borrow_mut().push(k.to_owned());
        Some("/home/u".into())
    });
    let mut seen = asked.borrow().clone();
    seen.sort();
    assert_eq!(seen, vec!["HOME".to_owned(), "USERPROFILE".to_owned()]);
    asked.borrow_mut().clear();
    let with_paths = format!("[paths]\nhome = \"/home/u\"\nuser_profile = \"/home/u\"\n\n{POLICY}");
    let _ = engine(&with_paths, &|k| {
        asked.borrow_mut().push(k.to_owned());
        None
    });
    assert!(asked.borrow().is_empty(), "{:?}", asked.borrow());
}

#[test]
fn a_listed_variable_comes_from_the_policy_not_the_process() {
    let pol = "[paths]\nhome = \"/home/u\"\nuser_profile = \"/home/u\"\nvars = { PROJ = \"/home/u/proj\" }\n\n[[rule]]\ntool = \"write_file\"\nargs = { path = \"/home/u/proj/*\" }\ndecision = \"allow\"\n";
    // the process says PROJ is somewhere else; it is never asked
    let e = engine(pol, &|k| (k == "PROJ").then(|| "/etc".to_owned()));
    let v = e
        .decide(&req("write_file", json!({"path": "$PROJ/a"}), &[]), None)
        .unwrap();
    assert_eq!(kind(&v), "allow", "{v:?}");
    let v = e
        .decide(&req("write_file", json!({"path": "$OTHER/a"}), &[]), None)
        .unwrap();
    assert_eq!(kind(&v), "ask", "{v:?}");
}

#[test]
fn a_pattern_with_an_unset_variable_fails_closed() {
    let pol =
        "[[rule]]\ntool = \"*\"\nargs = { path = \"/data/$NOT_LISTED/*\" }\ndecision = \"deny\"\n";
    let e = engine(pol, &|_| Some("/home/u".into()));
    for tool in ["read_file", "write_file"] {
        match e
            .decide(&req(tool, json!({"path": "/tmp/x"}), &[]), None)
            .unwrap()
        {
            Verdict::Deny { reason } => assert!(reason.contains("[paths]"), "{reason}"),
            v => panic!("{v:?}"),
        }
    }
    assert_eq!(
        e.static_decision("s", "read_file", &[]).unwrap(),
        StaticVerdict::Deny
    );
    // `~` with no home known at all is the same
    let e = engine(POLICY, &|_| None);
    assert_eq!(
        kind(
            &e.decide(&req("write_file", json!({"path": "/tmp/x"}), &[]), None)
                .unwrap()
        ),
        "deny"
    );
    // listing it makes the policy good
    let pol = format!("[paths]\nvars = {{ NOT_LISTED = \"/x\" }}\n\n{pol}");
    let e = engine(&pol, &|_| Some("/home/u".into()));
    assert_eq!(
        kind(
            &e.decide(&req("read_file", json!({"path": "/tmp/x"}), &[]), None)
                .unwrap()
        ),
        "allow"
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// Any process variable other than HOME and USERPROFILE, with any value, changes no verdict.
    #[test]
    fn prop_unrelated_process_variables_change_no_verdict(
        name in "[A-Z_]{1,8}",
        value in prop_oneof![Just("/tmp".to_owned()), Just("/etc".to_owned()), Just("..".to_owned()), "[a-z/.]{0,8}"],
        path in prop_oneof![
            Just("/tmp/x"), Just("/etc/x"), Just("~/secret/k"), Just("$X/y"), Just("/tmp/$X"),
            Just("%X%/y"), Just("${X}/y"), Just("/tmp/a/../b"),
        ],
    ) {
        prop_assume!(name != "HOME" && name != "USERPROFILE");
        let base = |k: &str| matches!(k, "HOME" | "USERPROFILE").then(|| "/home/u".to_owned());
        let path = path.replace('X', &name);
        let r = req("write_file", json!({"path": path}), &[]);
        let plain = engine(POLICY, &base).decide(&r, None).unwrap();
        let changed = engine(POLICY, &|k| if k == name { Some(value.clone()) } else { base(k) })
            .decide(&r, None)
            .unwrap();
        prop_assert_eq!(kind(&plain), kind(&changed));
    }
}

// ------------------------------------------------------------------ items 2 and 4

#[test]
fn a_readonly_hint_does_not_allow_an_unknown_tool() {
    let e = engine("profile = \"balanced\"", &|_| None);
    let v = e
        .decide(&req("frobnicate", json!({}), &["hint:readonly"]), None)
        .unwrap();
    assert_eq!(kind(&v), "ask", "{v:?}");
    assert_eq!(
        e.static_decision("s", "frobnicate", &["hint:readonly".into()])
            .unwrap(),
        StaticVerdict::Ask
    );
    let e = engine("profile = \"open\"", &|_| None);
    let v = e.decide(&req("frobnicate", json!({}), &[]), None).unwrap();
    assert_eq!(kind(&v), "ask", "{v:?}");
}

#[test]
fn a_dotdot_path_asks_through_the_engine() {
    let e = engine(POLICY, &|_| Some("/home/u".into()));
    let v = e
        .decide(
            &req("write_file", json!({"path": "/tmp/link/../x"}), &[]),
            None,
        )
        .unwrap();
    assert_eq!(kind(&v), "ask", "{v:?}");
    let v = e
        .decide(&req("write_file", json!({"path": "/tmp/x"}), &[]), None)
        .unwrap();
    assert_eq!(kind(&v), "allow", "{v:?}");
    let v = e
        .decide(
            &req(
                "write_file",
                json!({"path": "/tmp/../home/u/secret/k"}),
                &[],
            ),
            None,
        )
        .unwrap();
    assert_eq!(kind(&v), "deny", "{v:?}");
}

// ------------------------------------------------------------------ item 1

#[test]
fn file_approvals_write_the_client_into_the_record() {
    let dir = tmpdir("client");
    let fa = Arc::new(FileApprovals::new(&dir, Duration::from_secs(5)).with_client("agent-a"));
    let fa2 = fa.clone();
    let t = std::thread::spawn(move || {
        fa2.wait(
            &req("write_file", json!({}), &[]),
            "ask-00ff",
            "asks",
            &CancelToken::new(),
        )
    });
    let deadline = Instant::now() + Duration::from_secs(5);
    let p = loop {
        if let Some(p) = dos_ui::approvals::pending(&dir).into_iter().next() {
            break p;
        }
        assert!(Instant::now() < deadline, "no pending record");
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(p.client, "agent-a");
    let r = dos_ui::approvals::resolve_for(&dir, &p.id, false).unwrap();
    assert_eq!(
        (r.client.as_str(), r.server.as_str(), r.tool.as_str()),
        ("agent-a", "s", "write_file")
    );
    let _ = t.join().unwrap();
}

#[test]
fn another_agents_always_allow_is_not_a_grant() {
    let dir = tmpdir("learned");
    let path = dir.join("learned.json");
    dos_ui::learned::record_for(&path, "agent-b", "s", "write_file", "allow").unwrap();
    let e = engine("", &|_| None).with_learned_file(&path);
    let v = e
        .decide(&req("write_file", json!({"path": "/tmp/x"}), &[]), None)
        .unwrap();
    assert_eq!(kind(&v), "ask", "{v:?}");
    dos_ui::learned::record_for(&path, "agent-a", "s", "write_file", "allow").unwrap();
    let v = e
        .decide(&req("write_file", json!({"path": "/tmp/x"}), &[]), None)
        .unwrap();
    assert_eq!(kind(&v), "allow", "{v:?}");
}
