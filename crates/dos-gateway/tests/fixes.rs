//! Fixes for the gateway red-team findings (RT-GW-01, RT-GW-02). Throwaway temp dirs only.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use dos_exec::{CallRequest, DecisionEngine, StaticVerdict, Verdict};
use dos_gateway::PolicyEngine;

fn req(tool: &str, n: u32) -> CallRequest {
    let mut arguments = serde_json::Map::new();
    // E46 (owner decision 2026-12-29): the placeholder key was `n`; `limit` is a known-safe
    // key with the same role, so a balanced read with it still runs.
    arguments.insert("limit".into(), n.into());
    CallRequest {
        server: "s".into(),
        tool: tool.into(),
        arguments,
        hints: vec![],
    }
}

fn tmp(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("dos-gw-fix-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn ask_id(e: &PolicyEngine, r: &CallRequest) -> String {
    match e.decide(r, None).unwrap() {
        Verdict::Ask { approval_id, .. } => approval_id,
        v => panic!("{v:?}"),
    }
}

#[test]
fn every_pending_ask_gets_its_own_id_bound_to_the_call() {
    let e = PolicyEngine::from_policy_text("", "p", "c");
    let a = req("write_file", 1);
    let (i1, i2) = (ask_id(&e, &a), ask_id(&e, &a));
    assert_ne!(i1, i2, "two identical asks shared an id");
    assert!(dos_ui::approvals::valid_id(&i1));
    for id in [&i1, &i2] {
        assert!(matches!(
            e.decide(&a, Some(id)).unwrap(),
            Verdict::Allow { .. }
        ));
    }
    // an id issued for another call, or a made-up one, never unlocks this call
    let other = ask_id(&e, &req("write_file", 2));
    for bad in [other.as_str(), "ask-0000", "", "ask-x-y"] {
        assert!(
            matches!(e.decide(&a, Some(bad)).unwrap(), Verdict::Ask { .. }),
            "{bad}"
        );
    }
}

#[test]
fn missing_learned_file_is_no_choices_and_a_valid_one_still_applies() {
    let dir = tmp("missing");
    let path = dir.join("learned.json");
    let e = PolicyEngine::from_policy_text("profile = \"open\"", "p", "c").with_learned_file(&path);
    assert!(matches!(
        e.decide(&req("read_file", 0), None).unwrap(),
        Verdict::Allow { .. }
    ));
    dos_ui::learned::record(&path, "s", "read_file", "deny").unwrap();
    assert!(matches!(
        e.decide(&req("read_file", 0), None).unwrap(),
        Verdict::Deny { .. }
    ));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn corrupt_learned_file_denies_every_call_even_static_ones() {
    let dir = tmp("corrupt");
    let path = dir.join("learned.json");
    let e = PolicyEngine::from_policy_text("profile = \"open\"", "p", "c").with_learned_file(&path);
    for bytes in [
        b"garbage".to_vec(),
        b"\xEF\xBB\xBF{\"choices\":{}}".to_vec(),
        b"{}".to_vec(),
        format!("{{\"choices\":{{}}}}{}", " ".repeat(1_100_000)).into_bytes(),
    ] {
        std::fs::write(&path, bytes).unwrap();
        match e.decide(&req("anything", 0), None).unwrap() {
            Verdict::Deny { reason } => assert!(reason.contains("fail-closed"), "{reason}"),
            v => panic!("{v:?}"),
        }
        assert_eq!(
            e.static_decision("s", "anything", &[]).unwrap(),
            StaticVerdict::Deny
        );
    }
    // a directory where the file should be is unreadable too
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    assert!(matches!(
        e.decide(&req("x", 0), None).unwrap(),
        Verdict::Deny { .. }
    ));
    let _ = std::fs::remove_dir_all(&dir);
}

/// With a corrupt learned file a call the policy would Ask about still asks a human (the
/// pinned e2e behaviour); it is never allowed without one, and observe mode does not apply.
#[test]
fn corrupt_learned_file_still_asks_where_the_policy_asks_and_ignores_observe() {
    let dir = tmp("degraded");
    let path = dir.join("learned.json");
    std::fs::write(&path, "{ not json").unwrap();
    let e = PolicyEngine::from_policy_text("", "p", "c").with_learned_file(&path);
    assert!(matches!(
        e.decide(&req("write_file", 0), None).unwrap(),
        Verdict::Ask { .. }
    ));
    let o = PolicyEngine::from_policy_text("mode = \"observe\"", "p", "c").with_learned_file(&path);
    assert!(matches!(
        o.decide(&req("read_file", 0), None).unwrap(),
        Verdict::Deny { .. }
    ));
    let _ = std::fs::remove_dir_all(&dir);
}
