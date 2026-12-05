//! The gateway engine uses the layered decision (`design/constitution.md`): layer 0 protects
//! the gateway home even in observe mode and over a learned allow; every Ask is typed.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use dos_exec::{CallRequest, DecisionEngine, DeferReason, Verdict};
use dos_gateway::{GatewaySettings, PolicyEngine};
use serde_json::{Map, Value, json};

fn tmp(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("dos-gw-const-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn req(tool: &str, args: Value) -> CallRequest {
    let arguments: Map<String, Value> = match args {
        Value::Object(m) => m,
        _ => Map::new(),
    };
    CallRequest {
        server: "s".into(),
        tool: tool.into(),
        arguments,
        hints: vec![],
    }
}

#[test]
fn control_files_are_denied_in_observe_mode_and_over_a_learned_allow() {
    let home = tmp("l0");
    let learned = home.join("learned.json");
    dos_ui::learned::record(&learned, "s", "write_file", "allow").unwrap();
    for text in ["mode = \"observe\"", "profile = \"open\"", ""] {
        let e = PolicyEngine::from_policy_text(text, "p", "c")
            .with_learned_file(&learned)
            .with_control_home(&home);
        for target in [
            home.join("policy.toml"),
            home.join("keys").join("audit.key"),
            home.join("x").join("..").join("learned.json"),
        ] {
            let r = req("write_file", json!({"path": target.display().to_string()}));
            match e.decide(&r, None).unwrap() {
                Verdict::Deny { reason } => assert!(reason.contains("A0.1"), "{reason}"),
                v => panic!("{text}: {v:?}"),
            }
            // an approval id never unlocks layer 0
            match e
                .decide(&r, Some("ask-0000000000000000-0000000000000000"))
                .unwrap()
            {
                Verdict::Deny { .. } => {}
                v => panic!("{text}: {v:?}"),
            }
        }
        // outside the home the policy and learned choice decide as before
        let elsewhere = tmp("elsewhere").join("a.txt");
        let r = req(
            "write_file",
            json!({"path": elsewhere.display().to_string()}),
        );
        assert!(
            matches!(e.decide(&r, None).unwrap(), Verdict::Allow { .. }),
            "{text}"
        );
    }
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn asks_carry_typed_reasons_and_learned_conflicts_are_rule_conflict() {
    let home = tmp("typed");
    let learned = home.join("learned.json");
    let e = PolicyEngine::from_policy_text("", "p", "c")
        .with_learned_file(&learned)
        .with_control_home(&home);
    let defer = |tool: &str| match e.decide(&req(tool, json!({})), None).unwrap() {
        Verdict::Ask { reason, .. } => reason.defer,
        v => panic!("{tool}: {v:?}"),
    };
    assert_eq!(defer("write_file"), DeferReason::ConsentMissing);
    assert_eq!(defer("frobnicate"), DeferReason::UnknownEffect);
    // client-specific allow and wildcard deny for one call
    std::fs::write(
        &learned,
        r#"{"choices":{"c|s|write_file":"allow","*|s|write_file":"deny"}}"#,
    )
    .unwrap();
    assert_eq!(defer("write_file"), DeferReason::RuleConflict);
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn settings_from_a_home_protect_that_home() {
    let home = tmp("settings");
    let s = GatewaySettings::from_home(&dos_ui::home::Home(home.clone()), "c", "srv").unwrap();
    assert_eq!(s.control_home.as_deref(), Some(home.as_path()));
    let _ = std::fs::remove_dir_all(&home);
}
