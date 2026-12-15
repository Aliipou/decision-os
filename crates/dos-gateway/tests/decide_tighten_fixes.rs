//! task/decide-tighten red-team fixes (RT-TIGHTEN-01, RT-TIGHTEN-02) through the gateway.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::PathBuf;

use dos_exec::{CallRequest, DecisionEngine, Verdict};
use dos_gateway::{GatewaySettings, PolicyEngine, build_proxy};
use serde_json::json;

fn tmpdir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("dos-dt-fix-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// RT-TIGHTEN-01: an empty HOME/USERPROFILE from the process does not turn `~/secret/*` into
/// `/secret/*`: the engine fails closed.
#[test]
fn an_empty_process_home_fails_closed() {
    let p = dos_decision::parse_policy(
        "profile = \"open\"\n[[rule]]\ntool = \"write_file\"\nargs = { path = \"~/secret/*\" }\ndecision = \"deny\"\n",
        "p",
    )
    .unwrap();
    for home in ["", "  ", "relative"] {
        let e = PolicyEngine::with_env_lookup(p.clone(), "agent-a", &|_| Some(home.to_owned()));
        let r = CallRequest {
            server: "s".into(),
            tool: "write_file".into(),
            arguments: json!({"path": "/home/u/secret/x"})
                .as_object()
                .cloned()
                .unwrap(),
            hints: vec![],
        };
        match e.decide(&r, None).unwrap() {
            Verdict::Deny { reason } => assert!(reason.contains("[paths]"), "{reason}"),
            v => panic!("{home:?}: {v:?}"),
        }
    }
}

/// RT-TIGHTEN-02: a gateway refuses to start without a real client name.
#[test]
fn a_gateway_without_a_client_name_refuses_to_start() {
    let home = dos_ui::home::Home(tmpdir("noclient"));
    for client in ["", "   ", "*"] {
        let s = GatewaySettings::from_home(&home, client, "srv").unwrap();
        let err = build_proxy(s)
            .err()
            .unwrap_or_else(|| panic!("{client:?} started"));
        assert!(err.contains("client"), "{err}");
    }
    let s = GatewaySettings::from_home(&home, "agent-a", "srv").unwrap();
    assert!(build_proxy(s).is_ok());
}
