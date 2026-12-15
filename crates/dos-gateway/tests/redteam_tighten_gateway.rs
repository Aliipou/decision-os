//! Red team for task/decide-tighten. Each test fails on 6db6bb3.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use dos_exec::{Approvals, CallRequest, CancelToken, DecisionEngine, Verdict};
use dos_gateway::{FileApprovals, PolicyEngine};
use serde_json::json;

fn tmpdir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("dos-rt-tighten-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn req(tool: &str, args: serde_json::Value) -> CallRequest {
    CallRequest {
        server: "s".into(),
        tool: tool.into(),
        arguments: args.as_object().cloned().unwrap_or_default(),
        hints: vec![],
    }
}

/// RT-TIGHTEN-01: `[paths] home = ""` (or an empty user_profile) is accepted. `~` then expands
/// to the root, so a deny rule on `~/secret/*` silently becomes `/secret/*` and the real
/// `/home/u/secret/x` is allowed. An empty home must be a policy error (deny all) or must not
/// lose the deny.
#[test]
fn empty_home_in_paths_does_not_silently_drop_a_home_deny_rule() {
    let pol = "profile = \"open\"\n[paths]\nhome = \"\"\nuser_profile = \"\"\n\n[[rule]]\ntool = \"write_file\"\nargs = { path = \"~/secret/*\" }\ndecision = \"deny\"\n";
    let p = dos_decision::parse_policy(pol, "p");
    let Ok(p) = p else { return }; // refusing the policy is a valid fix
    let e = PolicyEngine::with_env_lookup(p, "agent-a", &|_| None);
    for path in ["/home/u/secret/x", "C:/Users/u/secret/x"] {
        let v = e
            .decide(&req("write_file", json!({ "path": path })), None)
            .unwrap();
        assert!(
            !matches!(v, Verdict::Allow { .. }),
            "{path}: deny rule on ~/secret/* was lost with an empty home: {v:?}"
        );
    }
}

/// RT-TIGHTEN-02: a gateway started with `--client ""` writes approval records with no
/// `client`, and the resolver then records the "always" choice with the legacy `*` key, which
/// grants every agent. The change refuses `""` in `record_for`, but the gateway itself still
/// produces the legacy-shaped record.
#[test]
fn an_empty_client_gateway_cannot_mint_an_all_agents_always_choice() {
    let dir = tmpdir("emptyclient");
    let fa = Arc::new(FileApprovals::new(&dir, Duration::from_secs(5)).with_client(""));
    let fa2 = fa.clone();
    let t = std::thread::spawn(move || {
        fa2.wait(
            &req("write_file", json!({})),
            "ask-00ff",
            "asks",
            &CancelToken::new(),
        )
    });
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if !dos_ui::approvals::pending(&dir).is_empty() {
            break;
        }
        assert!(Instant::now() < deadline, "no pending record");
        std::thread::sleep(Duration::from_millis(10));
    }
    let r = dos_ui::approvals::resolve_for(&dir, "ask-00ff", true).unwrap();
    let _ = t.join();
    let learned = dir.join("learned.json");
    let res = dos_ui::learned::remember(&learned, &r, "allow");
    let keys: Vec<String> = dos_ui::learned::load(&learned)
        .into_iter()
        .map(|(k, _)| k)
        .collect();
    assert!(
        res.is_err() && keys.iter().all(|k| !k.starts_with("*|")),
        "a current gateway minted an all-agents choice: res={res:?} keys={keys:?}"
    );
}
