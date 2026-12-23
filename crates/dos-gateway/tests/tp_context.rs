//! S3-2(d) (PR #17 verifier): hints change the policy's answer, so the decision binds them
//! (`context_digest`). A ticket minted under some hints is refused by the PEP for a call
//! made with other hints, and runs for the hints it was minted under.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::{Path, PathBuf};
use std::sync::Arc;

use dos_exec::MediationRefusal;
use dos_gateway::trusted::{TrustedPath, kernel_dir};
use dos_gateway::{PolicyEngine, open_audit};
use dos_kernel::Target;
use serde_json::{Map, Value, json};

const SECRET: [u8; 32] = [5u8; 32];

fn tmpdir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("dos-tpx-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn open(root: &Path) -> TrustedPath {
    let audit = root.join("audit.jsonl");
    let sink = open_audit(&audit, &SECRET, Some(&root.join("audit.lock"))).unwrap();
    let engine = PolicyEngine::from_policy_text("profile = \"open\"\n", "p", "test");
    TrustedPath::open(&kernel_dir(&audit), sink, "test", Arc::new(engine)).unwrap()
}

fn code(r: Result<Value, MediationRefusal>) -> String {
    match r {
        Ok(v) => panic!("ran: {v}"),
        Err(
            MediationRefusal::Denied { code, .. }
            | MediationRefusal::Deferred { code, .. }
            | MediationRefusal::Indeterminate { code, .. },
        ) => code,
    }
}

fn never(_: &Map<String, Value>) -> Result<Value, String> {
    panic!("the effect ran")
}

fn hints(h: &[&str]) -> Vec<String> {
    h.iter().map(|s| (*s).to_owned()).collect()
}

fn decision_member(t: &dos_gateway::trusted::Ticket, k: &str) -> Option<Value> {
    let d: Value = serde_json::from_slice(&t.decision).unwrap();
    d.get(k).cloned()
}

#[test]
fn tp_context_01_a_hint_changed_after_mint_is_refused_by_the_pep() {
    let root = tmpdir("changed");
    let tp = open(&root);
    let a = json!({"path": "/x"}).as_object().unwrap().clone();
    let target = Target::Tool {
        server: "fake",
        tool: "read_file",
    };
    let minted_under = hints(&["readOnlyHint"]);
    let t = tp.propose(target, &a, &minted_under, None).unwrap();
    assert!(
        decision_member(&t, "context_digest").is_some(),
        "the hints are not signed"
    );
    // Other hints, no hints, an extra hint: refused before the token is spent.
    for other in [
        hints(&["destructiveHint"]),
        hints(&[]),
        hints(&["readOnlyHint", "destructiveHint"]),
    ] {
        assert_eq!(
            code(tp.execute_in_context(&t, &other, &mut never)),
            "context_mismatch",
            "{other:?}"
        );
    }
    assert_eq!(code(tp.execute(&t, &mut never)), "context_mismatch");
    // Non-vacuity: the same ticket runs for the hints it was minted under.
    let out = tp
        .execute_in_context(&t, &minted_under, &mut |_| Ok(json!({"ok": true})))
        .unwrap();
    assert_eq!(out, json!({"ok": true}));
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn tp_context_02_a_decision_without_hints_carries_no_context_and_refuses_added_hints() {
    let root = tmpdir("none");
    let tp = open(&root);
    let a = json!({"path": "/y"}).as_object().unwrap().clone();
    let target = Target::Tool {
        server: "fake",
        tool: "read_file",
    };
    let t = tp.propose(target, &a, &[], None).unwrap();
    assert_eq!(decision_member(&t, "context_digest"), None);
    assert_eq!(
        code(tp.execute_in_context(&t, &hints(&["readOnlyHint"]), &mut never)),
        "context_mismatch"
    );
    assert!(tp.execute(&t, &mut |_| Ok(json!(1))).is_ok());
    let _ = std::fs::remove_dir_all(&root);
}
