//! Red-team PR #17 (trusted-path-1): the approval id that releases an Ask through the minter.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::PathBuf;
use std::sync::Arc;

use dos_exec::{CallRequest, DecisionEngine, Verdict as Policy};
use dos_gateway::trusted::{TrustedPath, kernel_dir};
use dos_gateway::{PolicyEngine, open_audit};
use dos_kernel::Target;
use serde_json::{Map, Value, json};

const POLICY: &str = "profile = \"open\"\n\n[[rule]]\ntool = \"write_file\"\ndecision = \"ask\"\n";

fn open(name: &str) -> TrustedPath {
    let root: PathBuf =
        std::env::temp_dir().join(format!("dos-rt-tp1-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let audit = root.join("audit.jsonl");
    let sink = open_audit(&audit, &[5u8; 32], Some(&root.join("audit.lock"))).unwrap();
    let e: Arc<dyn DecisionEngine> = Arc::new(PolicyEngine::from_policy_text(POLICY, "p", "t"));
    TrustedPath::open(&kernel_dir(&audit), sink, "t", e).unwrap()
}

fn args(v: Value) -> Map<String, Value> {
    match v {
        Value::Object(m) => m,
        _ => panic!(),
    }
}

fn ask_id(a: &Map<String, Value>) -> String {
    let e = PolicyEngine::from_policy_text(POLICY, "p", "t");
    let req = CallRequest {
        server: "fake".into(),
        tool: "write_file".into(),
        arguments: a.clone(),
        hints: vec![],
    };
    match e.decide(&req, None).unwrap() {
        Policy::Ask { approval_id, .. } => approval_id,
        v => panic!("{v:?}"),
    }
}

fn target() -> Target<'static> {
    Target::Tool {
        server: "fake",
        tool: "write_file",
    }
}

/// An approval id is accepted if its call tag matches, whatever its nonce: no human ever
/// approved this id, yet the minter signs.
#[test]
fn rt_tp1_01_an_approval_id_nobody_issued_does_not_release_an_ask() {
    let tp = open("forge");
    let a = args(json!({"path": "/etc/x"}));
    let real = ask_id(&a);
    let (head, _) = real.rsplit_once('-').unwrap();
    let forged = format!("{head}-0000000000000000");
    assert_ne!(forged, real);
    assert!(
        tp.propose(target(), &a, &[], Some(&forged)).is_err(),
        "minter signed an Ask on a forged approval id"
    );
}

/// One approval id releases the same call any number of times (it is never spent).
#[test]
fn rt_tp1_02_an_approval_id_is_single_use() {
    let tp = open("reuse");
    let a = args(json!({"path": "/etc/x"}));
    let id = ask_id(&a);
    let first = tp.propose(target(), &a, &[], Some(&id));
    let second = tp.propose(target(), &a, &[], Some(&id));
    assert!(
        !(first.is_ok() && second.is_ok()),
        "the same approval id released the call twice"
    );
}

/// A human approved this call (id issued for the arguments as received). The minter
/// re-asks about the JCS round-tripped arguments (1.0 becomes 1), the id's call tag no
/// longer matches, and the approved call is refused as still needing approval.
#[test]
fn rt_tp1_03_an_approved_call_with_a_float_argument_is_not_refused() {
    // Changed from the red-team original (implementer, PR #17 fix round): the original never
    // recorded the human approval its comment describes, and after the RT-TP1-01 fix only an
    // approval in the gateway's own store, resolved by a human, can lift an Ask. The store and
    // the approval are added here; the assertion is unchanged.
    let dir =
        std::env::temp_dir().join(format!("dos-rt-tp1-{}-float-approvals", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let tp = open("float").with_approvals(&dir, std::time::Duration::from_secs(60));
    let a = args(json!({"path": "/x", "n": 1.0}));
    let id = ask_id(&a);
    dos_ui::approvals::write_pending(&dir, &id, "fake", "write_file", "needs you").unwrap();
    assert!(dos_ui::approvals::resolve(&dir, &id, true).is_some());
    let r = tp.propose(target(), &a, &[], Some(&id));
    assert!(r.is_ok(), "approved call refused: {:?}", r.err());
}
