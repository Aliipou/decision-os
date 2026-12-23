//! CEE B7 (`design/cee/findings.md`): a tool no connector manifest describes has an unknown
//! effect. Uncertain state -> no new privileged effect: it DEFERs, through the PEP's deny-only
//! evaluator seam, so the refusal is audited, nothing runs and the one-time token stays
//! unspent. It is never forwarded and never run.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;
mod kernel;

use common::*;
use dos_broker::{Broker, BrokerError, Connectors, Output, Route, UNKNOWN_EFFECT, verify_manifest};
use dos_core::verdict::Verdict;
use dos_pep::{Class, Code, Executed, Refusal, Request};
use kernel::{Authorized, Kernel, NOW};
use serde_json::json;
use std::path::Path;

fn fs_broker(root: &Path) -> Broker {
    let m = verify_manifest(
        &seal(&fs_manifest(root), &owner()),
        &owner().verifying_key(),
    )
    .unwrap();
    // A gateway home beside the grant (Connectors refuses unguarded fs brokers, CEE N2).
    let home = root.parent().unwrap().join("gateway-home");
    std::fs::create_dir_all(&home).unwrap();
    Broker::open_guarded(m, &dos_broker::ControlPlane::home(&home)).unwrap()
}

fn present(
    k: &Kernel,
    c: &Connectors,
    a: &Authorized,
) -> Result<Executed<Output, BrokerError>, Refusal> {
    let req = Request {
        decision: &a.decision,
        signature: &a.signature,
        action: &a.action,
        token_id: &a.token,
        now_unix_ms: NOW,
        authority: Verdict::Allow,
        evaluators: &[],
    };
    c.execute(&k.pep(), &req)
}

#[test]
fn unknown_effect_defers_audited_unspent_and_never_runs() {
    let sb = sandbox("cee-unknown");
    let c = Connectors::new(vec![fs_broker(&sb.root)]).unwrap();
    let k = Kernel::new();
    // A validly signed ALLOW for a tool no manifest describes, whose arguments would name a
    // resource inside the grant.
    let args = json!({"path": "projects/a.txt", "content": "pwned"});
    let a = k.authorize("shell_exec", &args);
    let before = k.audit.entries.lock().unwrap().len();
    match present(&k, &c, &a) {
        Err(r) => {
            assert_eq!(r.code, Code::VerdictDefer, "{r:?}");
            assert_eq!(r.class(), Class::Deferred);
            assert!(r.audit.is_ok(), "the DEFER must be audited: {r:?}");
        }
        Ok(ex) => panic!("unknown effect was entered: {:?}", ex.result),
    }
    let entries = k.audit.entries.lock().unwrap().clone();
    assert_eq!(
        entries.len(),
        before + 1,
        "exactly one audit entry: {entries:?}"
    );
    assert!(
        entries[before].contains("verdict_defer"),
        "{}",
        entries[before]
    );
    assert!(
        !k.spent.0.lock().unwrap().contains(&a.token),
        "a DEFER must not burn the one-time token"
    );
    assert_eq!(
        std::fs::read(sb.root.join("projects").join("a.txt")).unwrap(),
        b"hello"
    );
    sb.assert_outside_untouched();
}

#[test]
fn route_of_an_unknown_tool_is_defer_never_forward() {
    let sb = sandbox("cee-route");
    let c = Connectors::new(vec![fs_broker(&sb.root)]).unwrap();
    match c.route("shell_exec") {
        Route::Defer { reason } => assert_eq!(reason, UNKNOWN_EFFECT),
        Route::Broker(_) => panic!("an unknown tool must not route to a broker"),
    }
    assert!(matches!(c.route("read_file"), Route::Broker(_)));
    // No connectors at all: everything defers.
    let none = Connectors::new(vec![]).unwrap();
    assert!(matches!(none.route("read_file"), Route::Defer { .. }));
}

#[test]
fn known_tool_still_runs_once_through_connectors() {
    let sb = sandbox("cee-known");
    let c = Connectors::new(vec![fs_broker(&sb.root)]).unwrap();
    let k = Kernel::new();
    let a = k.authorize("read_file", &json!({"path": "projects/a.txt"}));
    let ex = present(&k, &c, &a).unwrap();
    assert_eq!(ex.result.unwrap(), Output::Read(b"hello".to_vec()));
    // Replay of the same token is refused.
    assert_eq!(present(&k, &c, &a).unwrap_err().code, Code::AlreadySpent);
}

#[test]
fn a_tool_described_by_two_manifests_is_refused() {
    let sb = sandbox("cee-dup");
    let other = sb.dir.path().join("other");
    std::fs::create_dir_all(&other).unwrap();
    let r = Connectors::new(vec![fs_broker(&sb.root), fs_broker(&other)]);
    assert_eq!(r.err().map(|e| e.code), Some("manifest"));
}
