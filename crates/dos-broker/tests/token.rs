//! An effect runs only through the PEP: a decision signed by a trusted key, bound to the exact
//! action (tool and arguments), permitting, unexpired, with a one-time token spent now for the
//! first time and an audit entry written before the effect.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;
mod kernel;

use common::*;
use dos_broker::{Broker, Output, verify_manifest};
use dos_core::sign::SigningKey;
use dos_pep::Code;
use kernel::{Kernel, pep_code};
use serde_json::json;
use std::sync::atomic::Ordering;

fn broker(sb: &Sandbox) -> Broker {
    let m = verify_manifest(
        &seal(&fs_manifest(&sb.root), &owner()),
        &owner().verifying_key(),
    )
    .unwrap();
    Broker::open(m).unwrap()
}

fn target(sb: &Sandbox, name: &str) -> std::path::PathBuf {
    sb.root.join("projects").join(name)
}

#[test]
fn a_token_runs_its_effect_once() {
    let sb = sandbox("once");
    let b = broker(&sb);
    let k = Kernel::new();
    let a = k.authorize(
        "write_file",
        &json!({"path": "projects/t.txt", "content": "1"}),
    );
    let ex = k.present(&b, &a).unwrap();
    assert_eq!(ex.result.unwrap(), Output::Written { bytes: 1 });
    std::fs::remove_file(target(&sb, "t.txt")).unwrap();
    // Replay of the same decision, action and token.
    assert_eq!(pep_code(k.present(&b, &a)), Code::AlreadySpent);
    assert!(!target(&sb, "t.txt").exists(), "a replay wrote again");
}

#[test]
fn a_decision_binds_the_exact_action() {
    let sb = sandbox("bind");
    let b = broker(&sb);
    let k = Kernel::new();
    let a = k.authorize("read_file", &json!({"path": "projects/a.txt"}));
    // Same decision and token, different path.
    let mut other = a.clone();
    other.action = Kernel::action("read_file", &json!({"path": "projects/b.txt"}), "nonce-0");
    assert_eq!(pep_code(k.present(&b, &other)), Code::BindingMismatch);
    // Same arguments, different tool (read allowed, delete presented).
    let mut del = a.clone();
    del.action = Kernel::action("delete_file", &json!({"path": "projects/a.txt"}), "nonce-0");
    assert_eq!(pep_code(k.present(&b, &del)), Code::BindingMismatch);
    // Extra argument smuggled next to the bound one.
    let mut extra = a.clone();
    extra.action = Kernel::action(
        "read_file",
        &json!({"path": "projects/a.txt", "content": "x"}),
        "nonce-0",
    );
    assert_eq!(pep_code(k.present(&b, &extra)), Code::BindingMismatch);
    assert!(target(&sb, "a.txt").exists());
    // The genuine action still works once: the mismatches did not spend the token.
    assert_eq!(
        k.present(&b, &a).unwrap().result.unwrap(),
        Output::Read(b"hello".to_vec())
    );
}

#[test]
fn untrusted_denied_or_unaudited_decisions_never_run() {
    let sb = sandbox("untrusted");
    let b = broker(&sb);
    let k = Kernel::new();
    let args = json!({"path": "projects/a.txt"});
    let action = Kernel::action("delete_file", &args, "n-x");
    // Signed by a key the store does not trust.
    let stranger = SigningKey::from_bytes(&[9u8; 32]);
    let (d, s) = k.sign_for(&stranger, "ALLOW", "delete_file", &action, "tok-x");
    let a = kernel::Authorized {
        decision: d,
        signature: s,
        action: action.clone(),
        token: "tok-x".into(),
    };
    assert_eq!(pep_code(k.present(&b, &a)), Code::UnknownKid);
    // Signed by the kernel, but DENY.
    let (d, s) = k.sign_for(&k.sk, "DENY", "delete_file", &action, "tok-y");
    let a = kernel::Authorized {
        decision: d,
        signature: s,
        action: action.clone(),
        token: "tok-y".into(),
    };
    assert_eq!(pep_code(k.present(&b, &a)), Code::VerdictDeny);
    // Token not the signed one.
    let mut a = k.authorize("delete_file", &args);
    a.token = "tok-forged".into();
    assert_eq!(pep_code(k.present(&b, &a)), Code::TokenMismatch);
    // Bad signature.
    let mut a = k.authorize("delete_file", &args);
    a.signature = "00".repeat(64);
    assert_eq!(pep_code(k.present(&b, &a)), Code::BadSignature);
    // Audit unavailable: refused before the effect.
    k.audit.fail.store(true, Ordering::SeqCst);
    let a = k.authorize("delete_file", &args);
    assert_eq!(pep_code(k.present(&b, &a)), Code::AuditUnavailable);
    k.audit.fail.store(false, Ordering::SeqCst);
    assert!(
        target(&sb, "a.txt").exists(),
        "a refused decision deleted the file"
    );
}

#[test]
fn a_broker_refusal_is_audited_and_spends_the_token() {
    let sb = sandbox("audited");
    let b = broker(&sb);
    let k = Kernel::new();
    let a = k.authorize("read_file", &json!({"path": "../outside/secret.txt"}));
    let ex = k.present(&b, &a).unwrap();
    assert_eq!(ex.result.unwrap_err().code, "bad_path");
    assert!(ex.outcome.is_ok());
    let entries = k.audit.entries.lock().unwrap().clone();
    assert_eq!(entries.len(), 2, "{entries:?}");
    assert!(entries[1].contains("\"error\""), "{}", entries[1]);
    drop(entries);
    assert_eq!(pep_code(k.present(&b, &a)), Code::AlreadySpent);
    sb.assert_outside_untouched();
}
