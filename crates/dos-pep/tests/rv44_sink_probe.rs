//! Review probes for PR #44 (DOS-TR-1), over the real `dos_audit::FileSink`.
//!
//! `every_entry_kind_...` checks that each entry the PEP can write is accepted by the sink
//! and that the log verifies. `..._line_separator_...` states design/pep.md's "Every call is
//! audited, every refusal included": it fails while the sink refuses a PEP entry whose
//! `tool` text holds U+2028 / U+2029 / U+0085 (dos-exec's `CoreAudit` cleans these, the PEP
//! does not).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::{Case, Env, binding};
use dos_audit::{FileSink, VerifyOptions, verify_file_with_anchor_file};
use dos_core::sign::SigningKey;
use dos_core::store::{KeyStore, StoreError};
use dos_pep::{Code, Pep, Request};
use std::path::PathBuf;

const SECRET: [u8; 32] = [9u8; 32];

struct SinkKey;
impl KeyStore for SinkKey {
    fn verifying_key(&self, _kid: &str, _now: i64) -> Result<Option<[u8; 32]>, StoreError> {
        Ok(Some(
            SigningKey::from_bytes(&SECRET).verifying_key().to_bytes(),
        ))
    }
}

fn log_path(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("dos-rv44-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d.join("audit.log")
}

fn req<'a>(env: &Env, case: &'a Case, bytes: &'a [u8], sig: &'a mut String) -> Request<'a> {
    *sig = env.sign(&case.dec);
    Request {
        decision: bytes,
        signature: sig,
        action: case.action.as_bytes(),
        token_id: &case.token,
        now_unix_ms: case.now,
        authority: case.authority,
        evaluators: &case.evaluators,
    }
}

#[test]
fn every_entry_kind_the_pep_writes_is_accepted_and_the_log_verifies() {
    let env = Env::new();
    let log = log_path("kinds");
    let sink = FileSink::open(&log, &SECRET).unwrap();
    let pep = Pep::new(&env.keys, &env.rev, &env.spent, &sink);
    let case = Case::new();
    let bytes = case.dec.json().into_bytes();
    let mut s = String::new();
    let r = req(&env, &case, &bytes, &mut s);
    // intent + outcome ok
    let ran = pep.execute(&r, |_| Ok::<(), ()>(())).unwrap();
    assert!(ran.outcome.is_ok());
    // intent + outcome not_run with a code (replay)
    let replay = pep.execute(&r, |_| -> Result<(), ()> { panic!("must not run") });
    let replay = replay.unwrap_err();
    assert_eq!(replay.code, Code::AlreadySpent);
    assert!(replay.audit.is_ok());
    // refused
    let mut bad = req(&env, &case, &bytes, &mut String::new()).decision.to_vec();
    bad.push(b'x');
    let mut s2 = String::new();
    let r2 = req(&env, &case, &bad, &mut s2);
    let refused = pep
        .execute(&r2, |_| -> Result<(), ()> { panic!("must not run") })
        .unwrap_err();
    assert!(refused.audit.is_ok());

    let anchor = PathBuf::from(format!("{}.anchor", log.display()));
    let v = verify_file_with_anchor_file(
        &log,
        &anchor,
        VerifyOptions {
            keys: &SinkKey,
            now_unix_ms: 0,
            python_compat: false,
            anchor: None,
        },
    )
    .unwrap();
    assert_eq!(v.entries, 5);
}

#[test]
fn a_signed_tool_name_with_a_line_separator_still_leaves_an_audit_entry() {
    let env = Env::new();
    let log = log_path("u2028");
    let sink = FileSink::open(&log, &SECRET).unwrap();
    let pep = Pep::new(&env.keys, &env.rev, &env.spent, &sink);
    let mut case = Case::new();
    case.action = case
        .action
        .replace(r#""tool":"send""#, r#""tool":"se\u2028nd""#);
    let b = binding(
        "alice",
        r"tool:se\u2028nd",
        "support",
        r#"["a","b"]"#,
        "n1",
        r#"{"amt":5,"to":"x"}"#,
    );
    case.dec = case
        .dec
        .set("capability", r#""tool:se\u2028nd""#)
        .set("action_binding", &format!("\"{b}\""));
    let bytes = case.dec.json().into_bytes();
    let mut s = String::new();
    let r = req(&env, &case, &bytes, &mut s);
    let outcome = pep.execute(&r, |_| Ok::<(), ()>(()));
    let described = match &outcome {
        Ok(_) => "ran".to_owned(),
        Err(e) => format!("refused {:?}, audit {:?}", e.code, e.audit),
    };
    let written = std::fs::read(&log).unwrap();
    assert!(
        !written.is_empty(),
        "the call left no audit entry at all: {described}"
    );
}
