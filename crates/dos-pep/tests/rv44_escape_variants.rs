//! RV44-1 variants: the review probe (`rv44_sink_probe.rs`) covers U+2028; these cover
//! U+2029 and U+0085, check the escaped text that reaches the log and that the log
//! verifies, and check the minimal refusal entry written when a sink refuses an intent's
//! content.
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
use dos_core::store::{AuditReceipt, AuditSink, KeyStore, StoreError};
use dos_pep::{Code, Pep, Request, audit_text};
use std::path::PathBuf;
use std::sync::Mutex;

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
    let d = std::env::temp_dir().join(format!("dos-rv44v-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d.join("audit.log")
}

/// A case whose signed tool name is `se<escape>nd`, `escape` a JSON `\uXXXX` escape.
fn case_with(escape: &str) -> Case {
    let mut case = Case::new();
    case.action = case
        .action
        .replace(r#""tool":"send""#, &format!(r#""tool":"se{escape}nd""#));
    let b = binding(
        "alice",
        &format!("tool:se{escape}nd"),
        "support",
        r#"["a","b"]"#,
        "n1",
        r#"{"amt":5,"to":"x"}"#,
    );
    case.dec = case
        .dec
        .set("capability", &format!("\"tool:se{escape}nd\""))
        .set("action_binding", &format!("\"{b}\""));
    case
}

fn run_case<A: AuditSink>(env: &Env, sink: &A, case: &Case) -> Result<(), (Code, bool)> {
    let pep = Pep::new(&env.keys, &env.rev, &env.spent, sink);
    let bytes = case.dec.json().into_bytes();
    let sig = env.sign(&case.dec);
    let req = Request {
        decision: &bytes,
        signature: &sig,
        action: case.action.as_bytes(),
        token_id: &case.token,
        now_unix_ms: case.now,
        authority: case.authority,
        evaluators: &case.evaluators,
    };
    pep.execute(&req, |_| Ok::<(), ()>(()))
        .map(|_| ())
        .map_err(|e| (e.code, e.audit.is_ok()))
}

fn escaped_tool_is_logged(escape: &str, name: &str) {
    let env = Env::new();
    let log = log_path(name);
    let sink = FileSink::open(&log, &SECRET).unwrap();
    let r = run_case(&env, &sink, &case_with(escape));
    assert_eq!(r, Ok(()), "{name}: signed ALLOW refused");
    let text = std::fs::read_to_string(&log).unwrap();
    // The JCS of the escaped text `se\u2029nd` (one backslash) is `se\\u2029nd`.
    let want = format!(r#""tool":"se\{escape}nd""#);
    assert!(text.contains(&want), "{name}: {text}");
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
    assert_eq!(v.entries, 2, "{name}: intent and outcome");
    let _ = std::fs::remove_dir_all(log.parent().unwrap());
}

#[test]
fn a_signed_tool_name_with_u2029_runs_and_is_logged_escaped() {
    escaped_tool_is_logged(r"\u2029", "u2029");
}

#[test]
fn a_signed_tool_name_with_u0085_runs_and_is_logged_escaped() {
    escaped_tool_is_logged(r"\u0085", "u0085");
}

#[test]
fn audit_text_escapes_injectively_and_keeps_plain_text() {
    assert!(matches!(
        audit_text("send"),
        std::borrow::Cow::Borrowed("send")
    ));
    assert_eq!(audit_text("a\u{2028}b"), r"a\u2028b");
    assert_eq!(audit_text("a\u{2029}b"), r"a\u2029b");
    assert_eq!(audit_text("a\u{85}b"), r"a\u0085b");
    assert_eq!(audit_text(r"a\b"), r"a\\b");
    // The literal text `\u2028` and the character U+2028 log differently.
    assert_ne!(audit_text(r"a\u2028b"), audit_text("a\u{2028}b"));
    // Other non-ASCII text is kept as is.
    assert_eq!(audit_text("caf\u{e9}\n\t"), "caf\u{e9}\n\t");
}

/// A sink that is up but refuses any `intent` entry's content.
struct RefusesIntents(Mutex<Vec<String>>);
impl AuditSink for RefusesIntents {
    fn append(&self, entry: &[u8]) -> Result<AuditReceipt, StoreError> {
        let text = String::from_utf8(entry.to_vec()).unwrap();
        if text.contains(r#""kind":"intent""#) {
            return Err(StoreError::InvalidInput);
        }
        let mut e = self.0.lock().unwrap();
        e.push(text);
        Ok(AuditReceipt {
            seq: (e.len() - 1) as u64,
            entry_hash: "00".repeat(32),
        })
    }
}

#[test]
fn a_refused_intent_still_leaves_a_minimal_refusal_entry() {
    let env = Env::new();
    let sink = RefusesIntents(Mutex::new(vec![]));
    let r = run_case(&env, &sink, &Case::new());
    assert_eq!(r, Err((Code::AuditUnavailable, true)));
    let entries = sink.0.lock().unwrap();
    assert_eq!(entries.len(), 1, "{entries:?}");
    assert!(entries[0].contains(r#""kind":"refused""#), "{}", entries[0]);
    assert!(
        entries[0].contains(r#""code":"audit_unavailable""#),
        "{}",
        entries[0]
    );
    assert_eq!(env.effect_count(), 0);
}
