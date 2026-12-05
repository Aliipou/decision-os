//! Audit entries: JCS objects built from digests and codes only. The raw token id,
//! payload and signature never enter the log (checklist: secrets in logs).

use crate::code::{Class, Code};
use crate::value::{int, sha256_hex, string};
use dos_core::canon::{Value, to_jcs};
use dos_core::store::{AuditReceipt, AuditSink, StoreError};

/// Digests of the raw inputs, computed before any parsing.
pub(crate) struct Digests {
    pub decision: String,
    pub action: String,
    pub token: String,
}

impl Digests {
    pub(crate) fn of(decision: &[u8], action: &[u8], token: &str) -> Digests {
        Digests {
            decision: sha256_hex(decision),
            action: sha256_hex(action),
            token: sha256_hex(token.as_bytes()),
        }
    }
}

fn class_str(c: Class) -> &'static str {
    match c {
        Class::Denied => "denied",
        Class::Deferred => "deferred",
        Class::Indeterminate => "indeterminate",
    }
}

fn write<A: AuditSink>(sink: &A, fields: Vec<(&str, Value)>) -> Result<AuditReceipt, StoreError> {
    let obj = Value::Object(fields.into_iter().map(|(k, v)| (k.to_owned(), v)).collect());
    let bytes = to_jcs(&obj).map_err(|_| StoreError::InvalidInput)?;
    sink.append(&bytes)
}

/// One `refused` entry. `resync_from` is set on the clock_jump refusal that completes a
/// clock resync (RT-E13-03): the anchor moves to `now` only after this entry is written,
/// and the entry names the mark it replaces.
pub(crate) fn refused<A: AuditSink>(
    sink: &A,
    code: Code,
    now: i64,
    d: &Digests,
    resync_from: Option<i64>,
) -> Result<AuditReceipt, StoreError> {
    let mut f = vec![
        ("kind", string("refused")),
        ("code", string(code.as_str())),
        ("class", string(class_str(code.class()))),
        ("now_unix_ms", int(now)),
        ("decision_digest", string(&d.decision)),
        ("action_digest", string(&d.action)),
        ("token_digest", string(&d.token)),
    ];
    if let Some(from) = resync_from {
        f.push(("clock_resync", Value::Bool(true)));
        f.push(("clock_resync_from_unix_ms", int(from)));
    }
    write(sink, f)
}

pub(crate) fn intent<A: AuditSink>(
    sink: &A,
    c: &crate::check::Checked,
    now: i64,
    d: &Digests,
) -> Result<AuditReceipt, StoreError> {
    write(
        sink,
        vec![
            ("kind", string("intent")),
            ("now_unix_ms", int(now)),
            ("kid", string(&c.kid)),
            ("tool", string(&c.tool)),
            ("verdict", string(c.verdict.as_str())),
            ("action_binding", string(&c.binding)),
            ("payload_digest", string(&c.payload_digest)),
            ("decision_digest", string(&d.decision)),
            ("action_digest", string(&d.action)),
            ("token_digest", string(&d.token)),
        ],
    )
}

pub(crate) fn outcome<A: AuditSink>(
    sink: &A,
    intent_hash: &str,
    executed: bool,
    result: &str,
    code: Option<Code>,
) -> Result<AuditReceipt, StoreError> {
    let mut f = vec![
        ("kind", string("outcome")),
        ("intent_hash", string(intent_hash)),
        ("executed", Value::Bool(executed)),
        ("result", string(result)),
    ];
    if let Some(c) = code {
        f.push(("code", string(c.as_str())));
    }
    write(sink, f)
}

/// Linear in the number of entries (hash set of completed intents).
/// Intents (by `entry_hash`) that have no outcome entry: effects whose result is
/// unknown after a crash. Pure; the caller parses the stored entries.
pub fn unknown_outcomes(entries: &[Value]) -> Vec<String> {
    use crate::value::{as_obj, as_str, get};
    let field = |e: &Value, k: &str| -> Option<String> {
        as_obj(e)
            .and_then(|o| get(o, k))
            .and_then(as_str)
            .map(str::to_owned)
    };
    let done: std::collections::HashSet<String> = entries
        .iter()
        .filter(|e| field(e, "kind").as_deref() == Some("outcome"))
        .filter_map(|e| field(e, "intent_hash"))
        .collect();
    entries
        .iter()
        .filter(|e| field(e, "kind").as_deref() == Some("intent"))
        .filter_map(|e| field(e, "entry_hash"))
        .filter(|h| !done.contains(h))
        .collect()
}
