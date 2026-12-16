//! Design table for `conformance/vectors/executor`. Expected codes are literals from
//! `design/pep.md`. `DOS_WRITE_VECTORS=1` writes the file of a case that has none yet;
//! it never rewrites one. `conformance/gen/executor_from_oracle.py` then runs each input
//! through the oracle's PEP and adds `oracle_expected` and `divergence` where it differs.
//! This test checks `name`, `input` and `expected` only.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use super::{fixed_kid, handle};
use dos_conformance::json::{self, Json};
use dos_conformance::protocol::Output;
use dos_core::canon::parse_strict;
use dos_core::fingerprint;
use dos_pep::Code;
use serde_json::{Value, json};
use std::fs;
use std::path::PathBuf;

const ACTION: &str = r#"{"actor":"alice","tool":"send","action_purpose":"support","data_labels":["b","a"],"nonce":"n1","payload":{"to":"x","amt":5}}"#;
const PAYLOAD: &str = r#"{"amt":5,"to":"x"}"#;
const SOURCE: &str = "design/pep.md refusal table";

struct Case {
    name: &'static str,
    input: Value,
    expected: Output,
    source: &'static str,
    gap: Option<&'static str>,
}

struct Ctx {
    kid: String,
    binding: String,
}

impl Ctx {
    fn new() -> Self {
        let value = parse_strict(ACTION.as_bytes()).expect("standard action");
        let binding = fingerprint::view(&value).expect("fingerprint").binding;
        Self {
            kid: fixed_kid(),
            binding,
        }
    }

    fn decision(&self, edit: impl FnOnce(&mut Value)) -> String {
        let mut decision = json!({
            "v": 1,
            "kid": self.kid,
            "verdict": "ALLOW",
            "action_ref": "n1",
            "action_binding": self.binding,
            "issued_at_ms": 1000,
            "capability": "tool:send",
            "token_id": "tok-1",
            "token_expires_at_ms": 10000
        });
        edit(&mut decision);
        serde_json::to_string(&decision).expect("decision json")
    }
}

fn set(decision: &mut Value, key: &str, value: Value) {
    decision
        .as_object_mut()
        .expect("object")
        .insert(key.to_owned(), value);
}

fn del(decision: &mut Value, key: &str) {
    decision.as_object_mut().expect("object").remove(key);
}

fn base(decision: String) -> Value {
    json!({
        "op": "execute",
        "decision": decision,
        "action": ACTION,
        "token_id": "tok-1",
        "now_unix_ms": 5000
    })
}

fn with(mut input: Value, extra: Value) -> Value {
    let Some(dst) = input.as_object_mut() else {
        return input;
    };
    let Some(src) = extra.as_object() else {
        return input;
    };
    for (k, v) in src {
        dst.insert(k.clone(), v.clone());
    }
    input
}

fn err(code: &str) -> Output {
    Output::Error(code.into())
}

fn ok(verdict: &str, effect: &str, payload: &str) -> Output {
    Output::Ok(Json::obj([
        ("effect", Json::str(effect)),
        ("outcome_audit", Json::Bool(true)),
        ("payload", Json::str(payload)),
        ("tool", Json::str("send")),
        ("verdict", Json::str(verdict)),
    ]))
}

fn case(name: &'static str, input: Value, expected: Output) -> Case {
    Case {
        name,
        input,
        expected,
        source: SOURCE,
        gap: None,
    }
}

fn gap(mut item: Case, id: &'static str) -> Case {
    item.gap = Some(id);
    item
}

fn cases(ctx: &Ctx) -> Vec<Case> {
    let zeros = "0".repeat(128);
    let long_sig = "a".repeat(129);
    let binding_wrong = "a".repeat(64);
    vec![
        case(
            "allow",
            base(ctx.decision(|_| {})),
            ok("ALLOW", "ok", PAYLOAD),
        ),
        case(
            "limit",
            base(ctx.decision(|d| {
                set(d, "verdict", json!("LIMIT"));
                set(d, "transformed_payload", json!({"to": "redacted"}));
            })),
            ok("LIMIT", "ok", r#"{"to":"redacted"}"#),
        ),
        case(
            "contain",
            base(ctx.decision(|d| {
                set(d, "verdict", json!("CONTAIN"));
                set(d, "containment", json!({"allowed_tools": ["send"]}));
            })),
            ok("CONTAIN", "ok", PAYLOAD),
        ),
        case(
            "effect-error",
            with(base(ctx.decision(|_| {})), json!({"effect": "error"})),
            ok("ALLOW", "error", PAYLOAD),
        ),
        case(
            "clock-does-not-move-backwards",
            with(
                base(ctx.decision(|d| {
                    set(d, "issued_at_ms", json!(5000));
                    set(d, "token_expires_at_ms", json!(9000));
                })),
                json!({"now_unix_ms": 4000, "prior_now_unix_ms": 6000}),
            ),
            ok("ALLOW", "ok", PAYLOAD),
        ),
        case(
            "input-too-large",
            with(base(ctx.decision(|_| {})), json!({"signature": long_sig})),
            err("input_too_large"),
        ),
        case(
            "bad-time",
            with(
                base(ctx.decision(|_| {})),
                json!({"now_unix_ms": 9007199254740992i64}),
            ),
            err("bad_time"),
        ),
        gap(
            case(
                "malformed-decision",
                with(base(ctx.decision(|_| {})), json!({"decision": "[]"})),
                err("malformed_decision"),
            ),
            "CS-1",
        ),
        case(
            "bad-version",
            base(ctx.decision(|d| set(d, "v", json!(2)))),
            err("bad_version"),
        ),
        case(
            "bad-kid",
            base(ctx.decision(|d| set(d, "kid", json!("zz")))),
            err("bad_kid"),
        ),
        case(
            "bad-signature",
            with(base(ctx.decision(|_| {})), json!({"signature": zeros})),
            err("bad_signature"),
        ),
        case(
            "key-store-unavailable",
            with(base(ctx.decision(|_| {})), json!({"key": "unavailable"})),
            err("key_store_unavailable"),
        ),
        case(
            "unknown-kid",
            with(base(ctx.decision(|_| {})), json!({"key": "unknown"})),
            err("unknown_kid"),
        ),
        case(
            "untrusted-key",
            with(
                base(ctx.decision(|_| {})),
                json!({"key": "conformance_test"}),
            ),
            err("untrusted_key"),
        ),
        case(
            "kid-mismatch",
            with(base(ctx.decision(|_| {})), json!({"key": "other"})),
            err("kid_mismatch"),
        ),
        gap(
            case(
                "malformed-action",
                with(base(ctx.decision(|_| {})), json!({"action": "[]"})),
                err("malformed_action"),
            ),
            "CS-1",
        ),
        case(
            "ambiguous-action",
            with(
                base(ctx.decision(|d| set(d, "action_binding", json!(binding_wrong.clone())))),
                json!({"action": r#"{"tool":"send","capability":"tool:other"}"#}),
            ),
            err("ambiguous_action"),
        ),
        case(
            "binding-mismatch",
            base(ctx.decision(|d| set(d, "action_binding", json!(binding_wrong)))),
            err("binding_mismatch"),
        ),
        case(
            "action-ref-mismatch",
            base(ctx.decision(|d| set(d, "action_ref", json!("nope")))),
            err("action_ref_mismatch"),
        ),
        case(
            "verdict-defer",
            base(ctx.decision(|d| set(d, "verdict", json!("DEFER")))),
            err("verdict_defer"),
        ),
        case(
            "verdict-deny",
            base(ctx.decision(|d| set(d, "verdict", json!("DENY")))),
            err("verdict_deny"),
        ),
        case(
            "missing-token",
            base(ctx.decision(|d| del(d, "token_id"))),
            err("missing_token"),
        ),
        case(
            "token-mismatch",
            with(base(ctx.decision(|_| {})), json!({"token_id": "tok-2"})),
            err("token_mismatch"),
        ),
        case(
            "not-yet-valid",
            base(ctx.decision(|d| set(d, "issued_at_ms", json!(9000)))),
            err("not_yet_valid"),
        ),
        case(
            "expired",
            base(ctx.decision(|d| set(d, "token_expires_at_ms", json!(5000)))),
            err("expired"),
        ),
        case(
            "capability-mismatch",
            base(ctx.decision(|d| set(d, "capability", json!("tool:other")))),
            err("capability_mismatch"),
        ),
        case(
            "revocation-unavailable",
            with(
                base(ctx.decision(|_| {})),
                json!({"revocation": "unavailable"}),
            ),
            err("revocation_unavailable"),
        ),
        case(
            "revoked",
            with(base(ctx.decision(|_| {})), json!({"revoked": ["tok-1"]})),
            err("revoked"),
        ),
        case(
            "stale-epoch",
            with(base(ctx.decision(|_| {})), json!({"min_epoch": 1})),
            err("stale_epoch"),
        ),
        case(
            "contain-not-allowed",
            base(ctx.decision(|d| {
                set(d, "verdict", json!("CONTAIN"));
                set(d, "containment", json!({"allowed_tools": ["other"]}));
            })),
            err("contain_not_allowed"),
        ),
        case(
            "limit-without-payload",
            base(ctx.decision(|d| set(d, "verdict", json!("LIMIT")))),
            err("limit_without_payload"),
        ),
        case(
            "live-limit-obligation",
            with(base(ctx.decision(|_| {})), json!({"authority": "LIMIT"})),
            err("limit_without_payload"),
        ),
        gap(
            case(
                "audit-unavailable",
                with(base(ctx.decision(|_| {})), json!({"audit": "fail"})),
                err("audit_unavailable"),
            ),
            "CS-1",
        ),
        case(
            "spent-store-unavailable",
            with(base(ctx.decision(|_| {})), json!({"spent": "unavailable"})),
            err("spent_store_unavailable"),
        ),
        case(
            "already-spent",
            with(base(ctx.decision(|_| {})), json!({"spent": "already"})),
            err("already_spent"),
        ),
        case(
            "bad-token-id",
            with(base(ctx.decision(|_| {})), json!({"spent": "invalid"})),
            err("bad_token_id"),
        ),
        case(
            "effect-panicked",
            with(base(ctx.decision(|_| {})), json!({"effect": "panic"})),
            err("effect_panicked"),
        ),
    ]
}

fn refusal_file(code: Code) -> &'static str {
    match code {
        Code::InputTooLarge => "input-too-large",
        Code::BadTime => "bad-time",
        Code::MalformedDecision => "malformed-decision",
        Code::BadVersion => "bad-version",
        Code::BadKid => "bad-kid",
        Code::BadSignature => "bad-signature",
        Code::KeyStoreUnavailable => "key-store-unavailable",
        Code::UnknownKid => "unknown-kid",
        Code::UntrustedKey => "untrusted-key",
        Code::KidMismatch => "kid-mismatch",
        Code::MalformedAction => "malformed-action",
        Code::AmbiguousAction => "ambiguous-action",
        Code::BindingMismatch => "binding-mismatch",
        Code::ActionRefMismatch => "action-ref-mismatch",
        Code::VerdictDefer => "verdict-defer",
        Code::VerdictDeny => "verdict-deny",
        Code::MissingToken => "missing-token",
        Code::TokenMismatch => "token-mismatch",
        Code::NotYetValid => "not-yet-valid",
        Code::Expired => "expired",
        Code::CapabilityMismatch => "capability-mismatch",
        Code::RevocationUnavailable => "revocation-unavailable",
        Code::Revoked => "revoked",
        Code::StaleEpoch => "stale-epoch",
        Code::ContainNotAllowed => "contain-not-allowed",
        Code::LimitWithoutPayload => "limit-without-payload",
        Code::AuditUnavailable => "audit-unavailable",
        Code::SpentStoreUnavailable => "spent-store-unavailable",
        Code::AlreadySpent => "already-spent",
        Code::BadTokenId => "bad-token-id",
        Code::EffectPanicked => "effect-panicked",
    }
}

fn render(item: &Case) -> String {
    let input = json::parse(&item.input.to_string()).expect("input");
    let mut members = vec![
        ("v", Json::uint(1)),
        ("area", Json::str("executor")),
        ("name", Json::str(item.name)),
        ("input", input),
        ("expected", item.expected.to_json()),
        ("source", Json::str(item.source)),
    ];
    if let Some(gap) = item.gap {
        members.push(("gap", Json::str(gap)));
    }
    format!("{}\n", json::write(&Json::obj(members)))
}

#[test]
fn executor_vectors_match_the_refusal_table() {
    let ctx = Ctx::new();
    let table = cases(&ctx);
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../conformance/vectors/executor");
    if std::env::var_os("DOS_WRITE_VECTORS").is_some() {
        fs::create_dir_all(&dir).expect("create executor vector dir");
    }
    let codes = [
        Code::InputTooLarge,
        Code::BadTime,
        Code::MalformedDecision,
        Code::BadVersion,
        Code::BadKid,
        Code::BadSignature,
        Code::KeyStoreUnavailable,
        Code::UnknownKid,
        Code::UntrustedKey,
        Code::KidMismatch,
        Code::MalformedAction,
        Code::AmbiguousAction,
        Code::BindingMismatch,
        Code::ActionRefMismatch,
        Code::VerdictDefer,
        Code::VerdictDeny,
        Code::MissingToken,
        Code::TokenMismatch,
        Code::NotYetValid,
        Code::Expired,
        Code::CapabilityMismatch,
        Code::RevocationUnavailable,
        Code::Revoked,
        Code::StaleEpoch,
        Code::ContainNotAllowed,
        Code::LimitWithoutPayload,
        Code::AuditUnavailable,
        Code::SpentStoreUnavailable,
        Code::AlreadySpent,
        Code::BadTokenId,
        Code::EffectPanicked,
    ];
    assert_eq!(codes.len(), 31);
    for code in codes {
        let name = refusal_file(code);
        let item = table
            .iter()
            .find(|item| item.name == name)
            .unwrap_or_else(|| panic!("missing vector {name}"));
        assert_eq!(item.expected, err(code.as_str()), "{name}");
    }
    let mut names = Vec::new();
    for item in &table {
        let input = json::parse(&item.input.to_string()).expect("input");
        assert_eq!(handle(&input), item.expected, "{}", item.name);
        let path = dir.join(format!("{}.json", item.name));
        let text = render(item);
        if std::env::var_os("DOS_WRITE_VECTORS").is_some() && !path.exists() {
            fs::write(&path, &text).expect("write vector");
        }
        let on_disk =
            fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        assert!(!on_disk.contains('\r'), "{}", item.name);
        let parsed = json::parse(&on_disk).expect("vector json");
        assert_eq!(
            parsed.get("name").and_then(Json::as_string).as_deref(),
            Some(item.name)
        );
        assert_eq!(parsed.get("input"), Some(&input), "{}", item.name);
        let file_expected =
            Output::from_json(parsed.get("expected").expect("expected"), false).expect("shape");
        assert_eq!(file_expected, item.expected, "{}", item.name);
        names.push(item.name.to_string());
    }
    let mut on_disk = Vec::new();
    for entry in fs::read_dir(&dir).expect("read executor dir") {
        let entry = entry.expect("dir entry");
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let Some(stem) = name.strip_suffix(".json") else {
            panic!("unexpected file {name}");
        };
        on_disk.push(stem.to_string());
    }
    on_disk.sort();
    names.sort();
    assert_eq!(on_disk, names);
}
