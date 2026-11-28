//! Happy paths and one mutation per refusal code: each mutates a valid request in exactly
//! one way and must yield exactly that code, no effect, and one durable `refused` entry.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;
use common::*;
use dos_core::sign::Domain;
use dos_core::verdict::Verdict;
use dos_pep::{Class, Code};
use std::sync::atomic::Ordering;

#[test]
fn allow_runs_once_and_audits_intent_then_outcome() {
    let env = Env::new();
    let pep = env.pep();
    let ok = Case::new().run(&env, &pep).unwrap();
    assert_eq!(ok.result.unwrap(), r#"send|{"amt":5,"to":"x"}"#);
    assert_eq!(env.effect_count(), 1);
    let log = env.audit.texts();
    assert_eq!(log.len(), 2);
    assert!(log[0].contains(r#""kind":"intent""#), "{}", log[0]);
    assert!(log[1].contains(r#""kind":"outcome""#), "{}", log[1]);
    assert!(log[1].contains(&ok.intent.entry_hash));
    // the raw token id and payload never reach the log
    assert!(
        log.iter()
            .all(|l| !l.contains("tok-1") && !l.contains(r#""amt""#))
    );
}

#[test]
fn limit_runs_with_transformed_payload_not_original() {
    let env = Env::new();
    let d = Dec::allow()
        .set("verdict", r#""LIMIT""#)
        .set("transformed_payload", r#"{"to":"redacted"}"#);
    let ok = Case::new().dec(d).run(&env, &pep_of(&env)).unwrap();
    assert_eq!(ok.result.unwrap(), r#"send|{"to":"redacted"}"#);
}

fn pep_of(env: &Env) -> TestPep<'_> {
    env.pep()
}

#[test]
fn contain_runs_when_tool_allowlisted() {
    let env = Env::new();
    let d = Dec::allow()
        .set("verdict", r#""CONTAIN""#)
        .set("containment", r#"{"allowed_tools":["send"]}"#);
    assert!(Case::new().dec(d).run(&env, &env.pep()).is_ok());
}

#[test]
fn live_authority_can_only_lower_a_signed_allow() {
    let env = Env::new();
    // authority DENY with no evaluators: never ALLOW without authority
    let r = Case::new().auth(Verdict::Deny, &[]).run(&env, &env.pep());
    refused_with(&env, r, Code::VerdictDeny);
    let r = Case::new()
        .auth(Verdict::Allow, &[Verdict::Defer])
        .run(&env, &env.pep());
    let e = refused_with(&env, r, Code::VerdictDefer);
    assert_eq!(e.code.class(), Class::Deferred);
    // live LIMIT over a signed ALLOW without a minimized payload cannot be discharged
    let r = Case::new().auth(Verdict::Limit, &[]).run(&env, &env.pep());
    refused_with(&env, r, Code::LimitWithoutPayload);
}

type Mutation = Box<dyn Fn(&Env) -> Case>;

fn table() -> Vec<(Code, &'static str, Mutation)> {
    let m = |c: Code, n: &'static str, f: Mutation| (c, n, f);
    vec![
        m(
            Code::InputTooLarge,
            "decision 64KiB+",
            Box::new(|_| {
                Case::new().dec(Dec::allow().set("reason", &format!("\"{}\"", "a".repeat(70_000))))
            }),
        ),
        m(
            Code::InputTooLarge,
            "action 1MiB+",
            Box::new(|_| {
                Case::new().action(&format!(r#"{{"actor":"{}"}}"#, "a".repeat(1_100_000)))
            }),
        ),
        m(
            Code::InputTooLarge,
            "signature 129 chars",
            Box::new(|_| Case::new().sig(&"a".repeat(129))),
        ),
        m(
            Code::InputTooLarge,
            "token 257 bytes",
            Box::new(|_| Case::new().token(&"t".repeat(257))),
        ),
        m(
            Code::BadTime,
            "now beyond 2^53",
            Box::new(|_| Case::new().now(i64::MAX)),
        ),
        m(
            Code::MalformedDecision,
            "array decision",
            Box::new(|_| Case::new().bytes(b"[]")),
        ),
        m(
            Code::MalformedDecision,
            "duplicate key",
            Box::new(|e| {
                let d = Dec::allow().json().replace("{\"v\":1", "{\"v\":1,\"v\":1");
                Case::new().bytes(d.as_bytes()).sig(&e.sign(&Dec::allow()))
            }),
        ),
        m(
            Code::MalformedDecision,
            "missing issued_at_ms",
            Box::new(|_| Case::new().dec(Dec::allow().drop_field("issued_at_ms"))),
        ),
        m(
            Code::MalformedDecision,
            "float issued_at_ms",
            Box::new(|_| Case::new().dec(Dec::allow().set("issued_at_ms", "1000.5"))),
        ),
        m(
            Code::MalformedDecision,
            "epoch negative",
            Box::new(|_| Case::new().dec(Dec::allow().set("epoch", "-1"))),
        ),
        m(
            Code::BadVersion,
            "v=2",
            Box::new(|_| Case::new().dec(Dec::allow().set("v", "2"))),
        ),
        m(
            Code::BadVersion,
            "v missing",
            Box::new(|_| Case::new().dec(Dec::allow().drop_field("v"))),
        ),
        m(
            Code::BadKid,
            "uppercase kid",
            Box::new(|_| {
                Case::new().dec(Dec::allow().set("kid", &format!("\"{}\"", "A".repeat(32))))
            }),
        ),
        m(
            Code::BadSignature,
            "non-hex signature",
            Box::new(|_| Case::new().sig("zz")),
        ),
        m(
            Code::BadSignature,
            "flipped signature",
            Box::new(|e| {
                let s = e.sign(&Dec::allow());
                let first = if s.starts_with('0') { "1" } else { "0" };
                Case::new().sig(&format!("{first}{}", &s[1..]))
            }),
        ),
        m(
            Code::BadSignature,
            "wrong domain",
            Box::new(|e| Case::new().sig(&e.sign_domain(Domain::Capability, &Dec::allow()))),
        ),
        m(
            Code::BadSignature,
            "signed other content",
            Box::new(|e| Case::new().sig(&e.sign(&Dec::allow().set("reason", "\"other\"")))),
        ),
        m(
            Code::KeyStoreUnavailable,
            "key store errors",
            Box::new(|e| {
                e.keys.fail.store(true, Ordering::SeqCst);
                Case::new()
            }),
        ),
        m(
            Code::UnknownKid,
            "kid not trusted",
            Box::new(|e| {
                e.keys.map.lock().unwrap().clear();
                Case::new()
            }),
        ),
        m(
            Code::UntrustedKey,
            "small-order key",
            Box::new(|e| {
                let kid = signing_key().kid().to_hex();
                let mut weak = [0u8; 32];
                weak[0] = 1;
                e.keys.map.lock().unwrap().insert(kid, weak);
                Case::new()
            }),
        ),
        m(
            Code::KidMismatch,
            "store maps kid to other key",
            Box::new(|e| {
                let other = "0123456789abcdef0123456789abcdef";
                let pk = e.sk.verifying_key().to_bytes();
                e.keys.map.lock().unwrap().insert(other.into(), pk);
                Case::new().dec(Dec::allow().set("kid", &format!("\"{other}\"")))
            }),
        ),
        m(
            Code::MalformedAction,
            "array action",
            Box::new(|_| Case::new().action("[]")),
        ),
        m(
            Code::MalformedAction,
            "array payload",
            Box::new(|_| Case::new().action(r#"{"actor":"alice","tool":"send","payload":[]}"#)),
        ),
        m(
            Code::MalformedAction,
            "numeric actor",
            Box::new(|_| Case::new().action(r#"{"actor":1,"tool":"send"}"#)),
        ),
        m(
            Code::MalformedAction,
            "duplicate action key",
            Box::new(|_| Case::new().action(r#"{"actor":"a","actor":"b","tool":"send"}"#)),
        ),
        m(
            Code::AmbiguousAction,
            "capability and tool disagree",
            Box::new(|_| {
                Case::new().action(r#"{"actor":"alice","tool":"send","capability":"tool:other"}"#)
            }),
        ),
        m(
            Code::BindingMismatch,
            "payload changed",
            Box::new(|_| Case::new().action(&ACTION.replace("\"amt\":5", "\"amt\":6"))),
        ),
        m(
            Code::BindingMismatch,
            "labels changed",
            Box::new(|_| Case::new().action(&ACTION.replace("[\"b\",\"a\"]", "[\"b\"]"))),
        ),
        m(
            Code::BindingMismatch,
            "purpose changed",
            Box::new(|_| Case::new().action(&ACTION.replace("support", "marketing"))),
        ),
        m(
            Code::BindingMismatch,
            "actor changed",
            Box::new(|_| Case::new().action(&ACTION.replace("alice", "mallory"))),
        ),
        m(
            Code::BindingMismatch,
            "nonce changed",
            Box::new(|_| Case::new().action(&ACTION.replace("n1", "n2"))),
        ),
        m(
            Code::ActionRefMismatch,
            "signed ref differs, binding correct",
            Box::new(|_| Case::new().dec(Dec::allow().set("action_ref", "\"zz\""))),
        ),
        m(
            Code::VerdictDefer,
            "signed DEFER",
            Box::new(|_| Case::new().dec(Dec::allow().set("verdict", "\"DEFER\""))),
        ),
        m(
            Code::VerdictDeny,
            "signed DENY",
            Box::new(|_| Case::new().dec(Dec::allow().set("verdict", "\"DENY\""))),
        ),
        m(
            Code::VerdictDeny,
            "lowercase allow",
            Box::new(|_| Case::new().dec(Dec::allow().set("verdict", "\"allow\""))),
        ),
        m(
            Code::VerdictDeny,
            "numeric verdict",
            Box::new(|_| Case::new().dec(Dec::allow().set("verdict", "1"))),
        ),
        m(
            Code::VerdictDeny,
            "missing verdict",
            Box::new(|_| Case::new().dec(Dec::allow().drop_field("verdict"))),
        ),
        m(
            Code::VerdictDeny,
            "live authority DENY, no evaluators",
            Box::new(|_| Case::new().auth(Verdict::Deny, &[])),
        ),
        m(
            Code::VerdictDeny,
            "live evaluator DENY",
            Box::new(|_| Case::new().auth(Verdict::Allow, &[Verdict::Allow, Verdict::Deny])),
        ),
        m(
            Code::MissingToken,
            "no token_id",
            Box::new(|_| Case::new().dec(Dec::allow().drop_field("token_id"))),
        ),
        m(
            Code::MissingToken,
            "empty token_id",
            Box::new(|_| Case::new().dec(Dec::allow().set("token_id", "\"\""))),
        ),
        m(
            Code::TokenMismatch,
            "presented token differs",
            Box::new(|_| Case::new().token("tok-2")),
        ),
        m(
            Code::NotYetValid,
            "issued in the future",
            Box::new(|_| Case::new().dec(Dec::allow().set("issued_at_ms", "5001"))),
        ),
        m(
            Code::Expired,
            "now == expiry",
            Box::new(|_| Case::new().now(EXPIRES)),
        ),
        m(
            Code::Expired,
            "after expiry",
            Box::new(|_| Case::new().now(EXPIRES + 1)),
        ),
        m(
            Code::Expired,
            "expiry missing",
            Box::new(|_| Case::new().dec(Dec::allow().drop_field("token_expires_at_ms"))),
        ),
        m(
            Code::CapabilityMismatch,
            "signed capability differs",
            Box::new(|_| Case::new().dec(Dec::allow().set("capability", "\"tool:other\""))),
        ),
        m(
            Code::RevocationUnavailable,
            "revocation source errors",
            Box::new(|e| {
                e.rev.fail.store(true, Ordering::SeqCst);
                Case::new()
            }),
        ),
        m(
            Code::RevocationUnavailable,
            "epoch lookup errors",
            Box::new(|e| {
                e.rev.fail_epoch.store(true, Ordering::SeqCst);
                Case::new()
            }),
        ),
        m(
            Code::Revoked,
            "capability revoked",
            Box::new(|e| {
                e.rev.revoked.lock().unwrap().push("cap-1".into());
                Case::new().dec(Dec::allow().set("capability_ids", r#"["cap-0","cap-1"]"#))
            }),
        ),
        m(
            Code::Revoked,
            "token revoked",
            Box::new(|e| {
                e.rev.revoked.lock().unwrap().push("tok-1".into());
                Case::new()
            }),
        ),
        m(
            Code::MalformedDecision,
            "capability_ids not strings",
            Box::new(|_| Case::new().dec(Dec::allow().set("capability_ids", "[1]"))),
        ),
        m(
            Code::StaleEpoch,
            "epoch below minimum",
            Box::new(|e| {
                e.rev.min_epoch.store(2, Ordering::SeqCst);
                Case::new().dec(Dec::allow().set("epoch", "1"))
            }),
        ),
        m(
            Code::ContainNotAllowed,
            "tool not in allowlist",
            Box::new(|_| {
                Case::new().dec(
                    Dec::allow()
                        .set("verdict", "\"CONTAIN\"")
                        .set("containment", r#"{"allowed_tools":["x"]}"#),
                )
            }),
        ),
        m(
            Code::ContainNotAllowed,
            "no containment",
            Box::new(|_| Case::new().dec(Dec::allow().set("verdict", "\"CONTAIN\""))),
        ),
        m(
            Code::LimitWithoutPayload,
            "LIMIT without transformed payload",
            Box::new(|_| Case::new().dec(Dec::allow().set("verdict", "\"LIMIT\""))),
        ),
        m(
            Code::MalformedDecision,
            "transformed payload not an object",
            Box::new(|_| Case::new().dec(Dec::allow().set("transformed_payload", "[]"))),
        ),
        m(
            Code::AuditUnavailable,
            "intent entry cannot be written",
            Box::new(|e| {
                e.audit.fail_at.store(0, Ordering::SeqCst);
                Case::new()
            }),
        ),
        m(
            Code::SpentStoreUnavailable,
            "spent store errors",
            Box::new(|e| {
                e.spent.fail.store(true, Ordering::SeqCst);
                Case::new()
            }),
        ),
        m(
            Code::BadTokenId,
            "spent store rejects id",
            Box::new(|e| {
                e.spent.invalid.store(true, Ordering::SeqCst);
                Case::new()
            }),
        ),
    ]
}

#[test]
fn every_refusal_path_refuses_with_its_code_and_audits() {
    let mut covered = std::collections::BTreeSet::new();
    for (code, name, mutate) in table() {
        let env = Env::new();
        let case = mutate(&env);
        let r = case.run(&env, &env.pep());
        let e = refused_with(&env, r, code);
        assert_eq!(env.effect_count(), 0, "{name}");
        // every refusal is audited (except when the audit itself is what failed)
        if code != Code::AuditUnavailable {
            assert!(e.audit.is_ok(), "{name}: refusal not audited");
            let log = env.audit.texts();
            let last = log.last().unwrap();
            assert!(
                last.contains(&format!(r#""code":"{}""#, code.as_str())),
                "{name}: {last}"
            );
        } else {
            assert!(e.audit.is_err());
        }
        covered.insert(code.as_str());
    }
    // every code except EffectPanicked and AlreadySpent (own tests) appears in the table
    assert!(covered.len() >= 28, "covered {}", covered.len());
}

#[test]
fn already_spent_on_replay_and_classes() {
    let env = Env::new();
    let pep = env.pep();
    assert!(Case::new().run(&env, &pep).is_ok());
    let r = Case::new().run(&env, &pep);
    let e = refused_with(&env, r, Code::AlreadySpent);
    assert_eq!(e.code.class(), Class::Denied);
    assert_eq!(Code::KeyStoreUnavailable.class(), Class::Indeterminate);
    assert_eq!(Code::SpentStoreUnavailable.class(), Class::Indeterminate);
    assert_eq!(Code::AuditUnavailable.class(), Class::Indeterminate);
    assert_eq!(Code::RevocationUnavailable.class(), Class::Indeterminate);
    assert_eq!(Code::VerdictDefer.class(), Class::Deferred);
}
