//! Behaviour of `Pep::execute`: the permitting paths and every refusal row of
//! design/pep.md, each with "effect not run" and "exactly one audit entry".
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

mod common;

use common::*;
use dos_core::sign::Domain;
use dos_pep::{Class, Code, NoRevocation, Pep};
use serde_json::json;
use std::sync::atomic::{AtomicUsize, Ordering};

fn setup() -> (Keys, Spent, Audit) {
    (Keys::trusted(), Spent::new(), Audit::new())
}

#[test]
fn allow_runs_effect_once_with_intent_and_outcome() {
    let (k, s, a) = setup();
    let pep = Pep::new(&k, &s, &a);
    let calls = AtomicUsize::new(0);
    let case = Case::ok();
    let out = run(&pep, &case, &calls).expect("allowed");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let seen = out.effect.as_ref().unwrap();
    assert_eq!(seen.tool, "send");
    assert_eq!(seen.payload, json!({"to":"bob","amount":5,"card":"4111"}));
    assert!(s.is_spent("tok-1"));
    let e = a.json();
    assert_eq!(e.len(), 2, "intent + outcome: {e:?}");
    assert_eq!(e[0]["kind"], "intent");
    assert_eq!(e[0]["token_id"], "tok-1");
    assert_eq!(e[0]["actor"], "agent");
    assert_eq!(e[0]["tool"], "send");
    assert_eq!(e[0]["verdict"], "ALLOW");
    assert_eq!(e[0]["action_binding"], fp(&action()));
    assert_eq!(e[0]["payload_digest"].as_str().unwrap().len(), 64);
    assert_eq!(e[1]["kind"], "outcome");
    assert_eq!(e[1]["intent_hash"], e[0]["entry_hash"]);
    assert_eq!(e[1]["executed"], true);
    assert_eq!(e[1]["code"], "effect_ok");
    assert_eq!(out.intent.seq, 0);
    assert!(out.outcome.is_ok());
    // No secret payload in the audit, only its digest.
    for entry in &e {
        assert!(!entry.to_string().contains("4111"), "payload leaked: {entry}");
    }
}

#[test]
fn effect_error_is_recorded_as_effect_err() {
    let (k, s, a) = setup();
    let pep = Pep::new(&k, &s, &a);
    let case = Case::ok();
    let out = pep
        .execute(&case.req(), |_p| Err::<(), &str>("tool failed"))
        .expect("authorized");
    assert!(matches!(out.effect, Err(dos_pep::EffectError::Failed("tool failed"))));
    let e = a.json();
    assert_eq!(e[1]["code"], "effect_err");
    assert_eq!(e[1]["executed"], true);
}

#[test]
fn limit_runs_the_transformed_payload_not_the_raw_one() {
    let (k, s, a) = setup();
    let pep = Pep::new(&k, &s, &a);
    let act = action();
    let mut d = decision_for(&act);
    d["verdict"] = json!("LIMIT");
    d["transformed_payload"] = json!({"to":"bob","amount":5,"card":"[REDACTED]"});
    let calls = AtomicUsize::new(0);
    let out = run(&pep, &Case::new(&d, &act), &calls).expect("limit runs");
    assert_eq!(out.effect.unwrap().payload["card"], "[REDACTED]");
}

#[test]
fn limit_without_transformed_payload_refuses_and_does_not_spend() {
    let (k, s, a) = setup();
    let pep = Pep::new(&k, &s, &a);
    let act = action();
    let mut d = decision_for(&act);
    d["verdict"] = json!("LIMIT");
    let calls = AtomicUsize::new(0);
    assert_refused(run(&pep, &Case::new(&d, &act), &calls), "limit_without_payload", &calls, &a);
    assert_eq!(s.calls(), 0, "no spend");
}

#[test]
fn contain_with_tool_allowlisted_runs_and_hands_containment_to_effect() {
    let (k, s, a) = setup();
    let pep = Pep::new(&k, &s, &a);
    let act = action();
    let mut d = decision_for(&act);
    d["verdict"] = json!("CONTAIN");
    d["containment"] = json!({"sandbox":true,"network":"none","allowed_tools":["send"],"time_limit_seconds":5});
    d["transformed_payload"] = json!({"to":"bob","amount":5,"card":"[REDACTED]"});
    let case = Case::new(&d, &act);
    let out = pep
        .execute(&case.req(), |p| {
            let c = p.containment().expect("containment given to the effect");
            Ok::<_, ()>((p.verdict().as_str().to_owned(), dos_core::canon::to_jcs(c).unwrap(), dos_core::canon::to_jcs(p.payload()).unwrap()))
        })
        .expect("contain runs");
    let (v, c, p) = out.effect.unwrap();
    assert_eq!(v, "CONTAIN");
    assert!(String::from_utf8(c).unwrap().contains("\"network\":\"none\""));
    assert!(String::from_utf8(p).unwrap().contains("[REDACTED]"), "CONTAIN applies the redaction too");
}

#[test]
fn contain_with_empty_or_missing_allowlist_refuses() {
    for containment in [json!({"allowed_tools": []}), json!({"sandbox": true}), json!({"allowed_tools": ["other"]}), json!({"allowed_tools": "send"})] {
        let (k, s, a) = setup();
        let pep = Pep::new(&k, &s, &a);
        let act = action();
        let mut d = decision_for(&act);
        d["verdict"] = json!("CONTAIN");
        d["containment"] = containment.clone();
        let calls = AtomicUsize::new(0);
        let r = run(&pep, &Case::new(&d, &act), &calls);
        let code = if containment.get("allowed_tools").is_some_and(|v| !v.is_array()) {
            "malformed_decision"
        } else {
            "contain_not_allowed"
        };
        assert_refused(r, code, &calls, &a);
        assert_eq!(s.calls(), 0);
    }
    // No containment object at all.
    let (k, s, a) = setup();
    let pep = Pep::new(&k, &s, &a);
    let act = action();
    let mut d = decision_for(&act);
    d["verdict"] = json!("CONTAIN");
    let calls = AtomicUsize::new(0);
    assert_refused(run(&pep, &Case::new(&d, &act), &calls), "contain_not_allowed", &calls, &a);
}

#[test]
fn deny_and_defer_are_refused_with_distinct_classes() {
    for (verdict, code, class) in [
        ("DENY", "verdict_deny", Class::Denied),
        ("DEFER", "verdict_defer", Class::Deferred),
        ("allow", "verdict_deny", Class::Denied),
        ("ALLOW ", "verdict_deny", Class::Denied),
        ("PERMIT", "verdict_deny", Class::Denied),
    ] {
        let (k, s, a) = setup();
        let pep = Pep::new(&k, &s, &a);
        let act = action();
        let mut d = decision_for(&act);
        d["verdict"] = json!(verdict);
        let calls = AtomicUsize::new(0);
        let r = assert_refused(run(&pep, &Case::new(&d, &act), &calls), code, &calls, &a);
        assert_eq!(r.code.class(), class, "{verdict}");
        assert_eq!(a.json()[0]["class"], class.as_str());
        assert_eq!(s.calls(), 0);
    }
}

#[test]
fn non_string_or_missing_verdict_is_deny() {
    for v in [json!(0), json!(null), json!(["ALLOW"]), json!({"v":"ALLOW"})] {
        let (k, s, a) = setup();
        let pep = Pep::new(&k, &s, &a);
        let act = action();
        let mut d = decision_for(&act);
        d["verdict"] = v;
        let calls = AtomicUsize::new(0);
        assert_refused(run(&pep, &Case::new(&d, &act), &calls), "verdict_deny", &calls, &a);
    }
    let (k, s, a) = setup();
    let pep = Pep::new(&k, &s, &a);
    let act = action();
    let mut d = decision_for(&act);
    d.as_object_mut().unwrap().remove("verdict");
    let calls = AtomicUsize::new(0);
    assert_refused(run(&pep, &Case::new(&d, &act), &calls), "verdict_deny", &calls, &a);
}

#[test]
fn refused_entry_records_the_kernel_reason_only_when_authenticated() {
    let (k, s, a) = setup();
    let pep = Pep::new(&k, &s, &a);
    let act = action();
    let mut d = decision_for(&act);
    d["verdict"] = json!("DENY");
    d["reason"] = json!("legitimacy veto: no consent");
    let calls = AtomicUsize::new(0);
    assert_refused(run(&pep, &Case::new(&d, &act), &calls), "verdict_deny", &calls, &a);
    assert_eq!(a.json()[0]["reason"], "legitimacy veto: no consent");
    assert_eq!(a.json()[0]["tool"], "send", "a refused action still names its tool (AE-10)");

    // Forged: the attacker's reason never reaches the audit as if it were the kernel's.
    let (k, s, a) = setup();
    let pep = Pep::new(&k, &s, &a);
    let mut case = Case::new(&d, &act);
    case.sig = sign_with(&other_key(), Domain::Decision, &d);
    let calls = AtomicUsize::new(0);
    assert_refused(run(&pep, &case, &calls), "bad_signature", &calls, &a);
    assert_eq!(a.json()[0]["reason"], "");
}

#[test]
fn missing_token_and_token_mismatch() {
    let (k, s, a) = setup();
    let pep = Pep::new(&k, &s, &a);
    let act = action();
    let mut d = decision_for(&act);
    d.as_object_mut().unwrap().remove("token_id");
    let calls = AtomicUsize::new(0);
    assert_refused(run(&pep, &Case::new(&d, &act), &calls), "missing_token", &calls, &a);

    let (k, s, a) = setup();
    let pep = Pep::new(&k, &s, &a);
    let mut case = Case::ok();
    case.token = "tok-other".into();
    let calls = AtomicUsize::new(0);
    assert_refused(run(&pep, &case, &calls), "token_mismatch", &calls, &a);
    assert_eq!(s.calls(), 0);
}

#[test]
fn capability_mismatch_between_decision_and_action() {
    let (k, s, a) = setup();
    let pep = Pep::new(&k, &s, &a);
    let act = action();
    let mut d = decision_for(&act);
    d["capability"] = json!("tool:delete_everything");
    let calls = AtomicUsize::new(0);
    assert_refused(run(&pep, &Case::new(&d, &act), &calls), "capability_mismatch", &calls, &a);
}

#[test]
fn ambiguous_action_capability_versus_tool() {
    let (k, s, a) = setup();
    let pep = Pep::new(&k, &s, &a);
    let mut act = action();
    act["capability"] = json!("tool:other");
    let d = decision_for(&action());
    let calls = AtomicUsize::new(0);
    assert_refused(run(&pep, &Case::new(&d, &act), &calls), "ambiguous_action", &calls, &a);
}

#[test]
fn capability_only_action_is_accepted() {
    let (k, s, a) = setup();
    let pep = Pep::new(&k, &s, &a);
    let mut act = action();
    act.as_object_mut().unwrap().remove("tool");
    act["capability"] = json!("tool:send");
    let d = decision_for(&act);
    let calls = AtomicUsize::new(0);
    let out = run(&pep, &Case::new(&d, &act), &calls).expect("runs");
    assert_eq!(out.effect.unwrap().tool, "send");
}

#[test]
fn bad_version_and_kid_and_malformed_fields() {
    let cases: Vec<(&str, Box<dyn Fn(&mut serde_json::Value)>)> = vec![
        ("bad_version", Box::new(|d| d["v"] = json!(2))),
        ("bad_version", Box::new(|d| d["v"] = json!("1"))),
        ("bad_version", Box::new(|d| d["v"] = json!(1.5))),
        ("bad_version", Box::new(|d| { d.as_object_mut().unwrap().remove("v"); })),
        ("bad_kid", Box::new(|d| d["kid"] = json!("B1F1515D964CA23D4F37283C507551D3"))),
        ("bad_kid", Box::new(|d| d["kid"] = json!(5))),
        ("bad_kid", Box::new(|d| { d.as_object_mut().unwrap().remove("kid"); })),
        ("unknown_kid", Box::new(|d| d["kid"] = json!("00000000000000000000000000000000"))),
        ("malformed_decision", Box::new(|d| d["action_binding"] = json!(1))),
        ("malformed_decision", Box::new(|d| { d.as_object_mut().unwrap().remove("action_binding"); })),
        ("malformed_decision", Box::new(|d| d["action_ref"] = json!(null))),
        ("malformed_decision", Box::new(|d| d["issued_at_ms"] = json!("1000"))),
        ("malformed_decision", Box::new(|d| d["issued_at_ms"] = json!(1000.5))),
        ("malformed_decision", Box::new(|d| d["token_expires_at_ms"] = json!(9007199254740992_u64))),
        ("malformed_decision", Box::new(|d| { d.as_object_mut().unwrap().remove("token_expires_at_ms"); })),
        ("malformed_decision", Box::new(|d| d["token_id"] = json!(7))),
        ("malformed_decision", Box::new(|d| d["capability"] = json!(["tool:send"]))),
        ("malformed_decision", Box::new(|d| d["transformed_payload"] = json!([1]))),
        ("malformed_decision", Box::new(|d| d["capability_ids"] = json!("cap-1"))),
        ("malformed_decision", Box::new(|d| d["epoch"] = json!(-1))),
        ("malformed_decision", Box::new(|d| d["reason"] = json!(5))),
    ];
    for (code, mutate) in cases {
        let (k, s, a) = setup();
        let pep = Pep::new(&k, &s, &a);
        let act = action();
        let mut d = decision_for(&act);
        mutate(&mut d);
        let calls = AtomicUsize::new(0);
        let r = assert_refused(run(&pep, &Case::new(&d, &act), &calls), code, &calls, &a);
        assert_eq!(r.code.class(), Class::Denied, "{code} {d}");
        assert_eq!(s.calls(), 0);
    }
}

#[test]
fn key_store_unavailable_is_indeterminate() {
    let (k, s, a) = (Keys::unavailable(), Spent::new(), Audit::new());
    let pep = Pep::new(&k, &s, &a);
    let calls = AtomicUsize::new(0);
    let r = assert_refused(run(&pep, &Case::ok(), &calls), "key_store_unavailable", &calls, &a);
    assert_eq!(r.code.class(), Class::Indeterminate);
}

#[test]
fn untrusted_stored_key_is_refused() {
    // A key store that hands out a small-order point for the kid.
    let small_order = [0u8; 32]; // not a valid point encoding of a strong key
    let mut identity = [0u8; 32];
    identity[0] = 1; // the identity point, small order
    for bad in [small_order, identity] {
        let k = Keys {
            keys: vec![(kid(), bad)],
            unavailable: false,
        };
        let (s, a) = (Spent::new(), Audit::new());
        let pep = Pep::new(&k, &s, &a);
        let calls = AtomicUsize::new(0);
        assert_refused(run(&pep, &Case::ok(), &calls), "untrusted_key", &calls, &a);
    }
}

#[test]
fn spent_store_unavailable_is_indeterminate_and_effect_never_runs() {
    let (k, s, a) = setup();
    s.unavailable.store(true, Ordering::SeqCst);
    let pep = Pep::new(&k, &s, &a);
    let calls = AtomicUsize::new(0);
    let r = run(&pep, &Case::ok(), &calls).err().expect("refused");
    assert_eq!(r.code, Code::SpentStoreUnavailable);
    assert_eq!(r.code.class(), Class::Indeterminate);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let e = a.json();
    assert_eq!(e.len(), 2, "intent, then outcome with the refusal: {e:?}");
    assert_eq!(e[0]["kind"], "intent");
    assert_eq!(e[1]["kind"], "outcome");
    assert_eq!(e[1]["executed"], false);
    assert_eq!(e[1]["code"], "spent_store_unavailable");
    assert_eq!(e[1]["intent_hash"], e[0]["entry_hash"]);
    assert!(r.intent.is_some());
}

#[test]
fn already_spent_token_refused() {
    let (k, a) = (Keys::trusted(), Audit::new());
    let s = Spent::with_spent("tok-1");
    let pep = Pep::new(&k, &s, &a);
    let calls = AtomicUsize::new(0);
    let r = run(&pep, &Case::ok(), &calls).err().expect("refused");
    assert_eq!(r.code, Code::AlreadySpent);
    assert_eq!(r.code.class(), Class::Denied);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(a.json()[1]["code"], "already_spent");
}

#[test]
fn audit_failing_at_intent_refuses_before_spend() {
    let (k, s) = (Keys::trusted(), Spent::new());
    let a = Audit::failing();
    let pep = Pep::new(&k, &s, &a);
    let calls = AtomicUsize::new(0);
    let r = run(&pep, &Case::ok(), &calls).err().expect("refused");
    assert_eq!(r.code, Code::AuditUnavailable);
    assert_eq!(r.code.class(), Class::Indeterminate);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(s.calls(), 0, "token not burned when nothing was recorded");
    assert!(r.intent.is_none());
    assert!(r.audit.is_err());
}

#[test]
fn audit_failing_on_a_refusal_path_still_refuses_and_reports_it() {
    let (k, s) = (Keys::trusted(), Spent::new());
    let a = Audit::failing();
    let pep = Pep::new(&k, &s, &a);
    let act = action();
    let mut d = decision_for(&act);
    d["verdict"] = json!("DENY");
    let calls = AtomicUsize::new(0);
    let r = run(&pep, &Case::new(&d, &act), &calls).err().expect("refused");
    assert_eq!(r.code, Code::VerdictDeny, "the real reason is kept");
    assert!(r.audit.is_err(), "the caller learns the audit failed");
    assert_eq!(a.attempts(), 1);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[test]
fn outcome_audit_failure_is_reported_after_a_run_effect() {
    let (k, s) = (Keys::trusted(), Spent::new());
    let a = Audit::new();
    *a.fail_only.lock().unwrap() = Some(1);
    let pep = Pep::new(&k, &s, &a);
    let calls = AtomicUsize::new(0);
    let out = run(&pep, &Case::ok(), &calls).expect("effect ran");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(out.outcome.is_err());
    assert_eq!(a.len(), 1, "only the intent is durable");
}

#[test]
fn effect_panic_is_caught_after_spend_and_recorded() {
    let (k, s, a) = setup();
    let pep = Pep::new(&k, &s, &a);
    let case = Case::ok();
    let out = pep
        .execute(&case.req(), |_p| -> Result<(), ()> { panic!("tool blew up") })
        .expect("authorized");
    assert!(matches!(out.effect, Err(dos_pep::EffectError::Panicked)));
    assert!(s.is_spent("tok-1"));
    let e = a.json();
    assert_eq!(e.len(), 2);
    assert_eq!(e[1]["code"], "effect_panicked");
    assert_eq!(e[1]["executed"], true);
    // Replay after the panic is refused: the effect cannot run twice.
    let calls = AtomicUsize::new(0);
    let r = run(&pep, &case, &calls).err().expect("replay refused");
    assert_eq!(r.code, Code::AlreadySpent);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[test]
fn every_code_has_a_stable_unique_string_and_class() {
    let mut seen = std::collections::HashSet::new();
    for c in Code::ALL {
        assert!(seen.insert(c.as_str()), "duplicate {}", c.as_str());
        assert!(c.as_str().bytes().all(|b| b.is_ascii_lowercase() || b == b'_'));
        let _ = c.class();
    }
    assert!(Code::ALL.len() >= 30);
}

#[test]
fn no_revocation_type_is_usable_explicitly() {
    let (k, s, a) = setup();
    let pep: Pep<'_, Keys, Spent, Audit, NoRevocation> = Pep::new(&k, &s, &a);
    let calls = AtomicUsize::new(0);
    run(&pep, &Case::ok(), &calls).expect("runs");
}
