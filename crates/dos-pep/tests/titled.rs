//! Titled mode (`Pep::execute_titled`, workstream F): the registry's title verdict is met
//! with the signed, authority and evaluator verdicts; it can only lower them.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::*;
use dos_core::store::StoreError;
use dos_core::verdict::Verdict;
use dos_pep::{Access, Class, Code, Executed, Refusal, Request, TitleQuery, TitleSource};
use std::sync::Mutex;
use std::sync::atomic::Ordering;

const TITLE: &str =
    r#"{"object":"file:/a","principal":"0123456789abcdef0123456789abcdef","access":"exclusive"}"#;

struct Titles {
    verdict: Verdict,
    fail: bool,
    seen: Mutex<Vec<(String, String, Access)>>,
}

impl Titles {
    fn new(v: Verdict) -> Titles {
        Titles {
            verdict: v,
            fail: false,
            seen: Mutex::new(vec![]),
        }
    }
}

impl TitleSource for Titles {
    fn title_verdict(&self, q: &TitleQuery<'_>, _now: i64) -> Result<Verdict, StoreError> {
        self.seen
            .lock()
            .unwrap()
            .push((q.object.into(), q.principal.into(), q.access));
        if self.fail {
            return Err(StoreError::Unavailable);
        }
        Ok(self.verdict)
    }
}

fn run(case: &Case, env: &Env, titles: &Titles) -> Result<Executed<String, ()>, Refusal> {
    let bytes = case.dec.json().into_bytes();
    let sig = case.sig.clone().unwrap_or_else(|| env.sign(&case.dec));
    let req = Request {
        decision: &bytes,
        signature: &sig,
        action: case.action.as_bytes(),
        token_id: &case.token,
        now_unix_ms: case.now,
        authority: case.authority,
        evaluators: &case.evaluators,
    };
    env.pep().execute_titled(&req, titles, |permit| {
        env.effects.fetch_add(1, Ordering::SeqCst);
        Ok(permit.tool().to_string())
    })
}

fn titled() -> Case {
    Case::new().dec(Dec::allow().set("title", TITLE))
}

#[test]
fn owner_allow_runs_and_the_question_is_the_signed_one() {
    let env = Env::new();
    let t = Titles::new(Verdict::Allow);
    let r = run(&titled(), &env, &t);
    assert!(r.is_ok(), "{:?}", r.err().map(|e| e.code));
    assert_eq!(env.effect_count(), 1);
    let seen = t.seen.lock().unwrap();
    assert_eq!(
        seen.as_slice(),
        &[(
            "file:/a".to_string(),
            "0123456789abcdef0123456789abcdef".to_string(),
            Access::Exclusive
        )]
    );
}

#[test]
fn title_defer_refuses_as_deferred() {
    let env = Env::new();
    let e = refused_with(
        &env,
        run(&titled(), &env, &Titles::new(Verdict::Defer)),
        Code::TitleDefer,
    );
    assert_eq!(e.class(), Class::Deferred);
    assert!(e.audit.is_ok());
    assert!(env.audit.texts().last().unwrap().contains("title_defer"));
}

#[test]
fn title_deny_refuses() {
    let env = Env::new();
    let e = refused_with(
        &env,
        run(&titled(), &env, &Titles::new(Verdict::Deny)),
        Code::TitleDeny,
    );
    assert_eq!(e.class(), Class::Denied);
}

#[test]
fn title_source_error_refuses_indeterminate() {
    let env = Env::new();
    let mut t = Titles::new(Verdict::Allow);
    t.fail = true;
    let e = refused_with(&env, run(&titled(), &env, &t), Code::TitleUnavailable);
    assert_eq!(e.class(), Class::Indeterminate);
}

#[test]
fn missing_or_malformed_title_refuses_before_any_lookup() {
    for raw in [
        None,
        Some(r#""file:/a""#),
        Some(r#"{"object":"file:/a","principal":"p"}"#),
        Some(r#"{"object":"file:/a","principal":"p","access":"own"}"#),
        Some(r#"{"object":"","principal":"p","access":"use"}"#),
        Some(r#"{"object":"file:/a","principal":"p","access":"use","extra":1}"#),
        Some(r#"{"object":1,"principal":"p","access":"use"}"#),
    ] {
        let env = Env::new();
        let dec = match raw {
            None => Dec::allow(),
            Some(r) => Dec::allow().set("title", r),
        };
        let t = Titles::new(Verdict::Allow);
        refused_with(
            &env,
            run(&Case::new().dec(dec), &env, &t),
            Code::TitleMissing,
        );
        assert!(t.seen.lock().unwrap().is_empty(), "{raw:?}");
    }
}

#[test]
fn the_title_cannot_be_swapped_after_signing() {
    let env = Env::new();
    let signed = titled();
    let sig = env.sign(&signed.dec);
    let other = Dec::allow().set(
        "title",
        r#"{"object":"file:/mine","principal":"0123456789abcdef0123456789abcdef","access":"exclusive"}"#,
    );
    let t = Titles::new(Verdict::Allow);
    let case = Case::new().dec(other).sig(&sig);
    refused_with(&env, run(&case, &env, &t), Code::BadSignature);
    assert!(t.seen.lock().unwrap().is_empty());
}

#[test]
fn title_allow_never_raises_a_lower_verdict() {
    let t = Titles::new(Verdict::Allow);
    let env = Env::new();
    let case = titled().auth(Verdict::Defer, &[]);
    refused_with(&env, run(&case, &env, &t), Code::VerdictDefer);
    let env = Env::new();
    let case = titled().auth(Verdict::Deny, &[]);
    refused_with(&env, run(&case, &env, &t), Code::VerdictDeny);
    let env = Env::new();
    let case = Case::new().dec(Dec::allow().set("title", TITLE).set("verdict", "\"DENY\""));
    refused_with(&env, run(&case, &env, &t), Code::VerdictDeny);
}

#[test]
fn title_limit_obliges_a_minimized_payload() {
    let env = Env::new();
    refused_with(
        &env,
        run(&titled(), &env, &Titles::new(Verdict::Limit)),
        Code::LimitWithoutPayload,
    );
}

#[test]
fn untitled_execute_is_unchanged() {
    // `execute` ignores a title member; the titled path is opt-in by the deployment.
    let env = Env::new();
    let r = titled().run(&env, &env.pep());
    assert!(r.is_ok());
}

#[test]
fn every_title_verdict_meets_correctly() {
    for tv in Verdict::ALL {
        let env = Env::new();
        let r = run(&titled(), &env, &Titles::new(tv));
        match tv {
            Verdict::Allow => assert!(r.is_ok()),
            Verdict::Limit => assert_eq!(r.err().map(|e| e.code), Some(Code::LimitWithoutPayload)),
            Verdict::Contain => assert_eq!(r.err().map(|e| e.code), Some(Code::ContainNotAllowed)),
            Verdict::Defer => assert_eq!(r.err().map(|e| e.code), Some(Code::TitleDefer)),
            Verdict::Deny => assert_eq!(r.err().map(|e| e.code), Some(Code::TitleDeny)),
        }
    }
}
