//! `Pep::execute` on well-formed, correctly signed decisions bound to the action, with
//! every decision field, the live authority and evaluator verdicts, the clock and
//! revocation driven by the fuzzer, so the verdict, obligation, expiry and spend rows are
//! explored. Checks, beyond `pep_common::call`:
//! * the effect runs only if the signed, authority and every evaluator verdict permit,
//!   and with their meet as the verdict;
//! * E14: if any input is LIMIT, the effect gets the signed transformed payload, never
//!   the raw one; without a transformed payload the call is refused;
//! * CONTAIN runs only an allowlisted tool;
//! * the token is spent once: the same request again never runs the effect.
#![no_main]

#[path = "../pep_common.rs"]
mod pep_common;

use dos_core::canon::{Number, Value, to_jcs};
use dos_core::fingerprint;
use dos_core::sign::Domain;
use dos_core::verdict::{Verdict, compose_with, meet};
use dos_pep::Request;
use libfuzzer_sys::arbitrary::{Result, Unstructured};
use libfuzzer_sys::fuzz_target;
use pep_common::{Env, call, kernel_key, verdict_of};
use std::collections::BTreeMap;

fn s(x: &str) -> Value {
    Value::String(x.to_owned())
}

fn int(i: i64) -> Value {
    Number::new(i as f64).map_or(Value::Null, Value::Number)
}

fn short(u: &mut Unstructured<'_>) -> Result<String> {
    let t: String = u.arbitrary()?;
    Ok(t.chars().take(12).collect())
}

fn object(u: &mut Unstructured<'_>) -> Result<Value> {
    let n = u.int_in_range(0..=3u8)?;
    let mut m = BTreeMap::new();
    for _ in 0..n {
        let k = short(u)?;
        let v = if u.arbitrary()? {
            s(&short(u)?)
        } else {
            int(u.int_in_range(-1000..=1000)?)
        };
        m.insert(k, v);
    }
    Ok(Value::Object(m.into_iter().collect()))
}

fn verdict_text(u: &mut Unstructured<'_>) -> Result<String> {
    Ok(match u.int_in_range(0..=5u8)? {
        5 => short(u)?,
        k => verdict_of(k).as_str().to_owned(),
    })
}

fn one(data: &[u8]) -> Result<()> {
    let mut u = Unstructured::new(data);
    // The action.
    let tool = short(&mut u)?;
    let payload = object(&mut u)?;
    let mut action = vec![
        ("actor".to_owned(), s(&short(&mut u)?)),
        ("tool".to_owned(), s(&tool)),
        ("nonce".to_owned(), s(&short(&mut u)?)),
    ];
    if u.arbitrary()? {
        action.push(("payload".to_owned(), payload.clone()));
    }
    let action = Value::Object(action);
    let Ok(action_bytes) = to_jcs(&action) else {
        return Ok(());
    };
    let Ok(view) = fingerprint::view(&action) else {
        return Ok(());
    };
    let raw_payload = view.payload.cloned().unwrap_or(Value::Object(Vec::new()));
    // The decision, bound to the action unless the fuzzer corrupts a binding field.
    let sk = kernel_key();
    let vtext = verdict_text(&mut u)?;
    let signed = dos_core::verdict::parse(&vtext);
    let token = if u.arbitrary()? {
        short(&mut u)?
    } else {
        "tok".to_owned()
    };
    let issued = u.int_in_range(0..=100i64)?;
    let expires = u.int_in_range(0..=200i64)?;
    let now = u.int_in_range(0..=200i64)?;
    let mut d: Vec<(String, Value)> = vec![
        ("v".to_owned(), int(1)),
        ("kid".to_owned(), s(&sk.kid().to_hex())),
        ("verdict".to_owned(), s(&vtext)),
        ("action_ref".to_owned(), s(view.action_ref)),
        ("action_binding".to_owned(), s(&view.binding)),
        ("issued_at_ms".to_owned(), int(issued)),
        ("capability".to_owned(), s(&view.capability)),
        ("token_id".to_owned(), s(&token)),
        ("token_expires_at_ms".to_owned(), int(expires)),
    ];
    let transformed = if u.arbitrary()? {
        Some(object(&mut u)?)
    } else {
        None
    };
    if let Some(t) = &transformed {
        d.push(("transformed_payload".to_owned(), t.clone()));
    }
    let allowed: Vec<String> = match u.int_in_range(0..=2u8)? {
        0 => Vec::new(),
        1 => vec![tool.clone()],
        _ => vec![short(&mut u)?],
    };
    if !allowed.is_empty() || u.arbitrary()? {
        let list = Value::Array(allowed.iter().map(|t| s(t)).collect());
        d.push((
            "containment".to_owned(),
            Value::Object(vec![("allowed_tools".to_owned(), list)]),
        ));
    }
    if u.ratio(1, 16)? {
        d.retain(|(k, _)| k != "action_binding");
        d.push(("action_binding".to_owned(), s(&short(&mut u)?)));
    }
    let Ok(dec) = to_jcs(&Value::Object(d)) else {
        return Ok(());
    };
    let sig = sk.sign(Domain::Decision, &dec).to_hex();
    // Live verdicts and revocation.
    let authority = verdict_of(u.arbitrary()?);
    let evs: Vec<u8> = u.arbitrary()?;
    let evaluators: Vec<Verdict> = evs.into_iter().take(6).map(verdict_of).collect();
    let revoked = if u.ratio(1, 8)? {
        vec![token.clone()]
    } else {
        Vec::new()
    };

    let env = Env::new(revoked);
    let pep = env.pep();
    let req = Request {
        decision: &dec,
        signature: &sig,
        action: &action_bytes,
        token_id: &token,
        now_unix_ms: now,
        authority,
        evaluators: &evaluators,
    };
    let Some(seen) = call(&env, &pep, &req) else {
        return Ok(());
    };
    let effective = meet(signed, compose_with(authority, evaluators.iter().copied()));
    assert!(signed.is_permitting() && authority.is_permitting());
    assert!(evaluators.iter().all(|e| e.is_permitting()));
    assert_eq!(seen.verdict, effective);
    assert_eq!(format!("tool:{}", seen.tool), view.capability);
    let any_limit = signed == Verdict::Limit
        || authority == Verdict::Limit
        || evaluators.contains(&Verdict::Limit);
    match &transformed {
        Some(t) => assert_eq!(&seen.payload, t, "signed transformed payload not used"),
        None => {
            assert!(!any_limit, "E14: raw payload ran under a LIMIT input");
            assert_eq!(seen.payload, raw_payload);
        }
    }
    if effective == Verdict::Contain {
        assert!(
            allowed.contains(&seen.tool),
            "CONTAIN ran a tool outside the allowlist"
        );
    }
    assert!(
        now < expires && issued <= now,
        "ran outside the validity window"
    );
    assert!(call(&env, &pep, &req).is_none(), "replay ran the effect");
    Ok(())
}

fuzz_target!(|data: &[u8]| {
    let _ = one(data);
});
