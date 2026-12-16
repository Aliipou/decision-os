//! `Pep::execute` on arbitrary request bytes: decision, signature, action, token, time and
//! live verdicts. Half the time the decision is signed by the trusted kernel key over its
//! canonical bytes, so the rows after signature verification are reached too. Never
//! panics; every call keeps the invariants in `pep_common::call` (a refusal never runs
//! the effect and is audited; the effect runs only after its intent entry).
#![no_main]

#[path = "../pep_common.rs"]
mod pep_common;

use dos_core::canon::canonicalize;
use dos_core::sign::Domain;
use dos_pep::Request;
use libfuzzer_sys::arbitrary::{Result, Unstructured};
use libfuzzer_sys::fuzz_target;
use pep_common::{Env, call, kernel_key, verdict_of};

fn one(data: &[u8]) -> Result<()> {
    let mut u = Unstructured::new(data);
    let sign: bool = u.arbitrary()?;
    let decision: Vec<u8> = u.arbitrary()?;
    let mut signature: String = u.arbitrary()?;
    let action: Vec<u8> = u.arbitrary()?;
    let token: String = u.arbitrary()?;
    let now: i64 = u.arbitrary()?;
    let authority = verdict_of(u.arbitrary()?);
    let evs: Vec<u8> = u.arbitrary()?;
    let evaluators: Vec<_> = evs.into_iter().take(8).map(verdict_of).collect();
    if sign {
        if let Ok(jcs) = canonicalize(&decision) {
            signature = kernel_key().sign(Domain::Decision, &jcs).to_hex();
        }
    }
    let env = Env::new(Vec::new());
    let pep = env.pep();
    let req = Request {
        decision: &decision,
        signature: &signature,
        action: &action,
        token_id: &token,
        now_unix_ms: now,
        authority,
        evaluators: &evaluators,
    };
    if call(&env, &pep, &req).is_some() {
        // Same request again: the token is spent.
        assert!(call(&env, &pep, &req).is_none(), "replay ran the effect");
    }
    Ok(())
}

fuzz_target!(|data: &[u8]| {
    let _ = one(data);
});
