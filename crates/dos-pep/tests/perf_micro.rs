//! Perf baseline (ci/perf-baseline): PEP admission (verify, bind, spend once, audit, run)
//! with the in-memory test stores of `tests/common` (no disk I/O: the stores are not
//! what is measured here; the file-backed audit sink is measured in dos-audit).
//! Ignored by default; run with `cargo test --release -p dos-pep --test perf_micro -- --ignored`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;
#[path = "../../../perf/stats.rs"]
mod stats;

use common::*;
use dos_core::verdict::Verdict;
use dos_pep::Request;
use std::hint::black_box;

#[test]
#[ignore = "perf baseline; run explicitly"]
fn perf_pep_admit() {
    let (n, warmup) = stats::iters();
    let total = n + warmup;
    let env = Env::new();
    let pep = env.pep();
    // One-time tokens: a fresh signed decision per call, prepared outside the timed region.
    let prepared: Vec<(Vec<u8>, String, String)> = (0..=total)
        .map(|i| {
            let tok = format!("tok-{i}");
            let dec = Dec::allow().set("token_id", &format!("\"{tok}\""));
            (dec.json().into_bytes(), env.sign(&dec), tok)
        })
        .collect();
    let action = ACTION.as_bytes();
    let run = |i: usize, authority: Verdict| {
        let (d, s, t) = &prepared[i];
        let req = Request {
            decision: d,
            signature: s,
            action,
            token_id: t,
            now_unix_ms: NOW,
            authority,
            evaluators: &[],
        };
        pep.execute(&req, |permit| Ok::<_, ()>(black_box(permit.tool().len())))
    };
    // Sanity: the first call is admitted and the effect runs.
    assert!(run(0, Verdict::Allow).is_ok(), "allow path must admit");
    let mut seen_ok = 0usize;
    stats::bench("micro", "pep.execute.allow_inmem", 1, |i| {
        seen_ok += usize::from(black_box(run(i + 1, Verdict::Allow)).is_ok());
    });
    assert_eq!(seen_ok, total, "some allow calls were refused");
    // Refusal path: live authority says DENY, so the PEP verifies, refuses and audits it.
    let env2 = Env::new();
    let pep2 = env2.pep();
    let dec = Dec::allow();
    let bytes = dec.json().into_bytes();
    let sig = env2.sign(&dec);
    stats::bench("micro", "pep.execute.refused_authority_deny_inmem", 1, |_| {
        let req = Request {
            decision: &bytes,
            signature: &sig,
            action,
            token_id: "tok-1",
            now_unix_ms: NOW,
            authority: Verdict::Deny,
            evaluators: &[],
        };
        black_box(pep2.execute(&req, |_| Ok::<_, ()>(())).is_err());
    });
}
