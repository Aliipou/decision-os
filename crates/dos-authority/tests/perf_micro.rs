//! Perf baseline (ci/perf-baseline): capability chain verification in dos-authority.
//! Ignored by default; run with `cargo test --release -p dos-authority --test perf_micro -- --ignored`.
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
use dos_authority::mint::issue_root;
use dos_authority::verify_chain;
use std::hint::black_box;

#[test]
#[ignore = "perf baseline; run explicitly"]
fn perf_chain_verify() {
    let keys = Keys::trusting(&[&root()]);
    let revs = Revs::clean();
    let one = vec![issue_root(&root(), &grant("agent:x", &["tool:send_email"], &X, FAR, 1)).unwrap()];
    let three = chain3();
    verify(&one).unwrap();
    verify(&three).unwrap();
    stats::bench("micro", "authority.verify_chain.depth1", 1, |_| {
        black_box(verify_chain(black_box(&one), &keys, &revs, NOW).unwrap());
    });
    stats::bench("micro", "authority.verify_chain.depth3", 1, |_| {
        black_box(verify_chain(black_box(&three), &keys, &revs, NOW).unwrap());
    });
}
