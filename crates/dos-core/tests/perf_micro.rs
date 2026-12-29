//! Perf baseline (ci/perf-baseline): canonical encoding and Ed25519 in dos-core.
//! Ignored by default; run with `cargo test --release -p dos-core --test perf_micro -- --ignored`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

#[path = "../../../perf/stats.rs"]
mod stats;

use dos_core::canon::{canonicalize, parse_strict, to_jcs};
use dos_core::sign::{Domain, SigningKey};
use std::hint::black_box;

/// The ~190-byte action shape used by docs/PROJECT.md section 4.1 and the PEP tests.
const ACTION: &str = r#"{"actor":"alice","tool":"send","action_purpose":"support","data_labels":["b","a"],"nonce":"n1","payload":{"to":"x","amt":5,"note":"hello world","path":"/home/u/docs/report.txt"}}"#;

#[test]
#[ignore = "perf baseline; run explicitly"]
fn perf_core() {
    let bytes = ACTION.as_bytes();
    stats::bench("micro", "core.canonicalize_action", 16, |_| {
        black_box(canonicalize(black_box(bytes)).unwrap());
    });
    stats::bench("micro", "core.parse_strict_action", 16, |_| {
        black_box(parse_strict(black_box(bytes)).unwrap());
    });
    let v = parse_strict(bytes).unwrap();
    stats::bench("micro", "core.to_jcs_action", 16, |_| {
        black_box(to_jcs(black_box(&v)).unwrap());
    });
    let jcs = canonicalize(bytes).unwrap();
    let sk = SigningKey::from_bytes(&[7u8; 32]);
    let vk = sk.verifying_key();
    stats::bench("micro", "core.ed25519_sign_decision", 1, |_| {
        black_box(sk.sign(Domain::Decision, black_box(&jcs)));
    });
    let sig = sk.sign(Domain::Decision, &jcs);
    stats::bench("micro", "core.ed25519_verify_decision", 1, |_| {
        vk.verify(Domain::Decision, black_box(&jcs), black_box(&sig))
            .unwrap();
    });
}
