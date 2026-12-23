//! Finding F-EF-1 (verif/methods-ef/findings.md): `dos_pep::Pep` over the real
//! `dos_audit::FileSink` refuses every permitted call. The PEP's intent entry has a
//! `kid` field (the decision's key id); FileSink reserves `kid` (with seq, prev_hash,
//! sig, entry_hash) and refuses the append as InvalidInput; the PEP then refuses with
//! `audit_unavailable`. Fail closed (no unsafe effect), but no grant is ever possible.
//!
//! The first test is the failing repro: ignored so the workspace stays green until the
//! owner decides the fix (escalation: it changes the audit entry schema of one side).
//! Run it with `cargo test -p dos-lincheck --test pep_filesink_compat -- --ignored`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use dos_audit::FileSink;
use dos_core::verdict::Verdict;
use dos_lincheck::fixture::{ACTION, EXPIRES, NOW, NoRevocations, TrustOne, decision};
use dos_pep::{Pep, Request};
use dos_store::SqliteSpentStore;

fn grant(dir: &std::path::Path) -> Result<(), String> {
    let store = SqliteSpentStore::open(dir.join("spent.db")).unwrap();
    let sink = FileSink::open(dir.join("audit.log"), &[9u8; 32]).unwrap();
    let keys = TrustOne::default();
    let pep = Pep::new(&keys, &NoRevocations, &store, &sink);
    let (bytes, sig) = decision("tok-1", EXPIRES).unwrap();
    let req = Request {
        decision: &bytes,
        signature: &sig,
        action: ACTION.as_bytes(),
        token_id: "tok-1",
        now_unix_ms: NOW,
        authority: Verdict::Allow,
        evaluators: &[],
    };
    pep.execute(&req, |_| Ok::<(), ()>(()))
        .map(|_| ())
        .map_err(|r| r.code.as_str().to_string())
}

fn scratch(n: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("dos-ef-compat-{n}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
#[ignore = "F-EF-1 open: PEP intent field `kid` is reserved by FileSink"]
fn pep_over_filesink_grants_a_valid_decision() {
    let d = scratch("grant");
    let r = grant(&d);
    let _ = std::fs::remove_dir_all(&d);
    assert_eq!(r, Ok(()), "a valid decision must be granted");
}
