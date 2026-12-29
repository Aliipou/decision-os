//! Finding DOS-TR-1 (found by trace refinement checking in verif-methods-lab): the PEP cannot run any effect
//! over dos-audit's `FileSink`, the only production `AuditSink`. `audit::intent` writes a `kid` member, and
//! `FileSink` refuses any entry that contains a member it reserves (`seq`, `prev_hash`, `entry_hash`, `sig`,
//! `kid`), so every permitted call is refused as `audit_unavailable` (fail closed, but total denial of service).
//! This test states the intended behaviour and FAILS on rust/integrate faf0415.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::{Case, Env};
use dos_audit::FileSink;
use dos_pep::Pep;

#[test]
fn a_valid_allow_runs_its_effect_over_the_real_file_sink() {
    let env = Env::new();
    let dir = std::env::temp_dir().join(format!("dos-tr1-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("audit.log");
    std::fs::File::create(&log).unwrap();
    let sink = FileSink::open(&log, &[9u8; 32]).unwrap();
    let pep = Pep::new(&env.keys, &env.rev, &env.spent, &sink);
    let case = Case::new();
    let bytes = case.dec.json().into_bytes();
    let sig = env.sign(&case.dec);
    let req = dos_pep::Request {
        decision: &bytes,
        signature: &sig,
        action: case.action.as_bytes(),
        token_id: &case.token,
        now_unix_ms: case.now,
        authority: case.authority,
        evaluators: &case.evaluators,
    };
    let r = pep.execute(&req, |_p| Ok::<(), ()>(()));
    match r {
        Ok(e) => assert!(e.result.is_ok()),
        Err(refusal) => panic!(
            "valid ALLOW refused over FileSink: {:?} (audit {:?})",
            refusal.code, refusal.audit
        ),
    }
}
