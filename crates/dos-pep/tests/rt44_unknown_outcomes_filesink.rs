//! rt/44-v1: over the real FileSink, unknown_outcomes works on the stored lines.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
mod common;
use common::{Case, Env};
use dos_audit::FileSink;
use dos_core::canon::parse_strict;
use dos_pep::{Pep, unknown_outcomes};

#[test]
fn unknown_outcomes_over_real_file_sink() {
    let env = Env::new();
    let dir = std::env::temp_dir().join(format!("rt44-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("audit.log");
    std::fs::File::create(&log).unwrap();
    let sink = FileSink::open(&log, &[9u8; 32]).unwrap();
    let pep = Pep::new(&env.keys, &env.rev, &env.spent, &sink);
    let case = Case::new();
    let bytes = case.dec.json().into_bytes();
    let sig = env.sign(&case.dec);
    let req = dos_pep::Request {
        decision: &bytes, signature: &sig, action: case.action.as_bytes(), token_id: &case.token,
        now_unix_ms: case.now, authority: case.authority, evaluators: &case.evaluators,
    };
    let ex = pep.execute(&req, |_p| Ok::<(), ()>(())).ok().unwrap();
    assert!(ex.outcome.is_ok());
    let text = std::fs::read_to_string(&log).unwrap();
    let lines: Vec<_> = text.lines().collect();
    assert_eq!(lines.len(), 2);
    let all: Vec<_> = lines.iter().map(|l| parse_strict(l.as_bytes()).unwrap()).collect();
    assert!(unknown_outcomes(&all).is_empty(), "complete pair reported unknown");
    let only_intent = vec![all[0].clone()];
    let u = unknown_outcomes(&only_intent);
    assert_eq!(u, vec![ex.intent.entry_hash.clone()], "intent w/o outcome not reported by receipt hash");
    assert!(lines[0].contains("\"decision_kid\""));
    let _ = std::fs::remove_dir_all(&dir);
}
