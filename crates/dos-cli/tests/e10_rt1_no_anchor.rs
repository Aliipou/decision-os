//! E10-RT1 through `decision-os audit verify`: a truncated log whose `<log>.anchor` was
//! deleted is refused; `--no-anchor` is the only way to verify without an anchor.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::PathBuf;
use std::process::{Command, Output};

use dos_audit::{AnchorConfig, FileSink};
use dos_core::sign::SigningKey;
use dos_core::store::AuditSink;

const BIN: &str = env!("CARGO_BIN_EXE_decision-os");
const SECRET: [u8; 32] = [5u8; 32];

fn run(args: &[&str]) -> Output {
    let mut c = Command::new(BIN);
    for k in [
        "DOS_AUDIT_MODE",
        "DOS_AUDIT_ANCHOR_URL",
        "DOS_AUDIT_LOG_ID",
        "DOS_AUDIT_ANCHOR_TOKEN",
        "DOS_AUDIT_ANCHOR_ALLOW_REMOTE_HTTP",
    ] {
        c.env_remove(k);
    }
    c.args(args).output().unwrap()
}

#[test]
fn audit_verify_refuses_truncated_log_with_deleted_anchor() {
    let d = std::env::temp_dir().join(format!("dos-cli-e10-rt1-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let p = d.join("audit.jsonl");
    let s = FileSink::open_configured(&p, &SECRET, &AnchorConfig::default()).unwrap();
    for i in 0..3 {
        s.append(format!("{{\"n\":{i}}}").as_bytes()).unwrap();
    }
    drop(s);
    let pk = SigningKey::from_bytes(&SECRET).verifying_key().to_hex();
    let ps = p.to_str().unwrap();
    let ok = run(&["audit", "verify", ps, "--key", &pk]);
    assert_eq!(ok.status.code(), Some(0), "{ok:?}");

    let text = std::fs::read_to_string(&p).unwrap();
    let first: String = text.split_inclusive('\n').take(1).collect();
    std::fs::write(&p, first).unwrap();
    let mut a = p.clone().into_os_string();
    a.push(".anchor");
    std::fs::remove_file(PathBuf::from(a)).unwrap();

    let o = run(&["audit", "verify", ps, "--key", &pk]);
    assert_eq!(o.status.code(), Some(1), "{o:?}");
    assert!(String::from_utf8_lossy(&o.stderr).contains("--no-anchor"));
    // The explicit opt-out checks only the chain and signatures (the truncation is then
    // invisible, which is why it is opt-in).
    let o = run(&["audit", "verify", ps, "--key", &pk, "--no-anchor"]);
    assert_eq!(o.status.code(), Some(0), "{o:?}");
}
