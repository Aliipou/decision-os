//! A deferred refusal writes its typed reason into the signed log (`defer` field); other
//! entries keep exactly the oracle's fields, and the log still verifies.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use dos_audit::{FileSink, VerifyOptions, verify_file_with_anchor_file};
use dos_core::sign::SigningKey;
use dos_core::store::{KeyStore, StoreError};
use dos_exec::{AuditEvent, AuditSink, CoreAudit, DeferReason};

const SECRET: [u8; 32] = [9u8; 32];

struct Keys(String, [u8; 32]);
impl KeyStore for Keys {
    fn verifying_key(&self, kid: &str, _now: i64) -> Result<Option<[u8; 32]>, StoreError> {
        Ok((kid == self.0).then_some(self.1))
    }
}

#[test]
fn deferred_refusals_carry_the_typed_reason_and_the_log_verifies() {
    let d = std::env::temp_dir().join(format!("dos-exec-defer-audit-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let p = d.join("audit.jsonl");
    let audit = CoreAudit::new(FileSink::open(&p, &SECRET).unwrap());
    let ev = AuditEvent {
        tool: "fs/rm".into(),
        verdict: "DENY",
        reason: "choices disagree".into(),
        executed: false,
    };
    audit
        .record_deferred(&ev, DeferReason::RuleConflict)
        .unwrap();
    audit.record(&ev).unwrap();

    let sk = SigningKey::from_bytes(&SECRET);
    let keys = Keys(sk.kid().to_hex(), sk.verifying_key().to_bytes());
    let mut anchor = p.as_os_str().to_os_string();
    anchor.push(".anchor");
    let opts = VerifyOptions {
        keys: &keys,
        now_unix_ms: 0,
        python_compat: false,
        anchor: None,
    };
    let v = verify_file_with_anchor_file(&p, std::path::Path::new(&anchor), opts).unwrap();
    assert_eq!(v.entries, 2);
    let text = std::fs::read_to_string(&p).unwrap();
    let mut lines = text.lines();
    assert!(lines.next().unwrap().contains(r#""defer":"rule_conflict""#));
    assert!(!lines.next().unwrap().contains("defer"));
    let _ = std::fs::remove_dir_all(&d);
}
