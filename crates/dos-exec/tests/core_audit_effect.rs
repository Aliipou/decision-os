//! `CoreAudit::record_effect`: the effect and resource ids land in the signed entry and the
//! log still verifies (`design/broker.md`).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use dos_audit::{FileSink, VerifyOptions, verify_file_with_anchor_file};
use dos_core::sign::SigningKey;
use dos_core::store::{KeyStore, StoreError};
use dos_exec::{AuditEvent, AuditSink, CoreAudit, EffectNote};

const SECRET: [u8; 32] = [9u8; 32];

struct Keys(String, [u8; 32]);
impl KeyStore for Keys {
    fn verifying_key(&self, kid: &str, _now: i64) -> Result<Option<[u8; 32]>, StoreError> {
        Ok((kid == self.0).then_some(self.1))
    }
}

#[test]
fn effect_and_resources_are_in_the_signed_entry() {
    let d = std::env::temp_dir().join(format!("dos-exec-effect-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let p = d.join("audit.jsonl");
    let audit = CoreAudit::new(FileSink::open(&p, &SECRET).unwrap());
    let ev = AuditEvent {
        tool: "files/write_file".into(),
        verdict: "ALLOW",
        reason: "ok".into(),
        executed: true,
    };
    audit
        .record_effect(
            &ev,
            &EffectNote {
                effect: "fs.write".into(),
                resources: vec!["fs:files:a/b.txt".into(), "fs:files:\u{2028}x".into()],
            },
        )
        .unwrap();
    audit.record_effect(&ev, &EffectNote::unknown()).unwrap();

    let sk = SigningKey::from_bytes(&SECRET);
    let keys = Keys(sk.kid().to_hex(), sk.verifying_key().to_bytes());
    let mut anchor = p.as_os_str().to_os_string();
    anchor.push(".anchor");
    let v = verify_file_with_anchor_file(
        &p,
        std::path::Path::new(&anchor),
        VerifyOptions {
            keys: &keys,
            now_unix_ms: 0,
            python_compat: false,
            anchor: None,
        },
    )
    .unwrap();
    assert_eq!(v.entries, 2);
    let text = std::fs::read_to_string(&p).unwrap();
    let mut lines = text.lines();
    let first: serde_json::Value = serde_json::from_str(lines.next().unwrap()).unwrap();
    assert_eq!(first["effect"], "fs.write");
    assert_eq!(
        first["resources"],
        serde_json::json!(["fs:files:a/b.txt", "fs:files: x"])
    );
    assert_eq!(first["payload_digest"], serde_json::Value::Null);
    let second: serde_json::Value = serde_json::from_str(lines.next().unwrap()).unwrap();
    assert_eq!(second["effect"], "unknown_effect");
    assert_eq!(second["resources"], serde_json::json!([]));
    let _ = std::fs::remove_dir_all(&d);
}
