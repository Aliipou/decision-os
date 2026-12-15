//! task/decide-tighten RT-TIGHTEN-02: a record written by a current gateway without a client
//! never becomes an all-agents choice; only a legacy (unversioned) record keeps the legacy path
//! (ESCALATION.md E17).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::PathBuf;

use dos_ui::approvals::{resolve_for, write_pending, write_pending_for};
use dos_ui::learned::{load, remember};

fn tmpdir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("dos-ui-dtfix-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn a_current_record_without_a_client_is_not_remembered() {
    let d = tmpdir("current");
    let dir = d.join("approvals");
    let f = d.join("learned.json");
    for (i, client) in ["", "  ", "*"].into_iter().enumerate() {
        let id = format!("ask-{i}");
        write_pending_for(&dir, &id, client, "srv", "write_file", "r").unwrap();
        let r = resolve_for(&dir, &id, true).unwrap();
        assert!(!r.legacy, "{client:?}");
        assert!(remember(&f, &r, "allow").is_err(), "{client:?}");
        assert!(remember(&f, &r, "deny").is_err(), "{client:?}");
    }
    assert!(load(&f).is_empty(), "{:?}", load(&f));
    // the record itself is versioned
    write_pending_for(&dir, "ask-9", "agent-a", "srv", "t", "r").unwrap();
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("ask-9.json")).unwrap()).unwrap();
    assert_eq!(v["format"], 2, "{v}");
}

#[test]
fn only_a_legacy_unversioned_record_keeps_the_legacy_key() {
    let d = tmpdir("legacy");
    let dir = d.join("approvals");
    let f = d.join("learned.json");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("ask-1.json"),
        r#"{"id":"ask-1","server":"srv","tool":"rm","reason":"r","state":"pending","created_unix":1}"#,
    )
    .unwrap();
    let r = resolve_for(&dir, "ask-1", false).unwrap();
    assert!(r.legacy);
    remember(&f, &r, "deny").unwrap();
    assert_eq!(
        load(&f),
        vec![(
            dos_decision::learned_key("*", "srv", "rm"),
            "deny".to_owned()
        )]
    );
    // the old writer still writes the legacy (unversioned) shape
    write_pending(&dir, "ask-2", "srv", "rm", "r").unwrap();
    assert!(resolve_for(&dir, "ask-2", true).unwrap().legacy);
}
