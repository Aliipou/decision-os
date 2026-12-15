//! E10 round 2, R2-2 sibling: `FileAnchor::publish` writes `<anchor>.tmp` before the
//! rename. A hard link (or other entry) planted at that name must never be written through.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;

use dos_audit::*;
use dos_core::sign::SigningKey;

const SECRET: [u8; 32] = [7u8; 32];

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("e10-r2tmp-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn head() -> Head {
    Head {
        seq: 0,
        entry_hash: "00".repeat(32),
    }
}

#[test]
fn planted_anchor_tmp_hardlink_does_not_overwrite_another_file() {
    let d = dir("link");
    let victim = d.join("victim.txt");
    std::fs::write(&victim, b"precious").unwrap();
    let anchor = d.join("audit.log.anchor");
    std::fs::hard_link(&victim, d.join("audit.log.anchor.tmp")).unwrap();
    let a = FileAnchor::mirror(&anchor, SigningKey::from_bytes(&SECRET));
    let _ = a.publish(&head());
    assert_eq!(
        std::fs::read(&victim).unwrap(),
        b"precious",
        "an unrelated file was truncated and overwritten through <anchor>.tmp"
    );
}

#[test]
fn planted_anchor_tmp_hardlink_does_not_block_a_good_publish() {
    let d = dir("link2");
    let victim = d.join("victim.txt");
    std::fs::write(&victim, b"precious").unwrap();
    let anchor = d.join("audit.log.anchor");
    std::fs::hard_link(&victim, d.join("audit.log.anchor.tmp")).unwrap();
    let a = FileAnchor::mirror(&anchor, SigningKey::from_bytes(&SECRET));
    a.publish(&head()).unwrap();
    assert_eq!(a.latest().unwrap(), Some(head()));
    assert_eq!(std::fs::read(&victim).unwrap(), b"precious");
}

#[test]
fn planted_anchor_directory_is_an_error_not_missing() {
    let d = dir("dir");
    let anchor = d.join("audit.log.anchor");
    std::fs::create_dir(&anchor).unwrap();
    let a = FileAnchor::mirror(&anchor, SigningKey::from_bytes(&SECRET));
    assert!(
        a.latest().is_err(),
        "a directory at the anchor path read as 'no anchor'"
    );
    assert!(a.publish(&head()).is_err());
}
