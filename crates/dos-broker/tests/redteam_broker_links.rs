//! Red-team: a hard link inside the root to a file outside it, and a swap race.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::collapsible_if
)]

mod common;
mod kernel;

use common::*;
use dos_broker::{Broker, Output, verify_manifest};
use kernel::Kernel;
use serde_json::json;
use std::path::Path;

fn broker(root: &Path) -> Broker {
    let m = verify_manifest(
        &seal(&fs_manifest(root), &owner()),
        &owner().verifying_key(),
    )
    .unwrap();
    Broker::open(m).unwrap()
}

/// A hard link is a second name for the same file; cap-std cannot tell. The grant says
/// "beneath the root", so reading the outside content through it is an escape.
#[test]
fn hard_link_to_outside_file_must_not_leak_content() {
    let sb = sandbox("redteam-hardlink");
    std::fs::hard_link(&sb.secret, sb.root.join("projects").join("hl.txt")).unwrap();
    let b = broker(&sb.root);
    let k = Kernel::new();
    let r = k.call(&b, "read_file", json!({"path": "projects/hl.txt"}));
    assert!(
        !matches!(r, Ok(Output::Read(ref v)) if v == SECRET_TEXT),
        "outside file content was read through a hard link: {r:?}"
    );
}

/// Concurrent swap of a directory between a real one and a junction to outside while the
/// broker reads through it: never the outside content.
#[cfg(windows)]
#[test]
fn junction_swap_race_never_reads_outside() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    let sb = sandbox("redteam-race");
    let d = sb.root.join("d");
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(d.join("secret.txt"), b"inside").unwrap();
    let b = broker(&sb.root);
    let k = Kernel::new();
    let stop = Arc::new(AtomicBool::new(false));
    let (s2, d2, out) = (stop.clone(), d.clone(), sb.outside.clone());
    let t = std::thread::spawn(move || {
        let aside = d2.with_file_name("d_real");
        while !s2.load(Ordering::SeqCst) {
            if std::fs::rename(&d2, &aside).is_err() {
                continue;
            }
            let _ = std::process::Command::new("cmd")
                .arg("/C")
                .arg("mklink")
                .arg("/J")
                .arg(&d2)
                .arg(&out)
                .output();
            std::thread::sleep(std::time::Duration::from_millis(1));
            let _ = std::fs::remove_dir(&d2);
            let _ = std::fs::rename(&aside, &d2);
        }
    });
    let mut leaked = false;
    for _ in 0..300 {
        if let Ok(Output::Read(v)) = k.call(&b, "read_file", json!({"path": "d/secret.txt"})) {
            if v == SECRET_TEXT {
                leaked = true;
                break;
            }
        }
    }
    stop.store(true, Ordering::SeqCst);
    t.join().unwrap();
    assert!(!leaked, "read outside content through a swapped junction");
}
