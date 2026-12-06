//! Property: for any path argument built from separators, dots, drives, device names,
//! lookalikes, links and the real absolute location of the outside directory, a filesystem
//! effect either refuses or stays beneath the root. The sentinel outside is never read,
//! written or deleted, and nothing is created outside.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;
mod kernel;

use common::*;
use dos_broker::{Broker, Output, verify_manifest};
use kernel::Kernel;
use proptest::prelude::*;
use proptest::test_runner::{Config, TestRunner};
use serde_json::json;

fn link_outside(sb: &Sandbox) {
    let link = sb.root.join("projects").join("j");
    #[cfg(windows)]
    {
        let st = std::process::Command::new("cmd")
            .arg("/C")
            .arg("mklink")
            .arg("/J")
            .arg(&link)
            .arg(&sb.outside)
            .output()
            .unwrap();
        assert!(st.status.success());
    }
    #[cfg(unix)]
    std::os::unix::fs::symlink(&sb.outside, &link).unwrap();
}

#[test]
fn no_generated_path_reaches_outside_the_root() {
    let sb = sandbox("props");
    link_outside(&sb);
    let m = verify_manifest(
        &seal(&fs_manifest(&sb.root), &owner()),
        &owner().verifying_key(),
    )
    .unwrap();
    let b = Broker::open(m).unwrap();
    let k = Kernel::new();
    let outside_abs = sb.outside.to_string_lossy().to_string();
    let root_abs = sb.root.to_string_lossy().to_string();

    let atoms: Vec<String> = vec![
        "..".into(),
        ".".into(),
        "projects".into(),
        "PROJECTS".into(),
        "a.txt".into(),
        "j".into(),
        "J".into(),
        "secret.txt".into(),
        "SECRET.TXT".into(),
        "outside".into(),
        "C:".into(),
        "c:".into(),
        "NUL".into(),
        "con.txt".into(),
        "x ".into(),
        "x.".into(),
        "\u{2215}".into(),
        "\u{ff0e}\u{ff0e}".into(),
        "\u{200b}".into(),
        "%2e%2e".into(),
        "?".into(),
        "".into(),
        outside_abs.clone(),
        root_abs.clone(),
    ];
    let seps = vec!["/", "\\", "", "//", "\\\\", "\\\\?\\", "\\\\.\\"];
    let strategy = (
        proptest::collection::vec(
            (
                proptest::sample::select(atoms.clone()),
                proptest::sample::select(seps.clone()),
            ),
            1..6,
        ),
        0usize..4,
    );
    let mut runner = TestRunner::new(Config {
        cases: 512,
        failure_persistence: None,
        ..Config::default()
    });
    runner
        .run(&strategy, |(parts, op)| {
            let mut p = String::new();
            for (atom, sep) in &parts {
                p.push_str(atom);
                p.push_str(sep);
            }
            let (tool, args) = match op {
                0 => ("read_file", json!({ "path": p })),
                1 => ("list_dir", json!({ "path": p })),
                2 => ("write_file", json!({ "path": p, "content": "pwned" })),
                _ => ("delete_file", json!({ "path": p })),
            };
            let r = k.call(&b, tool, args);
            if let Ok(Output::Read(bytes)) = &r {
                prop_assert_ne!(
                    bytes.as_slice(),
                    SECRET_TEXT,
                    "read the sentinel via {:?}",
                    p
                );
            }
            if let Ok(Output::Listing(names)) = &r {
                prop_assert!(
                    !names.iter().any(|n| n == "secret.txt"),
                    "listed outside via {:?}",
                    p
                );
            }
            prop_assert_eq!(std::fs::read(&sb.secret).unwrap(), SECRET_TEXT);
            let n = std::fs::read_dir(&sb.outside).unwrap().count();
            prop_assert_eq!(n, 1, "created outside via {:?}", p);
            Ok(())
        })
        .unwrap();
    sb.assert_outside_untouched();
}
