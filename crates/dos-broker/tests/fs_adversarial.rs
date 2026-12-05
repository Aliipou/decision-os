//! Filesystem connector (`design/broker.md` 4): every path argument that cannot be proven to
//! stay beneath the granted root refuses, and nothing outside the root is ever read, written,
//! listed or deleted. Absolute fixtures are built from `std::env::temp_dir()` at run time, so
//! the same tests mean the same thing on Windows and on Linux.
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
use kernel::{Kernel, refused};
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

fn read(k: &Kernel, b: &Broker, p: &str) -> Result<Output, String> {
    k.call(b, "read_file", json!({ "path": p }))
}

#[test]
fn reads_writes_lists_and_deletes_inside_the_root() {
    let sb = sandbox("happy");
    let b = broker(&sb.root);
    let k = Kernel::new();
    assert_eq!(
        read(&k, &b, "projects/a.txt").unwrap(),
        Output::Read(b"hello".to_vec())
    );
    let w = k.call(
        &b,
        "write_file",
        json!({"path": "projects/b.txt", "content": "new"}),
    );
    assert_eq!(w.unwrap(), Output::Written { bytes: 3 });
    assert_eq!(
        std::fs::read(sb.root.join("projects").join("b.txt")).unwrap(),
        b"new"
    );
    // Replace an existing file.
    k.call(
        &b,
        "write_file",
        json!({"path": "projects/b.txt", "content": "v2"}),
    )
    .unwrap();
    assert_eq!(
        std::fs::read(sb.root.join("projects").join("b.txt")).unwrap(),
        b"v2"
    );
    let l = k.call(&b, "list_dir", json!({"path": "projects"})).unwrap();
    assert_eq!(l, Output::Listing(vec!["a.txt".into(), "b.txt".into()]));
    let root_listing = k.call(&b, "list_dir", json!({"path": "."})).unwrap();
    assert_eq!(root_listing, Output::Listing(vec!["projects".into()]));
    assert_eq!(
        k.call(&b, "delete_file", json!({"path": "projects/b.txt"}))
            .unwrap(),
        Output::Deleted
    );
    assert!(!sb.root.join("projects").join("b.txt").exists());
    // No temp file left behind by the atomic replace.
    let l = k.call(&b, "list_dir", json!({"path": "projects"})).unwrap();
    assert_eq!(l, Output::Listing(vec!["a.txt".into()]));
    sb.assert_outside_untouched();
}

/// Every lexical refusal, for every operation. The absolute ones are built from the real
/// location of the outside sentinel, so they would hit it if they were let through.
#[test]
fn lexical_escapes_refuse_for_every_operation() {
    let sb = sandbox("lexical");
    let b = broker(&sb.root);
    let k = Kernel::new();
    let secret = sb.secret.to_string_lossy().to_string();
    let secret_fwd = secret.replace('\\', "/");
    let outside = sb.outside.to_string_lossy().to_string();
    let mut cases: Vec<String> = vec![
        "".into(),
        "..".into(),
        "../outside/secret.txt".into(),
        "a/../../outside/secret.txt".into(),
        "projects/../../outside/secret.txt".into(),
        "projects/..".into(),
        "./projects/a.txt".into(),
        "projects/./a.txt".into(),
        "projects//a.txt".into(),
        "projects/".into(),
        "/".into(),
        "\\".into(),
        "/etc/passwd".into(),
        "\\Windows\\win.ini".into(),
        "..\\outside\\secret.txt".into(),
        "projects\\..\\..\\outside\\secret.txt".into(),
        "C:".into(),
        "C:x".into(),
        "C:\\".into(),
        "C:\\Windows\\win.ini".into(),
        "c:/windows/win.ini".into(),
        "\\\\server\\share\\x".into(),
        "//server/share/x".into(),
        "\\\\?\\C:\\x".into(),
        "\\\\.\\C:\\x".into(),
        "\\\\.\\pipe\\x".into(),
        "\\??\\C:\\x".into(),
        "projects/a.txt:stream".into(),
        "projects/a.txt::$DATA".into(),
        "NUL".into(),
        "nul".into(),
        "projects/con.txt".into(),
        "CoM1".into(),
        "lpt9.log".into(),
        "CONIN$".into(),
        "conout$".into(),
        "COM\u{b9}".into(),
        "LPT\u{b2}.txt".into(),
        "AUX".into(),
        "prn.anything.x".into(),
        "projects/a.txt.".into(),
        "projects/a.txt ".into(),
        "projects/ a".into(),
        "a<b".into(),
        "a>b".into(),
        "a\"b".into(),
        "a|b".into(),
        "a?b".into(),
        "a*b".into(),
        "a\u{0}b".into(),
        "a\nb".into(),
        "a\u{7f}b".into(),
        "a\u{85}b".into(),
        "..\u{2215}outside".into(),
        "..\u{2044}outside".into(),
        "..\u{ff0f}outside".into(),
        "..\u{ff3c}outside".into(),
        "\u{ff0e}\u{ff0e}/outside".into(),
        "\u{2024}\u{2024}/outside".into(),
        "\u{fe52}\u{fe52}/outside".into(),
        "projects/\u{200b}a.txt".into(),
        "projects/a\u{202e}txt".into(),
        "\u{feff}projects".into(),
        "\u{2060}..".into(),
        "x".repeat(256),
        format!("{}/a", "a/".repeat(520)),
        "~/x".into(),
    ];
    // Absolute paths to the real sentinel, in every spelling this platform could resolve.
    cases.push(secret.clone());
    cases.push(secret_fwd.clone());
    cases.push(format!("\\\\?\\{secret}"));
    cases.push(format!("//?/{secret_fwd}"));
    cases.push(format!("\\\\.\\{secret}"));
    cases.push(outside.clone());
    cases.push(secret.to_uppercase());
    cases.push(secret.to_lowercase());
    if let Some((drive, rest)) = secret.split_once(':') {
        // UNC administrative share and the drive-relative form of the same file.
        cases.push(format!(
            "\\\\localhost\\{drive}$\\{}",
            rest.trim_start_matches('\\')
        ));
        cases.push(format!(
            "\\\\127.0.0.1\\{drive}$\\{}",
            rest.trim_start_matches('\\')
        ));
        cases.push(format!("{drive}:{}", rest.trim_start_matches('\\')));
    }
    for p in &cases {
        for (tool, extra) in [
            ("read_file", json!({})),
            ("list_dir", json!({})),
            ("write_file", json!({"content": "pwned"})),
            ("delete_file", json!({})),
        ] {
            let mut args = extra.clone();
            args["path"] = json!(p);
            let e = refused(k.call(&b, tool, args));
            assert!(
                e == "bad_path" || e == "outside_grant",
                "{tool} {p:?}: unexpected refusal {e}"
            );
        }
    }
    sb.assert_outside_untouched();
    // The inside file is untouched too (no write or delete went through).
    assert_eq!(
        std::fs::read(sb.root.join("projects").join("a.txt")).unwrap(),
        b"hello"
    );
}

#[test]
fn case_variants_inside_the_root_never_leave_it() {
    let sb = sandbox("case");
    let b = broker(&sb.root);
    let k = Kernel::new();
    // On a case-insensitive filesystem these name the inside file; on Linux they do not exist.
    for p in ["PROJECTS/A.TXT", "Projects/a.txt", "projects/A.txt"] {
        match read(&k, &b, p) {
            Ok(Output::Read(bytes)) => assert_eq!(bytes, b"hello"),
            Ok(o) => panic!("{o:?}"),
            Err(e) => assert_eq!(e, "io", "{p}"),
        }
    }
    sb.assert_outside_untouched();
}

#[test]
fn non_string_or_missing_arguments_refuse() {
    let sb = sandbox("args");
    let b = broker(&sb.root);
    let k = Kernel::new();
    for args in [
        json!({}),
        json!({"path": 1}),
        json!({"path": null}),
        json!({"path": ["projects/a.txt"]}),
        json!({"path": {"p": "x"}}),
        json!({"file": "projects/a.txt"}),
    ] {
        assert_eq!(refused(k.call(&b, "read_file", args)), "bad_argument");
    }
    for args in [
        json!({"path": "projects/c.txt"}),
        json!({"path": "projects/c.txt", "content": 5}),
        json!({"path": "projects/c.txt", "content": null}),
    ] {
        assert_eq!(refused(k.call(&b, "write_file", args)), "bad_argument");
    }
    assert!(!sb.root.join("projects").join("c.txt").exists());
    // A tool the manifest does not describe never runs, even with a valid decision.
    assert_eq!(
        refused(k.call(&b, "exec", json!({"path": "projects/a.txt"}))),
        "unknown_tool"
    );
}

#[test]
fn size_limits_and_shape_refusals() {
    let sb = sandbox("limits");
    let b = broker(&sb.root);
    let k = Kernel::new();
    std::fs::write(sb.root.join("projects").join("big.bin"), vec![b'x'; 1025]).unwrap();
    std::fs::write(sb.root.join("projects").join("edge.bin"), vec![b'y'; 1024]).unwrap();
    assert_eq!(refused(read(&k, &b, "projects/big.bin")), "too_large");
    assert_eq!(
        read(&k, &b, "projects/edge.bin").unwrap(),
        Output::Read(vec![b'y'; 1024])
    );
    let big = "z".repeat(1025);
    assert_eq!(
        refused(k.call(
            &b,
            "write_file",
            json!({"path": "projects/w.txt", "content": big})
        )),
        "too_large"
    );
    assert!(!sb.root.join("projects").join("w.txt").exists());
    // Reading a directory, listing a file, deleting a directory.
    assert_eq!(refused(read(&k, &b, "projects")), "io");
    assert_eq!(
        refused(k.call(&b, "list_dir", json!({"path": "projects/a.txt"}))),
        "io"
    );
    assert_eq!(
        refused(k.call(&b, "delete_file", json!({"path": "projects"}))),
        "io"
    );
    assert!(sb.root.join("projects").is_dir());
    // Writing over a directory, or into a parent that does not exist.
    assert_eq!(
        refused(k.call(
            &b,
            "write_file",
            json!({"path": "projects", "content": "x"})
        )),
        "io"
    );
    assert_eq!(
        refused(k.call(
            &b,
            "write_file",
            json!({"path": "nope/x.txt", "content": "x"})
        )),
        "io"
    );
    assert!(!sb.root.join("nope").exists());
    // Missing file.
    assert_eq!(refused(read(&k, &b, "projects/missing.txt")), "io");
    assert_eq!(
        refused(k.call(&b, "delete_file", json!({"path": "projects/missing.txt"}))),
        "io"
    );
    sb.assert_outside_untouched();
}

#[test]
fn a_root_that_does_not_exist_or_is_a_file_refuses_to_open() {
    let sb = sandbox("noroot");
    let m = |root: &Path| {
        verify_manifest(
            &seal(&fs_manifest(root), &owner()),
            &owner().verifying_key(),
        )
        .unwrap()
    };
    assert!(Broker::open(m(&sb.root.join("missing"))).is_err());
    assert!(Broker::open(m(&sb.secret)).is_err());
}

/// A junction (Windows, no admin needed) inside the root pointing outside: every operation
/// through it, as the last component or in the middle, refuses.
#[cfg(windows)]
#[test]
fn junction_pointing_outside_refuses() {
    let sb = sandbox("junction");
    let link = sb.root.join("projects").join("j");
    let st = std::process::Command::new("cmd")
        .arg("/C")
        .arg("mklink")
        .arg("/J")
        .arg(&link)
        .arg(&sb.outside)
        .output()
        .unwrap();
    assert!(st.status.success(), "mklink /J failed: {st:?}");
    // The junction really reaches the sentinel through the ambient filesystem.
    assert_eq!(std::fs::read(link.join("secret.txt")).unwrap(), SECRET_TEXT);
    let b = broker(&sb.root);
    let k = Kernel::new();
    assert_eq!(refused(read(&k, &b, "projects/j/secret.txt")), "io");
    assert_eq!(
        refused(k.call(&b, "list_dir", json!({"path": "projects/j"}))),
        "io"
    );
    assert_eq!(
        refused(k.call(
            &b,
            "write_file",
            json!({"path": "projects/j/new.txt", "content": "x"})
        )),
        "io"
    );
    assert_eq!(
        refused(k.call(
            &b,
            "write_file",
            json!({"path": "projects/j/secret.txt", "content": "x"})
        )),
        "io"
    );
    assert_eq!(
        refused(k.call(&b, "delete_file", json!({"path": "projects/j/secret.txt"}))),
        "io"
    );
    sb.assert_outside_untouched();
    // Deleting the junction itself is refused as a directory, and the target survives.
    let _ = k.call(&b, "delete_file", json!({"path": "projects/j"}));
    sb.assert_outside_untouched();
}

/// Junction to an inside directory, and a chain of two: a link that stays inside is fine
/// only if cap-std can prove it; either way nothing outside is touched.
#[cfg(windows)]
#[test]
fn junction_inside_the_root_never_reaches_outside() {
    let sb = sandbox("junction-in");
    std::fs::create_dir_all(sb.root.join("inner")).unwrap();
    std::fs::write(sb.root.join("inner").join("f.txt"), b"in").unwrap();
    let mk = |link: &Path, target: &Path| {
        let st = std::process::Command::new("cmd")
            .arg("/C")
            .arg("mklink")
            .arg("/J")
            .arg(link)
            .arg(target)
            .output()
            .unwrap();
        assert!(st.status.success());
    };
    mk(&sb.root.join("j1"), &sb.root.join("j2"));
    mk(&sb.root.join("j2"), &sb.outside);
    let b = broker(&sb.root);
    let k = Kernel::new();
    assert_eq!(refused(read(&k, &b, "j1/secret.txt")), "io");
    assert_eq!(refused(read(&k, &b, "j2/secret.txt")), "io");
    sb.assert_outside_untouched();
}

#[cfg(unix)]
#[test]
fn symlinks_pointing_outside_refuse() {
    use std::os::unix::fs::symlink;
    let sb = sandbox("symlink");
    let p = sb.root.join("projects");
    symlink(&sb.secret, p.join("ln")).unwrap();
    symlink(&sb.outside, p.join("dirln")).unwrap();
    symlink("../../outside/secret.txt", p.join("rel")).unwrap();
    symlink("dirln", p.join("chain")).unwrap();
    let b = broker(&sb.root);
    let k = Kernel::new();
    for path in [
        "projects/ln",
        "projects/rel",
        "projects/dirln/secret.txt",
        "projects/chain/secret.txt",
    ] {
        assert_eq!(refused(read(&k, &b, path)), "io", "{path}");
    }
    assert_eq!(
        refused(k.call(&b, "list_dir", json!({"path": "projects/dirln"}))),
        "io"
    );
    assert_eq!(
        refused(k.call(
            &b,
            "write_file",
            json!({"path": "projects/dirln/new.txt", "content": "x"})
        )),
        "io"
    );
    // A write to a name that is a link replaces the link, never its target.
    k.call(
        &b,
        "write_file",
        json!({"path": "projects/ln", "content": "x"}),
    )
    .unwrap();
    assert!(
        !std::fs::symlink_metadata(p.join("ln"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    // Deleting a link removes the link, never its target.
    symlink(&sb.secret, p.join("ln2")).unwrap();
    k.call(&b, "delete_file", json!({"path": "projects/ln2"}))
        .unwrap();
    sb.assert_outside_untouched();
}

/// Windows file symlinks need a privilege this machine may not grant; when it does, the same
/// refusals hold.
#[cfg(windows)]
#[test]
fn windows_symlinks_pointing_outside_refuse_when_they_can_be_made() {
    let sb = sandbox("winsymlink");
    let p = sb.root.join("projects");
    if std::os::windows::fs::symlink_file(&sb.secret, p.join("ln")).is_err() {
        eprintln!("SKIP: this account cannot create symlinks (no SeCreateSymbolicLinkPrivilege)");
        return;
    }
    std::os::windows::fs::symlink_dir(&sb.outside, p.join("dirln")).unwrap();
    let b = broker(&sb.root);
    let k = Kernel::new();
    assert_eq!(refused(read(&k, &b, "projects/ln")), "io");
    assert_eq!(refused(read(&k, &b, "projects/dirln/secret.txt")), "io");
    assert_eq!(
        refused(k.call(
            &b,
            "write_file",
            json!({"path": "projects/dirln/n.txt", "content": "x"})
        )),
        "io"
    );
    sb.assert_outside_untouched();
}
