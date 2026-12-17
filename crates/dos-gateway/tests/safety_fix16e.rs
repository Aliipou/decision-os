//! PR #16 round-5 fixes (F1-F7): the sides the reviewer's `rv16e_probe` does not pin.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;

use dos_decision::{FixedEnv, Flavor};
use dos_gateway::selfprotect::SelfProtection;
use serde_json::{Value, json};

fn posix() -> SelfProtection {
    SelfProtection::new(
        &[
            PathBuf::from("/home/ali/.decision-os"),
            PathBuf::from("/srv/dos/state"),
        ],
        FixedEnv {
            flavor: Flavor::Posix,
            vars: vec![("HOME".into(), "/home/ali".into())],
        },
    )
}

fn check(p: &SelfProtection, tool: &str, args: &Value) -> Option<String> {
    p.check(tool, args.as_object().unwrap())
}

/// F1: a zero step is 1, also in non-shell values.
#[test]
fn f1_zero_step_in_a_path_value() {
    let p = posix();
    for v in [
        "/srv/dos/stat{e..e..0}/policy.toml",
        "/home/ali/.decision-{o..o..-0}s/keys",
        // `o` is neither end point: only the zero step read as 1 produces it.
        "/home/ali/.decision-{n..p..0}s/keys",
    ] {
        assert!(
            check(&p, "read_file", &json!({ "path": v })).is_some(),
            "{v}"
        );
    }
}

/// F2: a quoted group stays literal (no false alternative), an unquoted one still expands.
#[test]
fn f2_quoted_braces() {
    let p = posix();
    assert!(
        check(
            &p,
            "run_command",
            &json!({"command": "cat /srv/dos/{sta\"te\",x}/policy.toml"})
        )
        .is_some()
    );
    assert!(
        check(
            &p,
            "run_command",
            &json!({"command": "echo '{a,b}' \"{c,d}\" done"})
        )
        .is_none()
    );
}

/// F7: overflow in text is still refused when it could reach a root.
#[test]
fn f7_overflow_still_refused_when_doubtful() {
    let p = posix();
    let groups = "{a,b}".repeat(9);
    for content in [
        format!("x/{groups}"),
        format!("x\\{groups}"),
        format!("~{groups}"),
        format!("$H{groups}"),
        format!("%2f{groups}"),
        format!("{{+..1}}{groups}"),
        format!("{{C,D}}:{groups}"),
        format!(".decision-os{groups}"),
        format!(".de{{c,x}}ision-o{{s,y}}{groups}"),
        format!("st{{a,z}}te{groups}"),
    ] {
        let r = check(
            &p,
            "write_file",
            &json!({"path": "/home/ali/proj/a.js", "content": content}),
        );
        assert!(r.is_some(), "allowed: {content}");
    }
    // Under a path or pattern argument name the overflow is always refused.
    for key in ["files", "include", "glob", "pattern", "file_path"] {
        let r = check(&p, "search", &json!({ key: format!("q?{groups}") }));
        assert!(r.is_some(), "allowed under {key}");
    }
}

/// F7: plain text with no way to a root is not refused for its size.
#[test]
fn f7_plain_text_allowed() {
    let p = posix();
    let content = format!("{}x?1:2", "f{a,b}g;".repeat(12));
    assert!(
        check(
            &p,
            "write_file",
            &json!({"path": "/home/ali/proj/a.js", "content": content})
        )
        .is_none()
    );
}

/// F5: every line of a multi-line value is checked; benign lines still pass.
#[test]
fn f5_lines() {
    let p = posix();
    assert!(
        check(
            &p,
            "read_files",
            &json!({"paths": "a.txt\r\n/srv/dos/st?te/policy.toml\r\n"})
        )
        .is_some()
    );
    assert!(
        check(
            &p,
            "read_files",
            &json!({"paths": "/home/ali/proj/*.rs\n/home/ali/proj/{a,b}.md"})
        )
        .is_none()
    );
}

/// F4: a relative brace value under a pattern name is joined to the directory arguments, not
/// only to the working directory.
#[test]
fn f4_relative_brace_value_against_a_directory_argument() {
    let tmp = std::env::temp_dir().join(format!("sf16e-f4-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).unwrap();
    let p = SelfProtection::new(
        &[tmp.join(".decision-os")],
        FixedEnv {
            flavor: if cfg!(windows) {
                Flavor::Nt
            } else {
                Flavor::Posix
            },
            vars: vec![],
        },
    );
    let dir = tmp.to_string_lossy().into_owned();
    let r = check(
        &p,
        "search",
        &json!({"pattern": "{.decision-os,zz}/policy.toml", "path": dir}),
    );
    let ok = check(
        &p,
        "search",
        &json!({"pattern": "{src,docs}/a.md", "path": dir}),
    );
    let _ = std::fs::remove_dir_all(&tmp);
    assert!(r.is_some(), "allowed");
    assert!(ok.is_none(), "refused: {ok:?}");
}

/// F4: with a relative directory argument no absolute value exists for the split-path join,
/// so only joining the expansion to the directory arguments finds the root.
#[test]
fn f4_relative_brace_value_against_a_relative_directory_argument() {
    let cwd = std::env::current_dir().unwrap();
    let p = SelfProtection::new(
        &[cwd.join("sf16e-f4-sub").join(".decision-os")],
        FixedEnv {
            flavor: if cfg!(windows) {
                Flavor::Nt
            } else {
                Flavor::Posix
            },
            vars: vec![],
        },
    );
    let r = check(
        &p,
        "search",
        &json!({"pattern": "{.decision-os,zz}/policy.toml", "path": "sf16e-f4-sub"}),
    );
    assert!(r.is_some(), "allowed");
}
