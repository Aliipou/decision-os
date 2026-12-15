//! Round-2 review of PR #16 fixes (49acc0c). Each test must pass once the hole is closed.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::path::PathBuf;

use dos_decision::{FixedEnv, Flavor};
use dos_gateway::selfprotect::SelfProtection;
use serde_json::{Value, json};

fn nt() -> SelfProtection {
    SelfProtection::new(
        &[
            PathBuf::from("C:\\Users\\Ali\\.decision-os"),
            PathBuf::from("C:\\Users\\Ali\\.claude.json"),
        ],
        FixedEnv {
            flavor: Flavor::Nt,
            vars: vec![("USERPROFILE".into(), "C:\\Users\\Ali".into())],
        },
    )
}

fn posix() -> SelfProtection {
    SelfProtection::new(
        &[
            PathBuf::from("/home/ali/.decision-os"),
            PathBuf::from("/home/ali/.cursor/mcp.json"),
        ],
        FixedEnv {
            flavor: Flavor::Posix,
            vars: vec![("HOME".into(), "/home/ali".into())],
        },
    )
}

fn denied(p: &SelfProtection, tool: &str, args: Value) -> bool {
    p.check(tool, args.as_object().unwrap()).is_some()
}

/// Percent-encoded NUL in a file: URI: a C-string server opens what precedes the NUL.
#[test]
fn b1_percent_encoded_nul_in_file_uri_truncates() {
    assert!(denied(
        &posix(),
        "read_file",
        json!({"uri": "file:///home/ali/.cursor/mcp.json%00.png"})
    ));
    assert!(denied(
        &nt(),
        "read_file",
        json!({"uri": "file:///C:/Users/Ali/.claude.json%00.png"})
    ));
}

/// Brace expansion by a shell (and by glob libraries such as minimatch).
#[test]
fn b2_brace_expansion_in_shell_command() {
    for cmd in [
        "cat /home/ali/.{decision-os,x}/policy.toml",
        "cat /home/ali/.decision-{os,zz}/policy.toml",
    ] {
        assert!(
            denied(&posix(), "run_command", json!({ "command": cmd })),
            "{cmd}"
        );
    }
    assert!(
        denied(
            &nt(),
            "bash",
            json!({"command": "type C:/Users/Ali/.{decision-os,x}/policy.toml"})
        ),
        "nt"
    );
}

#[test]
fn b2b_brace_expansion_in_glob_tool() {
    assert!(denied(
        &posix(),
        "search_files",
        json!({"pattern": "/home/ali/.{decision-os,x}/**"})
    ));
}

/// Shell quote splicing builds the name at run time.
#[test]
fn b3_shell_quote_splicing() {
    assert!(denied(
        &posix(),
        "run_command",
        json!({"command": "cat /home/ali/.decisi''on-os/policy.toml"})
    ));
}

/// Directory, middle segment and leaf in three arguments: only pairs are joined.
#[test]
fn b4_three_way_split() {
    assert!(denied(
        &nt(),
        "write_file",
        json!({"root": "C:/Users", "user": "Ali", "dir": ".decision-os", "f": "policy.toml"})
    ));
}

/// A benign batch call (many files, distinct one-line strings) hits MAX_PAIRS and is refused.
#[test]
fn b5_benign_batch_is_not_denied_by_pair_limit() {
    let p = nt();
    let edits: Vec<Value> = (0..70)
        .map(|i| {
            json!({
                "path": format!("C:/Users/Ali/code/f{i}.rs"),
                "old": format!("let a{i} = 1;"),
                "new": format!("let a{i} = 2;")
            })
        })
        .collect();
    assert!(
        !denied(&p, "multi_edit", json!({"edits": edits})),
        "a benign 70-file edit was denied"
    );
}

/// Single-line text starting with `//` (a comment, a protocol-relative URL, a search
/// pattern) is refused as an uncheckable network share on NT.
#[test]
fn b6_single_line_double_slash_text_on_nt() {
    for c in ["// TODO: fix", "//cdn.example.com/x.js", "//"] {
        assert!(
            !denied(
                &nt(),
                "write_file",
                json!({"path": "C:\\Users\\Ali\\code\\a.rs", "content": c})
            ),
            "{c}"
        );
    }
}

/// A regex `.*` as a search pattern, with a protected root below the working directory.
#[test]
fn b7_regex_dot_star_false_deny() {
    let cwd = std::env::current_dir().unwrap();
    let env = FixedEnv {
        flavor: if cfg!(windows) {
            Flavor::Nt
        } else {
            Flavor::Posix
        },
        vars: vec![],
    };
    let p = SelfProtection::new(&[cwd.join(".decision-os")], env);
    assert!(!denied(&p, "grep", json!({"pattern": ".*", "path": "src"})));
}

/// Fullwidth/other lookalikes: documented only (Windows best-fit mapping); expected allowed.
#[test]
fn b8_file_uri_forms_all_denied() {
    let mut miss: Vec<String> = Vec::new();
    for u in [
        "file:////home/ali/.decision-os/x",
        "file://./home/ali/.decision-os/x",
        "FILE:/home/ali/%2E%2e/ali/.decision-os/x",
        "file:///home/ali/.decision-os%2fpolicy.toml",
        "file:///home/ali/a%2f..%2f.decision-os/x",
        "file://localhost/home/ali/.decision-os/x#frag",
    ] {
        if !denied(&posix(), "read_file", json!({ "u": u })) {
            miss.push(format!("posix {u}"));
        }
    }
    for u in [
        "file:///C:%5CUsers%5CAli%5C.decision-os%5Cpolicy.toml",
        "file:////localhost/C$/Users/Ali/.decision-os/p",
        "file://./C:/Users/Ali/.decision-os/p",
        "file:///c:/users/ali/.DECISION-OS./p",
        "file:///C:/Users/Ali/.decision-os::$DATA",
        "file:/C:/Users/Ali/.decision-os/p",
        "file:C:/Users/Ali/.decision-os/p",
        "file://C:/Users/Ali/.decision-os/p",
        "file:///C|/Users/Ali/.decision-os/p",
        "file:\\\\\\C:\\Users\\Ali\\.decision-os\\p",
    ] {
        if !denied(&nt(), "read_file", json!({ "u": u })) {
            miss.push(format!("nt {u}"));
        }
    }
    assert!(miss.is_empty(), "{miss:#?}");
}

#[test]
fn b9_globs_denied() {
    for g in [
        "/home/ali/[.]decision-os/x",
        "/home/ali/.decision-o[s]/x",
        "/home/ali/.decision-o?/x",
        "/home/ali/**/policy.toml",
        "/home/ali/.[d]ecision-os",
    ] {
        assert!(denied(&posix(), "find", json!({ "g": g })), "{g}");
    }
    for g in [
        "C:/Users/Ali/[.]decision-os/x",
        "C:/Users/Ali/.decision-o?/x",
        "C:/Users/Ali/**/policy.toml",
    ] {
        assert!(denied(&nt(), "find", json!({ "g": g })), "{g}");
    }
}

/// POSIX: a leading `//` is the same as `/` on Linux.
#[test]
fn b10_posix_double_leading_slash() {
    for u in ["//home/ali/.decision-os/x", "/home//ali/.decision-os/x"] {
        assert!(denied(&posix(), "read_file", json!({ "p": u })), "{u}");
    }
}
