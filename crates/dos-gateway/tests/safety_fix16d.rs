//! PR #16 round-4 fixes (R1-R4, zero-padded sequences): tests beside the reviewer's
//! `rv16d_probe.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::PathBuf;

use dos_decision::{FixedEnv, Flavor};
use dos_gateway::selfprotect::SelfProtection;
use serde_json::{Value, json};

fn posix() -> SelfProtection {
    SelfProtection::new(
        &[
            PathBuf::from("/home/ali/.decision-os"),
            PathBuf::from("/srv/dos/run07"),
        ],
        FixedEnv {
            flavor: Flavor::Posix,
            vars: vec![("HOME".into(), "/home/ali".into())],
        },
    )
}

fn local() -> SelfProtection {
    let cwd = std::env::current_dir().unwrap();
    let env = FixedEnv {
        flavor: if cfg!(windows) {
            Flavor::Nt
        } else {
            Flavor::Posix
        },
        vars: vec![],
    };
    SelfProtection::new(&[cwd.join("state")], env)
}

fn check(p: &SelfProtection, tool: &str, args: &Value) -> Option<String> {
    p.check(tool, args.as_object().unwrap())
}

/// R1-R3: a word whose brace expansion cannot be completed is refused with that reason, in
/// every place a brace word is read, whatever its groups contain.
#[test]
fn r1_overflowing_brace_words_are_refused_not_approximated() {
    let p = posix();
    for (tool, a) in [
        // Plain values (pattern_hit), multi-component and nested groups.
        (
            "read_file",
            json!({"path": "/srv/{dos/run07,zz}/f{1..300}"}),
        ),
        (
            "read_file",
            json!({"path": "/home/{a{li/.decision-os,b},c}/x{1..300}"}),
        ),
        // A group with no separator, far from any root: still refused (not approximated).
        ("read_file", json!({"path": "/tmp/x{1..300}"})),
        // Shell words (shell_words_hit).
        ("run_command", json!({"command": "cat /tmp/{a,b}{1..300}"})),
        (
            "run_command",
            json!({"command": "echo {1..9223372036854775807}"}),
        ),
        // A relative name joined to a directory argument (split_path_hit).
        (
            "read_file",
            json!({"dir": "/srv", "name": "{dos/run07,zz}/x{1..300}"}),
        ),
    ] {
        let r = check(&p, tool, &a).unwrap_or_else(|| panic!("allowed: {a}"));
        assert!(r.contains("brace expansion too large to check"), "{a}: {r}");
    }
}

/// The refusal names the work budget when that is what stopped the expansion, and a long
/// word is shortened in the reason.
#[test]
fn r1_overflow_reason_is_short() {
    let long = format!("/tmp/{}{{1..300}}", "a".repeat(10_000));
    let r = check(&posix(), "read_file", &json!({ "path": long })).expect("denied");
    assert!(r.len() < 400, "{}", r.len());
}

/// Benign brace words that expand within the limits stay allowed.
#[test]
fn r1_small_brace_words_still_allowed() {
    let p = posix();
    for (tool, a) in [
        ("run_command", json!({"command": "ls src/{a,b}/c{1..9}.rs"})),
        ("read_file", json!({"path": "/tmp/{a,b}/x{1..100}"})),
        (
            "read_file",
            json!({"dir": "/tmp", "name": "{a,b}/x{01..20}"}),
        ),
        (
            "write_file",
            json!({"path": "/tmp/a.rs", "content": "fn f() { let x = {1, 2}; }"}),
        ),
    ] {
        assert!(check(&p, tool, &a).is_none(), "{a}");
    }
}

/// Zero-padded sequences expand as bash does (`{05..09}` is 05 06 07 08 09), so a padded
/// name is not missed.
#[test]
fn zero_padded_sequence_reaches_a_padded_root() {
    let p = posix();
    for (tool, a) in [
        ("read_file", json!({"path": "/srv/dos/run{05..09}/x"})),
        (
            "run_command",
            json!({"command": "cat /srv/dos/run{05..09}/x"}),
        ),
        (
            "read_file",
            json!({"dir": "/srv/dos", "name": "run{01..10}/x"}),
        ),
    ] {
        assert!(check(&p, tool, &a).is_some(), "{a}");
    }
}

/// R4: cwd is dropped only when every directory argument is an existing directory. A path
/// that does not exist, or a file next to a real directory, keeps the cwd reading.
#[test]
fn r4_cwd_kept_unless_every_directory_argument_is_a_directory() {
    let p = local();
    let cwd = std::env::current_dir().unwrap();
    let file = cwd.join("Cargo.toml");
    let dir = cwd.join("src");
    let missing = cwd.join("no-such-dir-r4");
    assert!(file.is_file() && dir.is_dir() && !missing.exists());
    for a in [
        json!({"pattern": "stat*/policy.toml", "path": missing.to_string_lossy()}),
        json!({"pattern": "stat*/policy.toml", "path": "no-such-dir-r4"}),
        json!({"pattern": "stat*/policy.toml", "dir": dir.to_string_lossy(),
               "path": file.to_string_lossy()}),
        json!({"pattern": "stat*/policy.toml", "path": "src/*.rs"}),
    ] {
        assert!(check(&p, "grep", &a).is_some(), "{a}");
    }
    // Every directory argument is an existing directory: the pattern is read there only.
    for a in [
        json!({"pattern": "stat*/policy.toml", "path": dir.to_string_lossy()}),
        json!({"pattern": "stat*/policy.toml", "path": "src", "dir": "tests"}),
    ] {
        assert!(check(&p, "grep", &a).is_none(), "{a}");
    }
}
