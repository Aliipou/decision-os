//! Round-4 review probes for PR #16 (self-protection).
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

/// Sanity: without the padding group the same word is expanded and denied.
#[test]
fn brace_control_unpadded_is_denied() {
    let p = posix();
    assert!(
        check(
            &p,
            "read_file",
            &json!({"path": "/home/{ali/.decision-os,zz}/x"})
        )
        .is_some()
    );
}

/// A brace word too large to expand is read with every top-level group as `*`, which matches
/// ONE path component. A group whose alternative spans several components
/// (`{ali/.decision-os,zz}`) then no longer lines up with the root, and the word is allowed
/// although bash/minimatch would reach /home/ali/.decision-os/x1.
#[test]
fn rv16d_1_overflowing_brace_word_hides_multi_component_alternative_nonshell() {
    let p = posix();
    let r = check(
        &p,
        "read_file",
        &json!({"path": "/home/{ali/.decision-os,zz}/x{1..300}"}),
    );
    assert!(r.is_some(), "allowed: {r:?}");
}

/// Same for shell text, with a root that is not a dot-directory (so the `dir_names` text
/// check does not rescue it): the gateway's own binary or a state directory.
#[test]
fn rv16d_2_overflowing_brace_word_hides_multi_component_alternative_shell() {
    let p = posix();
    let r = check(
        &p,
        "run_command",
        &json!({"command": "cat /srv/{dos/state,zz}/f{1..300}"}),
    );
    assert!(r.is_some(), "allowed: {r:?}");
}

/// Same through the split-path join (N3 path): directory + name with an overflowing group.
#[test]
fn rv16d_3_overflowing_brace_name_joined_to_directory() {
    let p = posix();
    let r = check(
        &p,
        "read_file",
        &json!({"dir": "/home", "name": "{ali/.decision-os,zz}/x{1..300}"}),
    );
    assert!(r.is_some(), "allowed: {r:?}");
}

/// N4: a relative glob next to a `path` that is a regular file (so it cannot be the search
/// root) is resolved against nothing but that file; the working directory is dropped.
#[test]
fn rv16d_4_content_glob_next_to_non_directory_path_ignores_cwd() {
    let cwd = std::env::current_dir().unwrap();
    let env = FixedEnv {
        flavor: if cfg!(windows) {
            Flavor::Nt
        } else {
            Flavor::Posix
        },
        vars: vec![],
    };
    let p = SelfProtection::new(&[cwd.join("state")], env);
    let file = cwd.join("Cargo.toml");
    assert!(file.is_file());
    let r = check(
        &p,
        "frobnicate",
        &json!({"pattern": "stat*/policy.toml", "path": file.to_string_lossy()}),
    );
    assert!(r.is_some(), "allowed: {r:?}");
}
