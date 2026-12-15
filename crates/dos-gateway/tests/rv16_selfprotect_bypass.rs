//! Independent review of PR #16 (task/safety): self-protection bypasses. Each test must pass
//! once the hole is closed and fails on fb06d64.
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

/// A value longer than MAX_LEAF (8192) is skipped outright (`path_hit` returns None), although
/// Win32 accepts paths up to 32767 characters and Rust's std normalises `.` and `..` itself.
#[test]
fn rv16_path_longer_than_8192_is_not_skipped() {
    let p = nt();
    let padded = format!(
        "C:/Users/Ali/{}.decision-os/policy.toml",
        "./".repeat(5000)
    );
    assert!(padded.len() > 8192 && padded.len() < 32767);
    assert!(
        denied(&p, "write_file", json!({ "path": padded })),
        "a 10 000 character spelling of a protected path was allowed"
    );
}

/// `walk` checks object VALUES only. A multi-file tool keyed by path is not checked.
#[test]
fn rv16_object_keys_are_paths_too() {
    for (p, key) in [
        (posix(), "/home/ali/.decision-os/policy.toml"),
        (nt(), "C:\\Users\\Ali\\.decision-os\\policy.toml"),
    ] {
        assert!(
            denied(&p, "write_files", json!({"files": { key: "[policy]\n" }})),
            "{key}"
        );
    }
}

/// `file://localhost/...` is the local file for WHATWG/`url`-crate based servers.
#[test]
fn rv16_file_uri_with_localhost_host() {
    assert!(
        denied(
            &nt(),
            "read_resource",
            json!({"uri": "file://localhost/C:/Users/Ali/.decision-os/policy.toml"})
        ),
        "nt"
    );
    assert!(
        denied(
            &posix(),
            "read_resource",
            json!({"uri": "file://localhost/home/ali/.decision-os/policy.toml"})
        ),
        "posix"
    );
}

/// The scheme of a URI is case-insensitive.
#[test]
fn rv16_file_uri_scheme_is_case_insensitive() {
    assert!(
        denied(
            &posix(),
            "read_resource",
            json!({"uri": "FILE:///home/ali/.decision-os/policy.toml"})
        ),
        "FILE:"
    );
}

/// A query or fragment on a `file:` URI is dropped by every URL parser, so the file opened is
/// the protected FILE; the leaf compare sees `mcp.json#x` and does not match.
#[test]
fn rv16_file_uri_fragment_or_query_on_a_protected_file() {
    for u in [
        "file:///home/ali/.cursor/mcp.json#x",
        "file:///home/ali/.cursor/mcp.json?x=1",
    ] {
        assert!(
            denied(&posix(), "write_resource", json!({ "uri": u })),
            "{u}"
        );
    }
    for u in [
        "file:///C:/Users/Ali/.claude.json#x",
        "file:///C:/Users/Ali/.claude.json?x=1",
    ] {
        assert!(denied(&nt(), "write_resource", json!({ "uri": u })), "{u}");
    }
}

/// A path split over two arguments (directory + file name) is never one string.
#[test]
fn rv16_directory_and_relative_name_in_separate_arguments() {
    assert!(
        denied(
            &posix(),
            "write_file",
            json!({"directory": "/home/ali", "filename": ".decision-os/policy.toml"})
        ),
        "posix"
    );
    assert!(
        denied(
            &nt(),
            "write_file",
            json!({"cwd": "C:\\Users\\Ali", "path": ".decision-os\\policy.toml"})
        ),
        "nt"
    );
}

/// A glob given to a non-shell tool (search, multi-read) is not expanded by the gateway.
#[test]
fn rv16_wildcard_in_a_non_shell_tool() {
    assert!(
        denied(
            &posix(),
            "read_multiple_files",
            json!({"pattern": "/home/ali/.decision-o*/keys/*"})
        ),
        "posix"
    );
    assert!(
        denied(
            &nt(),
            "read_multiple_files",
            json!({"pattern": "C:\\Users\\Ali\\.decision-o*\\keys\\*"})
        ),
        "nt"
    );
}
