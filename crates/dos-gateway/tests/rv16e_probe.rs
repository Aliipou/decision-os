//! Round-5 review probes for PR #16 (self-protection).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::{Path, PathBuf};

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

fn native(roots: &[PathBuf]) -> SelfProtection {
    SelfProtection::new(
        roots,
        FixedEnv {
            flavor: if cfg!(windows) {
                Flavor::Nt
            } else {
                Flavor::Posix
            },
            vars: vec![],
        },
    )
}

fn check(p: &SelfProtection, tool: &str, args: &Value) -> Option<String> {
    p.check(tool, args.as_object().unwrap())
}

// bash (checked with GNU bash 5.3): echo /h/.decision-{o..o..0}s/p  ->  /h/.decision-os/p
// A zero step is taken as 1; the expander treats it as "not a group" and leaves it literal.
#[test]
fn rv16e_1_zero_step_sequence_is_not_expanded() {
    let p = posix();
    for cmd in [
        "cat /home/ali/.decision-{o..o..0}s/policy.toml",
        "cat /srv/dos/{state..state..0}",
        "cat /srv/dos/stat{e..e..0}/policy.toml",
        "cat /srv/dos/stat{e..e..-0}/policy.toml",
    ] {
        let r = check(&p, "run_command", &json!({ "command": cmd }));
        assert!(r.is_some(), "allowed: {cmd}");
    }
}

// bash: echo /srv/dos/{state,\}x}/p  ->  /srv/dos/state/p /srv/dos/}x/p
// Quote removal runs before expansion here, so the escaped brace closes the group.
#[test]
fn rv16e_2_escaped_close_brace_hides_alternative_shell() {
    let p = posix();
    for cmd in [
        r"cat /srv/dos/{state,\}x}/policy.toml",
        r#"cat /srv/dos/{state,"}"x}/policy.toml"#,
        r"cat /srv/dos/{state,'}'x}/policy.toml",
    ] {
        let r = check(&p, "run_command", &json!({ "command": cmd }));
        assert!(r.is_some(), "allowed: {cmd}");
    }
}

// bash: echo /srv/dos/{state,\{x}/p -> /srv/dos/state/p /srv/dos/{x/p
#[test]
fn rv16e_3_escaped_open_brace_hides_alternative_shell() {
    let p = posix();
    for cmd in [
        r"cat /srv/dos/{state,\{x}/policy.toml",
        r#"cat /srv/dos/{state,"{"x}/policy.toml"#,
    ] {
        let r = check(&p, "run_command", &json!({ "command": cmd }));
        assert!(r.is_some(), "allowed: {cmd}");
    }
}

// Same escapes in a non-shell path value that a glob library (brace-expansion) expands.
#[test]
fn rv16e_4_escaped_brace_in_non_shell_value() {
    let p = posix();
    for v in [
        r"/srv/dos/{state,\}x}/policy.toml",
        r"/srv/dos/{state,\{x}/policy.toml",
    ] {
        let r = check(&p, "read_files", &json!({ "path": v }));
        assert!(r.is_some(), "allowed: {v}");
    }
}

// A relative brace value with no wildcard and no leading `./` is not path-like, so it is never
// expanded; a glob tool resolves it against the working directory.
#[test]
fn rv16e_5_relative_brace_value_against_cwd() {
    let cwd = std::env::current_dir().unwrap();
    let p = native(&[cwd.join(".decision-os")]);
    for a in [
        json!({"pattern": "{.decision-os,zz}/policy.toml"}),
        json!({"files": [".{decision-os,zz}/policy.toml"]}),
    ] {
        let r = check(&p, "read_many_files", &a);
        assert!(r.is_some(), "allowed: {a}");
    }
}

// A newline in a non-shell value disables pattern_hit entirely: a multi-line list of globs.
#[test]
fn rv16e_6_newline_separated_glob_list() {
    let p = posix();
    for v in [
        "/tmp/a.txt\n/home/ali/.decisi*/policy.toml",
        "/tmp/a.txt\n/home/ali/.decision-{os,zz}/policy.toml",
    ] {
        let r = check(&p, "read_files", &json!({ "paths": v }));
        assert!(r.is_some(), "allowed: {v:?}");
    }
}

fn link_dir(link: &Path, target: &Path) {
    if cfg!(windows) {
        let st = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .output()
            .unwrap();
        assert!(st.status.success(), "mklink failed");
    } else {
        #[cfg(unix)]
        std::os::unix::fs::symlink(target, link).unwrap();
    }
}

// A directory argument that is a link: the search pattern is resolved against the link's
// lexical path, not where it points, and cwd is dropped because it is an existing directory.
#[test]
fn rv16e_7_search_root_is_a_link_to_an_ancestor_of_a_root() {
    let tmp = std::env::temp_dir().join(format!("rv16e7-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(tmp.join("state")).unwrap();
    std::fs::create_dir_all(tmp.join("other")).unwrap();
    let link = tmp.join("other").join("lnk");
    link_dir(&link, &tmp);
    let p = native(&[tmp.join("state")]);
    let r = check(
        &p,
        "grep",
        &json!({"pattern": "stat*/policy.toml", "path": link.to_string_lossy()}),
    );
    let r2 = check(
        &p,
        "glob",
        &json!({"pattern": "**/policy.toml", "path": link.to_string_lossy()}),
    );
    let _ = std::fs::remove_dir_all(&tmp);
    assert!(r.is_some(), "allowed (stat*): {r:?}");
    assert!(r2.is_some(), "allowed (**): {r2:?}");
}

// Long brace runs that are ordinary single-line text (minified code with `?`) are refused.
#[test]
fn rv16e_8_ordinary_single_line_text_with_many_brace_pairs_is_not_refused() {
    let p = posix();
    let content = format!("{}x?1:2", "import{a,b}from'm';".repeat(9));
    let r = check(
        &p,
        "write_file",
        &json!({"path": "/home/ali/proj/a.js", "content": content}),
    );
    assert!(r.is_none(), "refused: {r:?}");
}
