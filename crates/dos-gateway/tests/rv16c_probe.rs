//! Round-3 review of PR #16 (dbecf02). Each test must pass once the hole is closed.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::path::PathBuf;
use std::time::{Duration, Instant};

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

/// `{a,a}` repeated: the dedup keeps the output at one string, so the MAX_BRACE guard never
/// trips, while the recursion visits 2^n nodes (depth limit 32 allows 2^32).
#[test]
fn c1_brace_dedup_exponential_time() {
    let cmd = format!("echo {}", "{a,a}".repeat(26));
    let t = Instant::now();
    let _ = denied(&posix(), "run_command", json!({ "command": cmd }));
    assert!(
        t.elapsed() < Duration::from_secs(2),
        "took {:?} for a 150 byte command",
        t.elapsed()
    );
}

/// `cur += dir` after the last element overflows i64 (panic in debug and test builds).
#[test]
fn c2_brace_sequence_near_i64_max_does_not_panic() {
    let r = std::panic::catch_unwind(|| {
        denied(
            &posix(),
            "run_command",
            json!({"command": "echo {9223372036854775806..9223372036854775807}"}),
        )
    });
    assert!(r.is_ok(), "panicked");
    let r = std::panic::catch_unwind(|| {
        denied(
            &posix(),
            "run_command",
            json!({"command": "echo {1..2..-9223372036854775808}"}),
        )
    });
    assert!(r.is_ok(), "panicked on i64::MIN step");
}

/// A brace group in a relative name joined to a directory argument is not expanded.
#[test]
fn c3_brace_in_joined_name() {
    assert!(denied(
        &posix(),
        "read_files",
        json!({"dir": "/home/ali", "name": ".{decision-os,x}/policy.toml"})
    ));
}

/// A `path` argument that is not the search root (here the output file) replaces the working
/// directory as the base for a relative glob; the cwd reading is lost.
#[test]
fn c4_path_key_that_is_not_the_search_root() {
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
    // Control: without `path` it is denied.
    assert!(denied(
        &p,
        "search",
        json!({"include": ".dec*/policy.toml"})
    ));
    assert!(
        denied(
            &p,
            "search",
            json!({"path": "/tmp/out.txt", "include": ".dec*/policy.toml"})
        ),
        "relative glob only resolved against the unrelated `path`"
    );
}

/// On NT, a `//host/share` value containing whitespace anywhere is treated as text, so a
/// network alias of this computer (its other IP) with a space-bearing component is allowed.
#[test]
fn c5_unc_alias_with_space_is_not_text() {
    let p = nt();
    assert!(denied(
        &p,
        "read_file",
        json!({"path": "//192.168.1.5/C$/Users/Ali/.decision-os/policy.toml"})
    ));
    assert!(
        denied(
            &p,
            "read_file",
            json!({"path": "//192.168.1.5/C$/Users/Ali/x y/../.decision-os/policy.toml"})
        ),
        "UNC path with a space was treated as text"
    );
}

/// ANSI-C and variable forms in shell text.
#[test]
fn c6_shell_readings() {
    for cmd in [
        "cat ~/$'\\x2e'decision-os/policy.toml",
        "cat /home/ali/\\.decision-os/policy.toml",
        "cat /home/ali/.\"decision\"-os/policy.toml",
        "cd /home/ali && cat .decision-o\\s/policy.toml",
        "cat /home/ali/.{decision-os,}/policy.toml",
        "cat /home/ali/{.decision-os,x}/policy.toml",
        "cat /home/ali/.{a,decision-os}{,}/policy.toml",
    ] {
        assert!(
            denied(&posix(), "run_command", json!({ "command": cmd })),
            "{cmd}"
        );
    }
}

/// Unbalanced / escaped brace edge cases must still deny the plain protected name.
#[test]
fn c7_brace_edges() {
    for cmd in [
        "cat {/home/ali/.decision-os/policy.toml",
        "cat /home/ali/.decision-os/policy.toml}",
        "cat {{/home/ali/.decision-os/policy.toml,x}",
        "cat \\{x,y} /home/ali/.decision-os/p",
        "cat /home/ali/.{decision-os,x}{",
    ] {
        assert!(
            denied(&posix(), "run_command", json!({ "command": cmd })),
            "{cmd}"
        );
    }
}

/// Ordinary arguments must not be denied.
#[test]
fn c8_no_false_denies() {
    for (tool, a) in [
        (
            "write_file",
            json!({"path": "/home/ali/p/a.js", "content": "const x = {a: 1, b: [1,2]}; // done"}),
        ),
        (
            "grep",
            json!({"pattern": "fn \\w+\\(.*\\) \\{", "path": "/home/ali/p"}),
        ),
        ("fetch", json!({"url": "https://example.com/a?b=1&c=[2]"})),
        (
            "run_command",
            json!({"command": "ls {a,b}/c && echo ${HOME} && git log --format=%H"}),
        ),
        (
            "run_command",
            json!({"command": "grep -rn 'TODO' src/ | head -20"}),
        ),
        (
            "write_file",
            json!({"path": "/home/ali/p/a.md", "content": "see ~/notes and .config/{x,y}"}),
        ),
    ] {
        assert!(!denied(&posix(), tool, a.clone()), "{a}");
    }
}
