//! PR #16 round-2 review fixes: the author's regressions beyond the reviewer's rv16b_probe.rs
//! (edges of each R-item, no new false positives, lookalikes, the observe clock failure).
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::path::PathBuf;

use dos_decision::{FixedEnv, Flavor};
use dos_exec::{CallRequest, DecisionEngine, Verdict};
use dos_gateway::PolicyEngine;
use dos_gateway::selfprotect::SelfProtection;
use serde_json::{Value, json};

fn nt_with(home: &str) -> SelfProtection {
    SelfProtection::new(
        &[PathBuf::from(home)],
        FixedEnv {
            flavor: Flavor::Nt,
            vars: vec![],
        },
    )
}

fn nt() -> SelfProtection {
    nt_with("C:\\Users\\Ali\\.decision-os")
}

fn posix() -> SelfProtection {
    SelfProtection::new(
        &[PathBuf::from("/home/ali/.decision-os")],
        FixedEnv {
            flavor: Flavor::Posix,
            vars: vec![("HOME".into(), "/home/ali".into())],
        },
    )
}

fn denied(p: &SelfProtection, tool: &str, args: Value) -> bool {
    p.check(tool, args.as_object().unwrap()).is_some()
}

/// R1: overlong UTF-8 percent forms of `.` and `/` are read as those characters.
#[test]
fn r1_overlong_percent_forms() {
    for u in [
        "file:///home/ali/projects/%C0%AE%C0%AE/.decision-os/x",
        "file:///home/ali%C0%AF.decision-os%C0%AFx",
    ] {
        assert!(denied(&posix(), "read_file", json!({ "u": u })), "{u}");
    }
}

/// R2: `//` alone (the root) is not a protected path; `///x` collapses.
#[test]
fn r2_posix_leading_slashes() {
    assert!(!denied(&posix(), "read_file", json!({"p": "//"})));
    assert!(denied(
        &posix(),
        "read_file",
        json!({"p": "///home/ali/.decision-os/x"})
    ));
}

/// R3: braces in content are not a reason to deny; a brace word too large to expand is read
/// as a wildcard.
#[test]
fn r3_braces_edges() {
    let p = posix();
    for content in ["{\"a\":1,\"b\":2}", "fn main() { let x = {1, 2}; }"] {
        assert!(
            !denied(
                &p,
                "write_file",
                json!({"path": "/home/ali/projects/a.rs", "content": content})
            ),
            "{content}"
        );
    }
    let big = format!(
        "cat /home/ali/.{{{}decision-os}}/policy.toml",
        (0..300).map(|i| format!("x{i},")).collect::<String>()
    );
    assert!(denied(&p, "run_command", json!({ "command": big })));
    assert!(!denied(
        &p,
        "run_command",
        json!({"command": "ls /home/ali/projects/{a,b}.rs"})
    ));
}

/// R5: a relative with a space counts when it names a protected component.
#[test]
fn r5_spaced_user_name_is_still_joined() {
    let p = nt_with("C:\\Users\\Ali Smith\\.decision-os");
    assert!(denied(
        &p,
        "write_file",
        json!({"root": "C:/Users", "rel": "Ali Smith/.decision-os/p"})
    ));
    assert!(denied(
        &p,
        "write_file",
        json!({"a": "C:/Users", "b": "Ali Smith", "c": ".decision-os", "d": "p"})
    ));
}

/// R6: a real `//host/share/path` is still a UNC path on NT; backslash forms unchanged.
#[test]
fn r6_real_unc_is_still_refused() {
    for v in [
        "//fileserver/share/a.txt",
        "\\\\fileserver\\share\\a.txt",
        "//./PhysicalDrive0",
        "//?/GLOBALROOT/x",
    ] {
        assert!(denied(&nt(), "write_file", json!({ "path": v })), "{v}");
    }
}

/// R7: with no directory argument the working directory still counts.
#[test]
fn r7_no_path_argument_uses_cwd() {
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
    assert!(denied(&p, "grep", json!({"pattern": ".deci*/**"})));
    assert!(denied(
        &p,
        "grep",
        json!({"pattern": "*/policy.toml", "path": "."})
    ));
}

/// R8: chains of five arguments and chains through `..`; benign batches stay allowed.
#[test]
fn r8_longer_chains() {
    assert!(denied(
        &nt(),
        "w",
        json!({"a": "C:/", "b": "Users", "c": "Ali", "d": ".decision-os", "e": "policy.toml"})
    ));
    assert!(denied(
        &nt(),
        "w",
        json!({"a": "C:/Users/Ali/code", "b": "..", "c": ".decision-os"})
    ));
    assert!(!denied(
        &nt(),
        "w",
        json!({"a": "C:/Users/Ali/code", "b": "src", "c": "main.rs", "d": "lib.rs"})
    ));
}

/// R9: cmd caret escapes and bash `$'...'` quoting.
#[test]
fn r9_more_quoting() {
    assert!(denied(
        &nt(),
        "run_command",
        json!({"command": "type C:\\Users\\Ali\\.deci^sion-os\\policy.toml"})
    ));
    assert!(denied(
        &posix(),
        "run_command",
        json!({"command": "cat /home/ali/$'\\x2e'decision-os/policy.toml"})
    ));
    assert!(denied(
        &posix(),
        "run_command",
        json!({"command": "cat \"/home/ali/.deci\"sion-os/policy.toml"})
    ));
    assert!(denied(
        &posix(),
        "run_command",
        json!({"command": "decision-o''s approve ask-1"})
    ));
}

/// Windows best-fit lookalikes: fullwidth solidus and reverse solidus, division slash,
/// fullwidth full stop. A server using an ANSI API opens the protected path.
#[test]
fn lookalike_separators_are_read_as_best_fit_would() {
    for v in [
        "C:\\Users\\Ali\\.decision-os\u{FF3C}policy.toml",
        "C:\\Users\\Ali\u{FF0F}.decision-os",
        "C:\\Users\\Ali\\\u{FF0E}decision-os\\policy.toml",
    ] {
        assert!(denied(&nt(), "write_file", json!({ "path": v })), "{v}");
    }
    for v in [
        "/home/ali\u{2215}.decision-os/x",
        "/home/ali/.decision-os\u{FF0F}policy.toml",
    ] {
        assert!(denied(&posix(), "write_file", json!({ "path": v })), "{v}");
    }
    assert!(!denied(
        &posix(),
        "write_file",
        json!({"path": "/home/ali/projects/\u{FF0F}notes.md"})
    ));
}

fn observe_policy() -> String {
    let now = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap();
    let until = dos_decision::CivilDate::from_unix_secs(now + 3 * 86_400);
    format!("mode = \"observe\"\nobserve_until = \"{until}\"\n")
}

/// The clock high-water mark that cannot be saved turns observe off, and every verdict
/// reason (so every audit entry) says why.
#[test]
fn an_unsaved_clock_is_audited_and_turns_observe_off() {
    let dir = std::env::temp_dir().join(format!("dos-fix16b-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let clock = dir.join("missing").join("audit.jsonl.clock");
    let e = PolicyEngine::from_policy_text(&observe_policy(), "p", "c").with_clock_file(&clock);
    assert!(e.enforcement_off().is_none(), "observe stayed on");
    let req = CallRequest {
        server: "s".into(),
        tool: "frobnicate".into(),
        arguments: serde_json::Map::new(),
        hints: vec![],
    };
    let v = e.decide(&req, None).unwrap();
    let reason = match &v {
        Verdict::Allow { reason } | Verdict::Deny { reason } | Verdict::Ask { reason, .. } => {
            reason.clone()
        }
    };
    assert!(reason.contains("not saved"), "{v:?}");
    assert!(!matches!(v, Verdict::Allow { .. }), "{v:?}");
}
