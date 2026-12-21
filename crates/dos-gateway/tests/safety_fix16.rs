//! PR #16 review fixes, author's own regressions beyond the reviewer's rv16_* tests: the
//! edges of each fix (no new false positives, fail-closed budgets) and the observe clock.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::path::PathBuf;

use dos_decision::{FixedEnv, Flavor};
use dos_exec::{CallRequest, DecisionEngine, Verdict};
use dos_gateway::PolicyEngine;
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

/// F1: a long value that does not name a protected path is still allowed (not refused for
/// its length), and a long one that does is denied on POSIX too.
#[test]
fn long_values_are_checked_not_skipped_and_not_refused_for_length() {
    let p = posix();
    let bad = format!("/home/ali/{}.decision-os/policy.toml", "./".repeat(20_000));
    assert!(denied(&p, "write_file", json!({ "path": bad })));
    let fine = format!("/home/ali/projects/{}a.txt", "./".repeat(20_000));
    assert!(!denied(&p, "write_file", json!({ "path": fine })));
    let content = "x".repeat(1 << 20);
    assert!(!denied(
        &p,
        "write_file",
        json!({"path": "/tmp/a", "content": content})
    ));
}

/// F1 (hardening): a C-string server opens what precedes a NUL.
#[test]
fn a_nul_truncated_protected_path_is_denied() {
    assert!(denied(
        &posix(),
        "write_file",
        json!({"path": "/home/ali/.decision-os/policy.toml\u{0}.txt"})
    ));
}

/// F2: top-level keys are checked as well as nested ones.
#[test]
fn top_level_keys_are_checked() {
    assert!(denied(
        &posix(),
        "write_files",
        json!({ "/home/ali/.cursor/mcp.json": "{}" })
    ));
    assert!(!denied(
        &posix(),
        "write_files",
        json!({ "/home/ali/projects/a.json": "{}" })
    ));
}

/// F3: `file://LOCALHOST/` is local too; a `file:` URI with another host is a UNC path on NT
/// and refused there like a written `\\host\share`.
#[test]
fn file_uri_hosts() {
    assert!(denied(
        &posix(),
        "read_resource",
        json!({"uri": "file://LocalHost/home/ali/.decision-os/policy.toml"})
    ));
    assert!(denied(
        &nt(),
        "read_resource",
        json!({"uri": "file://fileserver/share/a.txt"})
    ));
    assert!(denied(
        &nt(),
        "read_resource",
        json!({"uri": "file://localhost/C$/Users/Ali/.decision-os/policy.toml"})
    ));
    // POSIX: a server that ignores the host opens the local path.
    assert!(denied(
        &posix(),
        "read_resource",
        json!({"uri": "file://otherhost/home/ali/.decision-os/policy.toml"})
    ));
    assert!(!denied(
        &posix(),
        "read_resource",
        json!({"uri": "file://localhost/home/ali/projects/a.txt"})
    ));
}

/// F4 + F5: scheme in any case, percent-encoding decoded after the query is cut.
#[test]
fn file_uri_scheme_case_and_encoding() {
    for u in [
        "File:///C:/Users/Ali/.decision-os/policy.toml",
        "FILE:///C:/Users/Ali/%2Edecision-os/policy.toml?x#y",
        "file:///c%3A/Users/Ali/.claude.json",
    ] {
        assert!(denied(&nt(), "read_resource", json!({ "uri": u })), "{u}");
    }
    // `%3F` is a literal `?` in the file name, not a query: this is another file.
    assert!(!denied(
        &posix(),
        "read_resource",
        json!({"uri": "file:///home/ali/.cursor/mcp.json%3Fx"})
    ));
}

/// F6: split paths through nested arguments and keys; no false positive when the relative
/// name does not land in a protected root; too many pairs is refused, not skipped.
#[test]
fn split_paths_edges() {
    let p = posix();
    assert!(denied(
        &p,
        "batch",
        json!({"root": "/home", "ops": [{"rel": "ali/.decision-os/keys/audit.key"}]})
    ));
    assert!(denied(
        &p,
        "write_file",
        json!({"dir": "/home/ali/projects", "name": "../.cursor/mcp.json"})
    ));
    assert!(!denied(
        &p,
        "write_file",
        json!({"directory": "/home/ali/projects", "filename": "notes.md", "content": ".decision-os"})
    ));
    // 10 000 pairs is an ordinary batch (round-2 review R5 raised the budget); only a
    // pathological call (over 2^20 pairs) is refused for its size.
    let many: Vec<String> = (0..100).map(|i| format!("/tmp/d{i}")).collect();
    let names: Vec<String> = (0..100).map(|i| format!("n{i}.txt")).collect();
    assert!(!denied(&p, "batch", json!({"dirs": many, "names": names})));
    let many: Vec<String> = (0..1100).map(|i| format!("/tmp/d{i}")).collect();
    let names: Vec<String> = (0..1000).map(|i| format!("n{i}.txt")).collect();
    let r = p.check(
        "batch",
        json!({"dirs": many, "names": names}).as_object().unwrap(),
    );
    assert!(r.is_some_and(|r| r.contains("too many")));
}

/// F7: wildcards in non-shell tools, without refusing ordinary regular expressions.
#[test]
fn non_shell_wildcards_edges() {
    let p = posix();
    assert!(denied(
        &p,
        "search_files",
        json!({"root": "/home/ali/projects", "glob": "/home/ali/.cursor/*.json"})
    ));
    assert!(!denied(
        &p,
        "search_files",
        json!({"path": "/home/ali/projects", "pattern": "^\\$[a-z]+.*$"})
    ));
    assert!(!denied(
        &p,
        "search_files",
        json!({"path": "/home/ali/projects", "glob": "**/*.rs"})
    ));
    // A relative pattern under an absolute root argument that reaches a protected root.
    assert!(denied(
        &p,
        "search_files",
        json!({"path": "/home/ali", "glob": "**/*.toml"})
    ));
    assert!(denied(
        &p,
        "search_files",
        json!({"path": "/home", "glob": "ali/*/keys/*"})
    ));
}

fn tmpdir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("dos-fix16-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn req(tool: &str) -> CallRequest {
    CallRequest {
        server: "s".into(),
        tool: tool.into(),
        arguments: serde_json::Map::new(),
        hints: vec![],
    }
}

fn observe_policy(days: i64) -> String {
    let now = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap();
    let until = dos_decision::CivilDate::from_unix_secs(now + days * 86_400);
    format!(
        "mode = \"observe\"\nobserve_until = \"{until}\"\n[[rule]]\ntool = \"maybe\"\ndecision = \"ask\"\n[[rule]]\ntool = \"never\"\ndecision = \"deny\"\n"
    )
}

/// F8: observe turns Ask into a logged Allow but never a Deny, whatever its source.
#[test]
fn observe_lifts_ask_but_not_deny() {
    let e = PolicyEngine::from_policy_text(&observe_policy(3), "p", "c");
    assert!(matches!(
        e.decide(&req("maybe"), None).unwrap(),
        Verdict::Allow { .. }
    ));
    assert!(matches!(
        e.decide(&req("never"), None).unwrap(),
        Verdict::Deny { .. }
    ));
    // A learned "always deny" stays a deny too.
    let dir = tmpdir("learned");
    let l = dir.join("learned.json");
    dos_ui::learned::record(&l, "s", "maybe", "deny").unwrap();
    let e = PolicyEngine::from_policy_text(&observe_policy(3), "p", "c").with_learned_file(&l);
    assert!(matches!(
        e.decide(&req("maybe"), None).unwrap(),
        Verdict::Deny { .. }
    ));
    let _ = std::fs::remove_dir_all(&dir);
}

/// Clock rollback: the observe window is judged on a persisted high-water mark. A mark later
/// than `observe_until` (the clock was rolled back after expiry) keeps observe off; so does
/// an unreadable mark. A fresh mark is created and is at least now.
#[test]
fn observe_expiry_uses_the_persisted_clock_high_water_mark() {
    let dir = tmpdir("clock");
    let clock = dir.join("audit.jsonl.clock");
    let now = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap();

    let fresh =
        PolicyEngine::from_policy_text(&observe_policy(3), "p", "c").with_clock_file(&clock);
    assert!(
        fresh.enforcement_off().is_some(),
        "observing with a fresh mark"
    );
    let mark: i64 = std::fs::read_to_string(&clock)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert!(mark >= now, "{mark} < {now}");

    std::fs::write(&clock, (now + 10 * 86_400).to_string()).unwrap();
    let rolled =
        PolicyEngine::from_policy_text(&observe_policy(3), "p", "c").with_clock_file(&clock);
    assert!(
        rolled.enforcement_off().is_none(),
        "a rolled-back clock re-opened observe"
    );
    assert!(matches!(
        rolled.decide(&req("maybe"), None).unwrap(),
        Verdict::Ask { .. }
    ));
    let kept: i64 = std::fs::read_to_string(&clock)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert_eq!(kept, now + 10 * 86_400, "the mark never goes down");

    std::fs::write(&clock, "garbage").unwrap();
    let bad = PolicyEngine::from_policy_text(&observe_policy(3), "p", "c").with_clock_file(&clock);
    assert!(
        bad.enforcement_off().is_none(),
        "a corrupt mark must turn observe off"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
