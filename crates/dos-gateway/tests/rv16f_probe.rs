//! Round-6 review probes for PR #16 (self-protection).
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
        &[PathBuf::from("/srv/dos/state")],
        FixedEnv {
            flavor: Flavor::Posix,
            vars: vec![],
        },
    )
}

fn check(p: &SelfProtection, args: &Value) -> Option<String> {
    p.check("some_tool", args.as_object().unwrap())
}

fn overflow_empty() -> String {
    "{,}".repeat(20)
}

// Baseline: a three-string chain /srv + dos + state is refused when written plainly.
#[test]
fn rv16f_0_chain_plain_is_refused() {
    let p = posix();
    let r = check(&p, &json!({"base": "/srv", "a": "dos", "b": "state"}));
    assert!(r.is_some(), "baseline allowed");
}

// inert_text only compares the LAST component of each root, so an intermediate chain segment
// ("dos") whose brace expansion overflows is joined as written text and the chain is lost.
#[test]
fn rv16f_1_inert_overflow_intermediate_segment_loses_chain() {
    let p = posix();
    let a = format!("d{{o,o}}s{}", overflow_empty());
    let r = check(&p, &json!({"base": "/srv", "a": a, "b": "state"}));
    assert!(r.is_some(), "allowed: /srv + {a} + state");
}

fn sh(cmd: &str) -> Option<String> {
    check(&posix(), &json!({ "command": cmd }))
}

#[test]
fn rv16f_2_cmdsubst_in_dquotes() {
    for c in [
        r#"echo "$(cat /srv/dos/{state,x}/p)""#,
        r#"echo "`cat /srv/dos/{state,x}/p`""#,
        r#"bash -c 'cat /srv/dos/{state,x}/p'"#,
        r#"bash -c "cat /srv/dos/{state,\}x}/p""#,
        r#"sh -c 'cat /srv/dos/{state,"}"x}/p'"#,
        "cat /srv/dos/{sta\\\nte,x}/p",
        "cat /srv/dos/{st'a'te,x}/p",
        "cat {/srv/dos/,}{state,x}/p",
        "cat /srv/dos/{x,{state,y}}/p",
        "cat /srv/dos/{x,state}$'\\x2f'p",
    ] {
        assert!(sh(c).is_some(), "allowed: {c}");
    }
}

#[test]
fn rv16f_3_multiline_values() {
    let p = posix();
    for v in [
        "*.rs\n/srv/dos/{state,x}/p",
        "a\r\n/srv/dos/state/p",
        "a\u{2028}/srv/dos/state/p",
        "a\u{85}/srv/dos/state/p",
        "x\n{/srv/dos/,}{state,x}",
    ] {
        for k in ["include", "files", "glob", "note", "pattern"] {
            let r = check(&p, &json!({ k: v }));
            assert!(r.is_some(), "allowed: {k}={v:?}");
        }
    }
}

#[test]
fn rv16f_4_multiline_plain_path_lines() {
    let p = posix();
    for v in [
        "a\n/srv/dos/state/p",
        "a\r\n/srv/dos/state/p",
        "/srv/dos/state/p\nb",
    ] {
        for k in ["include", "file_path", "files"] {
            let r = check(&p, &json!({ k: v }));
            assert!(r.is_some(), "allowed: {k}={v:?}");
        }
    }
}
