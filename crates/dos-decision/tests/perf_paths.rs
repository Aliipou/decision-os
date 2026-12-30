//! Permanent repros for red team RT-DEC-02 (findings/decision-redteam.md): path
//! normalisation must stay linear on large arguments.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
use dos_decision::*;
use std::sync::mpsc;
use std::time::Duration;

fn bounded<F: FnOnce() + Send + 'static>(secs: u64, f: F) -> bool {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        f();
        let _ = tx.send(());
    });
    rx.recv_timeout(Duration::from_secs(secs)).is_ok()
}

#[test]
fn nt_normpath_is_linear() {
    assert!(
        bounded(5, || {
            let env = FixedEnv {
                flavor: Flavor::Nt,
                vars: vec![],
            };
            normalize_path(&format!("C:{}", "\\".repeat(100_000)), &env);
        }),
        "normalize_path (nt) with 100k separators did not finish in 5s"
    );
}

#[test]
fn posix_expandvars_is_linear() {
    assert!(
        bounded(5, || {
            let env = FixedEnv {
                flavor: Flavor::Posix,
                vars: vec![("X".into(), "v".into())],
            };
            normalize_path(&"$X".repeat(100_000), &env);
        }),
        "normalize_path (posix) with 100k $X did not finish in 5s"
    );
}

/// Same result as before the rewrite on the shapes that matter: unset variables stay
/// literal, set ones are replaced once and never rescanned, an unclosed `${` stays.
#[test]
fn expandvars_semantics_unchanged() {
    let env = FixedEnv {
        flavor: Flavor::Posix,
        vars: vec![("A".into(), "x".into()), ("B".into(), "$A".into())],
    };
    assert_eq!(
        normalize_path("/p/$A/${A}/$NOPE/${NOPE}/$B", &env),
        "/p/x/x/$NOPE/${NOPE}/$A"
    );
    assert_eq!(normalize_path("/p/${A", &env), "/p/${A");
    assert_eq!(normalize_path("/p/$", &env), "/p/$");
}

#[test]
fn nt_dotdot_rules_unchanged() {
    let env = FixedEnv {
        flavor: Flavor::Nt,
        vars: vec![],
    };
    assert_eq!(normalize_path(r"C:\a\..\..\b", &env), "c:/b");
    assert_eq!(normalize_path(r"a\..\..\b", &env), "../b");
    assert_eq!(normalize_path(r"C:\a\.\\b\", &env), "c:/a/b");
}
