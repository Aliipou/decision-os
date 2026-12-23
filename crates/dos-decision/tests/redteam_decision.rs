//! Red team findings for dos-decision. Every test here FAILS today; see findings/decision-redteam.md.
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

/// RT-DEC-01: the oracle parses TOML 1.0 (tomllib); toml_edit 0.25 parses 1.1 and
/// accepts `\x73` escapes and newlines in inline tables that the oracle rejects.
#[test]
fn rt_dec_01_toml_1_1_escape_rejected() {
    let r = parse_policy(r#"profile = "\x73trict""#, "p");
    assert!(
        r.is_err(),
        "TOML 1.1 hex escape accepted; oracle (TOML 1.0) rejects"
    );
}

#[test]
fn rt_dec_01b_toml_1_1_inline_table_newline_rejected() {
    let r = parse_policy(
        "[[rule]]\ndecision = \"deny\"\nargs = { path = \"/etc/*\",\n}\n",
        "p",
    );
    assert!(
        r.is_err(),
        "TOML 1.1 multi-line inline table accepted; oracle rejects"
    );
}

/// RT-DEC-02: path normalisation is quadratic; a ~200 KB argument must not take seconds.
#[test]
fn rt_dec_02_nt_normpath_quadratic() {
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
fn rt_dec_02b_posix_expandvars_quadratic() {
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

/// RT-DEC-03: a deny rule on a path argument is bypassed when the value is wrapped in
/// an array (the glob sees the JSON text `["/etc/passwd"]`).
#[test]
fn rt_dec_03_deny_path_bypassed_by_array_value() {
    let p = parse_policy(
        "[[rule]]\ntool = \"*\"\nargs = { path = \"/etc/*\" }\ndecision = \"deny\"\n",
        "p",
    )
    .unwrap();
    let env = FixedEnv {
        flavor: Flavor::Posix,
        vars: vec![],
    };
    let args = Value::Object(vec![(
        "path".into(),
        Value::Array(vec![Value::Str("/etc/passwd".into())]),
    )]);
    let call = Call {
        client: "c",
        server: "fs",
        tool: "read_file",
        model: None,
        args: Some(&args),
        hints: &[],
    };
    assert_eq!(evaluate(&p, &call, &[], &env).decision, Decision::Deny);
}

/// RT-DEC-04: learned key `client|server|tool` is ambiguous: a choice remembered for
/// server "fs|m" applies to client "c|fs" talking to server "m".
#[test]
fn rt_dec_04_learned_key_collision() {
    let p = parse_policy("[[rule]]\ntool = \"*\"\ndecision = \"ask\"\n", "p").unwrap();
    let env = FixedEnv {
        flavor: Flavor::Posix,
        vars: vec![],
    };
    let learned = [(learned_key("c", "fs|m", "t"), "allow".to_string())];
    let a = Value::Object(vec![]);
    let call = Call {
        client: "c|fs",
        server: "m",
        tool: "t",
        model: None,
        args: Some(&a),
        hints: &[],
    };
    assert_ne!(
        evaluate(&p, &call, &learned, &env).decision,
        Decision::Allow
    );
}
