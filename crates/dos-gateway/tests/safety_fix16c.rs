//! PR #16 round-3 review fixes: the author's regressions beyond the reviewer's
//! rv16c_probe.rs. Adversarial inputs finish in bounded time (and are denied when they cannot
//! be checked), braces in joined names, relative globs read against cwd as well as `path`,
//! UNC paths with spaces, junctions named with a space, the observe clock note.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::PathBuf;
use std::time::{Duration, Instant};

use dos_decision::{FixedEnv, Flavor};
use dos_gateway::selfprotect::SelfProtection;
use serde_json::{Value, json};

fn posix() -> SelfProtection {
    SelfProtection::new(
        &[PathBuf::from("/home/ali/.decision-os")],
        FixedEnv {
            flavor: Flavor::Posix,
            vars: vec![("HOME".into(), "/home/ali".into())],
        },
    )
}

fn nt() -> SelfProtection {
    SelfProtection::new(
        &[PathBuf::from("C:\\Users\\Ali\\.decision-os")],
        FixedEnv {
            flavor: Flavor::Nt,
            vars: vec![],
        },
    )
}

fn check(p: &SelfProtection, tool: &str, args: &Value) -> Option<String> {
    p.check(tool, args.as_object().unwrap())
}

/// N1 (and the class): every adversarial input finishes within a small bound. Those that
/// cannot be expanded or checked are denied.
#[test]
fn n1_adversarial_inputs_finish_in_bounded_time() {
    let bound = Duration::from_secs(4);
    let deep = (0..200).fold(json!("x"), |v, _| json!([v]));
    let many_abs: Vec<String> = (0..3000).map(|i| format!("/tmp/d{i}")).collect();
    let many_rel: Vec<String> = (0..3000).map(|i| format!("n{i}")).collect();
    let dots: Vec<String> = (0..40).map(|_| "..".to_owned()).collect();
    let cases: Vec<(&str, Value, Option<bool>)> = vec![
        (
            "run_command",
            json!({"command": format!("echo {}", "{a,a}".repeat(26))}),
            Some(true),
        ),
        (
            "run_command",
            json!({"command": format!("echo {}", "{".repeat(20_000))}),
            None,
        ),
        (
            "run_command",
            json!({"command": format!("echo {}{}", "{a,".repeat(500), "}".repeat(500))}),
            None,
        ),
        (
            "run_command",
            json!({"command": "echo {1..9223372036854775807}"}),
            Some(true),
        ),
        (
            "search_files",
            json!({"pattern": format!("/home/ali/{}", "{a,b}".repeat(30))}),
            None,
        ),
        (
            "batch",
            json!({"dirs": many_abs, "names": many_rel}),
            Some(true),
        ),
        ("batch", json!({ "a": deep }), Some(true)),
        ("batch", json!({"root": "/", "up": dots}), None),
        (
            "write_file",
            json!({"path": format!("/home/ali/{}x", "./".repeat(500_000))}),
            Some(false),
        ),
        (
            "write_file",
            json!({"path": "/tmp/a", "content": "{".repeat(1 << 20)}),
            None,
        ),
    ];
    for (i, (tool, args, want)) in cases.iter().enumerate() {
        let t = Instant::now();
        let r = check(&posix(), tool, args);
        let took = t.elapsed();
        assert!(took < bound, "case {i} took {took:?}");
        if let Some(w) = want {
            assert_eq!(r.is_some(), *w, "case {i}: {r:?}");
        }
    }
}

/// The global budget: an input that keeps the check busy beyond its work budget is denied
/// with that reason, not allowed.
#[test]
fn n1_exhausted_budget_denies() {
    // Each value is a benign relative pattern with 256 brace expansions, each globbed: far
    // more work in total than one call may take, and nothing else denies it.
    let globs: Vec<String> = (0..4000)
        .map(|i| format!("src{i}/{{a,b,c,d,e,f,g,h}}{{1,2,3,4,5,6,7,8}}{{x,y,z,w}}/*.rs"))
        .collect();
    let t = Instant::now();
    let r = check(&posix(), "search_files", &json!({ "include": globs }));
    assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
    let r = r.expect("denied");
    assert!(r.contains("work budget"), "{r}");
    // The next call on the same thread starts with a fresh budget.
    assert!(check(&posix(), "read_file", &json!({"path": "/tmp/ok"})).is_none());
}

/// N2: sequences at the edges of i64 do not panic and are read as `*` when out of range.
#[test]
fn n2_sequence_edges() {
    for cmd in [
        "echo {9223372036854775806..9223372036854775807}",
        "echo {-9223372036854775808..-9223372036854775807}",
        "echo {1..2..-9223372036854775808}",
        "echo {1..99999999999999999999}",
        "echo {a..z..9223372036854775807}",
    ] {
        let r =
            std::panic::catch_unwind(|| check(&posix(), "run_command", &json!({ "command": cmd })));
        assert!(r.is_ok(), "{cmd} panicked");
    }
}

/// N3: braces and wildcards in a relative name joined to a directory argument.
#[test]
fn n3_braces_and_wildcards_in_joined_names() {
    for a in [
        json!({"dir": "/home/ali", "name": ".{decision-os,x}/policy.toml"}),
        json!({"dir": "/home/ali", "name": ".decision-{os,zz}"}),
        json!({"dir": "/home/ali", "name": ".deci*/policy.toml"}),
        json!({"dir": "/home", "user": "ali", "name": ".{decision-os,x}"}),
    ] {
        assert!(check(&posix(), "read_files", &a).is_some(), "{a}");
    }
    assert!(
        check(
            &posix(),
            "read_files",
            &json!({"dir": "/home/ali/p", "name": "{a,b}.rs"})
        )
        .is_none()
    );
}

/// N4: a `path` that is not the search root does not hide the cwd reading; a search pattern
/// next to a directory argument is resolved against that directory only.
#[test]
fn n4_relative_globs_read_against_path_and_cwd() {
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
    let tmp = std::env::temp_dir().to_string_lossy().into_owned();
    for a in [
        json!({"path": format!("{tmp}/out.txt"), "include": ".dec*/policy.toml"}),
        json!({"output": format!("{tmp}/o"), "dir": tmp, "glob": ".decision-o?/**"}),
        json!({"path": tmp, "files": [".dec*/keys/*"]}),
    ] {
        assert!(check(&p, "search", &a).is_some(), "{a}");
    }
    for a in [
        json!({"pattern": ".*", "path": "src"}),
        json!({"regex": ".deci.*", "dir": tmp}),
        json!({"query": "*", "cwd": tmp}),
    ] {
        assert!(check(&p, "grep", &a).is_none(), "{a}");
    }
    // Without a directory argument a pattern is still read against cwd.
    assert!(check(&p, "grep", &json!({"pattern": ".deci*/**"})).is_some());
}

/// N5: UNC-ness from the first two segments; text with `//` stays text.
#[test]
fn n5_unc_with_space_later_in_the_path() {
    for v in [
        "//192.168.1.5/C$/Users/Ali/x y/../.decision-os/policy.toml",
        "//fileserver/share/a b.txt",
        "//host/share/  ",
    ] {
        assert!(
            check(&nt(), "read_file", &json!({ "path": v })).is_some(),
            "{v}"
        );
    }
    for v in ["// TODO: fix this", "//cdn.example.com/x.js", "//a b/c/d"] {
        assert!(
            check(
                &nt(),
                "write_file",
                &json!({"path": "C:\\Users\\Ali\\code\\a.rs", "content": v})
            )
            .is_none(),
            "{v}"
        );
    }
}

/// Reviewer's leftover: a junction whose name has a space, joined from a directory argument,
/// is followed through the file system.
#[cfg(windows)]
#[test]
fn junction_named_with_a_space_is_resolved() {
    let root = std::env::temp_dir().join(format!("dos-fix16c-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let home = root.join(".decision-os");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::write(home.join("policy.toml"), "x").unwrap();
    let link = root.join("my alias");
    let st = std::process::Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .arg(&link)
        .arg(&home)
        .output()
        .unwrap();
    assert!(
        st.status.success(),
        "{}",
        String::from_utf8_lossy(&st.stdout)
    );
    let p = SelfProtection::new(
        std::slice::from_ref(&home),
        FixedEnv {
            flavor: Flavor::Nt,
            vars: vec![],
        },
    );
    let r = check(
        &p,
        "write_file",
        &json!({"dir": root.to_string_lossy(), "name": "my alias/policy.toml"}),
    );
    let _ = std::process::Command::new("cmd")
        .args(["/c", "rmdir"])
        .arg(&link)
        .output();
    let _ = std::fs::remove_dir_all(&root);
    assert!(r.is_some(), "junction with a space was not resolved");
}
