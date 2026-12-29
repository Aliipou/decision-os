//! Perf baseline (ci/perf-baseline): policy evaluation in dos-decision.
//! Ignored by default; run with `cargo test --release -p dos-decision --test perf_micro -- --ignored`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

#[path = "../../../perf/stats.rs"]
mod stats;

use dos_decision::*;
use std::hint::black_box;

/// A small realistic policy: a few rules with tool globs and argument globs, then the profile.
const POLICY: &str = r#"profile = "balanced"

[[rule]]
tool = "delete_everything"
decision = "deny"
reason = "never"

[[rule]]
server = "github"
tool = "*"
args = { repo = ["me/*", "team/public-*"] }
decision = "allow"

[[rule]]
server = "github"
decision = "deny"

[[rule]]
tool = "write_file"
args = { path = ["/home/u/projects/*"] }
decision = "allow"

[[rule]]
tool = "run_*"
decision = "ask"

[[rule]]
tool = "send_email"
decision = "deny"
"#;

fn obj(pairs: &[(&str, &str)]) -> Value {
    Value::Object(
        pairs
            .iter()
            .map(|(k, v)| ((*k).into(), Value::Str((*v).into())))
            .collect(),
    )
}

#[test]
#[ignore = "perf baseline; run explicitly"]
fn perf_policy_evaluate() {
    let env = FixedEnv {
        flavor: Flavor::Posix,
        vars: vec![("HOME".into(), "/home/u".into())],
    };
    let p = parse_policy(POLICY, "perf").unwrap();
    let learned: Vec<(String, String)> = vec![];
    let cases: [(&str, &str, &str, Value, &str); 4] = [
        ("allow_profile_read", "fs", "read_file", obj(&[("path", "/tmp/x")]), "allow"),
        ("deny_first_rule", "fs", "delete_everything", obj(&[]), "deny"),
        (
            "allow_args_glob",
            "fs",
            "write_file",
            obj(&[("path", "~/projects/a.txt"), ("content", "x")]),
            "allow",
        ),
        ("deny_after_args_miss", "github", "create_issue", obj(&[("repo", "other/x")]), "deny"),
    ];
    for (name, server, tool, args, want) in &cases {
        let call = Call {
            client: "perf",
            server: *server,
            tool: *tool,
            model: None,
            args: Some(args),
            hints: &[],
        };
        let got = evaluate(&p, &call, &learned, &env).decision.as_str().to_owned();
        // Recorded, not asserted: the label says what the policy actually answered.
        let label = if got == *want { String::new() } else { format!("_UNEXPECTED_{got}") };
        stats::bench("micro", &format!("decision.evaluate.{name}{label}"), 16, |_| {
            black_box(evaluate(black_box(&p), black_box(&call), &learned, &env));
        });
    }
    stats::bench("micro", "decision.parse_policy", 1, |_| {
        black_box(parse_policy(black_box(POLICY), "perf").unwrap());
    });
}
