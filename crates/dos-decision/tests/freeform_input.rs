//! DEC-FF-01 (findings/decision-freeform.md, ESCALATION.md E44): under the balanced profile a
//! tool classified read-only by its NAME (or a `hint:readonly`) was auto-allowed even when its
//! arguments carry free-form executable input. `query_database {"sql": "DROP TABLE users"}`
//! was allowed and dropped the table on a test server. Such a call must ask instead.
#![allow(clippy::unwrap_used)]
use dos_core::verdict::Verdict;
use dos_decision::*;

fn posix() -> FixedEnv {
    FixedEnv {
        flavor: Flavor::Posix,
        vars: vec![],
    }
}

fn s(v: &str) -> Value {
    Value::Str(v.into())
}

fn obj(members: &[(&str, Value)]) -> Value {
    Value::Object(
        members
            .iter()
            .map(|(k, v)| ((*k).to_string(), v.clone()))
            .collect(),
    )
}

fn policy(text: &str) -> GatewayPolicy {
    parse_policy(text, "policy.toml").unwrap()
}

fn balanced() -> GatewayPolicy {
    policy("profile = \"balanced\"\n")
}

fn eval_with(p: &GatewayPolicy, tool: &str, args: Option<&Value>, hints: &[String]) -> Match {
    let call = Call {
        client: "c",
        server: "db",
        tool,
        model: None,
        args,
        hints,
    };
    evaluate(p, &call, &[], &posix())
}

fn eval(tool: &str, args: &Value) -> Match {
    eval_with(&balanced(), tool, Some(args), &[])
}

const FF_REASON: &str =
    "balanced profile asks for read-only tools given free-form executable input";

/// The end-to-end attack, reduced to the decision.
#[test]
fn balanced_does_not_allow_drop_table_through_a_read_named_tool() {
    let args = obj(&[("sql", s("DROP TABLE users"))]);
    let m = eval("query_database", &args);
    assert_eq!(m.decision, Decision::Ask, "{m:?}");
    assert_eq!(m.source, Source::Profile);
    // The purpose (bound into the action fingerprint) keeps the oracle's form.
    assert_eq!(m.purpose, "profile:balanced:read");
    assert!(m.reason.starts_with(FF_REASON), "{}", m.reason);
    assert!(m.reason.ends_with("(sql)"), "{}", m.reason);
}

/// The PDP path: DEFER without an approval, ALLOW only for an approved exact action.
#[test]
fn pdp_defers_drop_table_and_honours_an_approval() {
    let p = balanced();
    let action = Action {
        actor: "agent:c".into(),
        tool: "db/query_database".into(),
        action_purpose: Some("profile:balanced:read".into()),
        data_labels: vec![],
        payload: Some(obj(&[("sql", s("DROP TABLE users"))])),
    };
    let r = authority_verdict(Ok(&p), &action, &[], &posix(), || false);
    assert_eq!(r.verdict, Verdict::Defer, "{r:?}");
    let r = authority_verdict(Ok(&p), &action, &[], &posix(), || true);
    assert_eq!(r.verdict, Verdict::Allow, "{r:?}");
    assert!(r.reason.starts_with("approved by you ("), "{}", r.reason);
}

/// Every listed token, as a whole key, turns a read-named tool into an ask.
#[test]
fn every_freeform_token_asks() {
    for key in [
        "sql",
        "query",
        "queries",
        "command",
        "commands",
        "cmd",
        "cmdline",
        "script",
        "scripts",
        "statement",
        "statements",
        "stmt",
        "shell",
        "eval",
        "exec",
        "code",
        "expression",
        "expr",
        "program",
        "cypher",
        "graphql",
        "sparql",
    ] {
        let args = obj(&[(key, s("x"))]);
        let m = eval("read_records", &args);
        assert_eq!(m.decision, Decision::Ask, "key {key:?}: {m:?}");
        assert_eq!(m.reason, format!("{FF_REASON} ({key})"), "key {key:?}");
    }
}

/// Key spellings: camelCase, snake, kebab, dotted, upper case, and `sql` glued to other words.
#[test]
fn key_spellings_are_normalised() {
    for key in [
        "rawSql",
        "sqlQuery",
        "SQL",
        "SQLQuery",
        "mysqlstatement",
        "raw_sql",
        "shell-command",
        "db.query",
        "Python_Code",
        "jsExpr",
        " query ",
        "query2",
    ] {
        let args = obj(&[(key, s("x"))]);
        assert_eq!(
            eval("get_rows", &args).decision,
            Decision::Ask,
            "key {key:?}"
        );
    }
}

/// Nested objects and arrays of objects are walked; non-first and duplicate members count.
#[test]
fn nested_and_later_keys_are_found() {
    let nested = obj(&[("params", obj(&[("opts", obj(&[("query", s("x"))]))]))]);
    assert_eq!(eval("read_rows", &nested).decision, Decision::Ask);
    let in_array = obj(&[(
        "batch",
        Value::Array(vec![
            s("plain"),
            obj(&[("limit", Value::Int(1)), ("sql", s("x"))]),
        ]),
    )]);
    assert_eq!(eval("read_rows", &in_array).decision, Decision::Ask);
    let later = obj(&[
        ("path", s("/a")),
        ("id", Value::Int(3)),
        ("command", s("x")),
    ]);
    assert_eq!(eval("read_rows", &later).decision, Decision::Ask);
    let dup = Value::Object(vec![
        ("cmd".into(), s("rm -rf /")),
        ("cmd".into(), Value::Null),
    ]);
    assert_eq!(eval("read_rows", &dup).decision, Decision::Ask);
    // The key alone decides; an empty or non-string value is not an exemption.
    for v in [Value::Null, s(""), Value::Int(0), Value::Bool(false)] {
        let args = obj(&[("sql", v.clone())]);
        assert_eq!(eval("read_rows", &args).decision, Decision::Ask, "{v:?}");
    }
    // A deep chain is walked without recursion.
    let mut deep = Value::Object(vec![("script".into(), s("x"))]);
    for _ in 0..100_000 {
        deep = Value::Array(vec![deep]);
    }
    let deep = Value::Object(vec![("a".into(), deep)]);
    let decision = eval("read_rows", &deep).decision;
    std::mem::forget(deep); // dropping a 100k-deep Value recurses; not under test here
    assert_eq!(decision, Decision::Ask);
}

/// A `hint:readonly` (MCP annotation, chosen by the server) does not exempt free-form input.
#[test]
fn readonly_hint_does_not_exempt() {
    let ro = ["hint:readOnly".to_string()];
    let args = obj(&[("command", s("rm -rf /"))]);
    let m = eval_with(&balanced(), "frobnicate", Some(&args), &ro);
    assert_eq!(m.decision, Decision::Ask, "{m:?}");
    assert_eq!(m.purpose, "profile:balanced:read");
    // Without the free-form key the hint still allows (oracle behaviour kept).
    let args = obj(&[("path", s("/a"))]);
    assert_eq!(
        eval_with(&balanced(), "frobnicate", Some(&args), &ro).decision,
        Decision::Allow
    );
}

/// Plain reads still run under balanced, with the oracle's reason.
#[test]
fn plain_reads_still_allowed() {
    let cases: Vec<(&str, Value)> = vec![
        ("read_file", obj(&[("path", s("/etc/query.sql"))])),
        ("list_dir", obj(&[("path", s("/"))])),
        ("get_user", obj(&[("id", Value::Int(3))])),
        (
            "search_files",
            obj(&[("pattern", s("SELECT * FROM t; DROP TABLE t"))]),
        ),
        (
            "read_file",
            obj(&[("description", s("x")), ("transcript", s("y"))]),
        ),
        (
            "get_issue",
            obj(&[("codename", s("x")), ("encoded", s("y"))]),
        ),
        ("list_repos", Value::Object(vec![])),
        ("read_rows", Value::Array(vec![s("sql")])),
    ];
    for (tool, args) in cases {
        let m = eval(tool, &args);
        assert_eq!(m.decision, Decision::Allow, "{tool} {args:?}: {m:?}");
        assert_eq!(m.reason, "balanced profile allows read-only tools");
    }
    // The static check (tools/list) has no arguments and keeps the oracle answer.
    assert_eq!(
        eval_with(&balanced(), "query_database", None, &[]).decision,
        Decision::Allow
    );
}

/// The rule only narrows the balanced profile fallback: explicit rules, learned choices and the
/// other profiles are unchanged.
#[test]
fn scope_is_the_balanced_fallback_only() {
    let args = obj(&[("sql", s("DROP TABLE users"))]);
    let open = policy("profile = \"open\"\n");
    assert_eq!(
        eval_with(&open, "query_database", Some(&args), &[]).decision,
        Decision::Allow
    );
    let strict = policy("profile = \"strict\"\n");
    let m = eval_with(&strict, "query_database", Some(&args), &[]);
    assert_eq!(m.decision, Decision::Ask);
    assert_eq!(m.reason, "strict profile asks for read-only tools");
    let allow = policy("[[rule]]\ntool = \"query_database\"\ndecision = \"allow\"\n");
    let m = eval_with(&allow, "query_database", Some(&args), &[]);
    assert_eq!((m.decision, m.source), (Decision::Allow, Source::Policy));
    let deny = policy("[[rule]]\ntool = \"query_*\"\ndecision = \"deny\"\n");
    assert_eq!(
        eval_with(&deny, "query_database", Some(&args), &[]).decision,
        Decision::Deny
    );
    let learned = vec![(
        learned_key("c", "db", "query_database"),
        "allow".to_string(),
    )];
    let call = Call {
        client: "c",
        server: "db",
        tool: "query_database",
        model: None,
        args: Some(&args),
        hints: &[],
    };
    let m = evaluate(&balanced(), &call, &learned, &posix());
    assert_eq!((m.decision, m.source), (Decision::Allow, Source::Learned));
    // Write and unclassified tools already asked; the reason is unchanged for them.
    let m = eval("execute_sql", &args);
    assert_eq!(m.decision, Decision::Ask);
    assert_eq!(m.reason, "balanced profile asks for state-changing tools");
    let m = eval("frobnicate", &args);
    assert_eq!(m.decision, Decision::Ask);
    assert_eq!(m.reason, "balanced profile asks for unclassified tools");
}

/// The oracle-facing classifier is unchanged: the name alone still says `read`.
#[test]
fn classify_tool_is_unchanged() {
    assert_eq!(classify_tool("query_database", &[]), ToolKind::Read);
}
