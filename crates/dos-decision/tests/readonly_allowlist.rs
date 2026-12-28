//! DEC-FF-01, owner decision on ESCALATION.md E44 (2026-12-25): under the balanced profile a
//! read-classified tool is auto-allowed only when EVERY argument is known to be safe (an
//! allow-list of keys, each with a value kind). Any unknown key, nested object, free text in
//! a numeric or flag key, or non-object arguments: Ask. Strictly narrowing (Allow -> Ask).
//! Replaces the key deny-list of commit 698f2bc (its test file is removed; every case that
//! still holds is kept here or in rt_dec_ff_01.rs).
#![allow(clippy::unwrap_used)]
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
    eval_with(&policy("profile = \"balanced\"\n"), tool, Some(args), &[])
}

const ALLOW_REASON: &str = "balanced profile allows read-only tools";
const ASK: &str =
    "balanced profile asks for read-only tools unless every argument is known to be safe";

fn assert_allow(tool: &str, args: &Value) {
    let m = eval(tool, args);
    assert_eq!(m.decision, Decision::Allow, "{tool} {args:?}: {m:?}");
    assert_eq!(m.reason, ALLOW_REASON);
    assert_eq!(m.purpose, "profile:balanced:read");
}

fn assert_ask(tool: &str, args: &Value, why: &str) {
    let m = eval(tool, args);
    assert_eq!(m.decision, Decision::Ask, "{tool} {args:?}: {m:?}");
    assert_eq!(m.reason, format!("{ASK} ({why})"), "{tool} {args:?}");
    assert_eq!(m.purpose, "profile:balanced:read");
    assert_eq!(m.source, Source::Profile);
}

const KEY: &str = "unknown argument key";
const VALUE: &str = "argument value is not of the expected kind";
const NOT_OBJECT: &str = "arguments are not an object";

#[test]
fn every_safe_ident_key_allows_a_string_an_int_null_and_an_array() {
    for key in [
        "path",
        "paths",
        "file",
        "files",
        "filepath",
        "file_path",
        "file_paths",
        "filename",
        "file_name",
        "filenames",
        "dir",
        "dirs",
        "dir_path",
        "directory",
        "directories",
        "id",
        "ids",
        "name",
        "cursor",
        "encoding",
    ] {
        for v in [
            s("/srv/My Documents/query.sql"),
            Value::Int(7),
            Value::Null,
            Value::Array(vec![s("a"), Value::Int(2)]),
            Value::Array(vec![]),
        ] {
            assert_allow("read_file", &obj(&[(key, v)]));
        }
        for v in [
            s("line one\nDROP TABLE users"),
            s("tab\there"),
            Value::Bool(true),
            Value::Float(1.5),
            obj(&[("path", s("/a"))]),
            Value::Array(vec![s("ok"), s("bad\r")]),
            Value::Array(vec![Value::Null]),
            Value::Array(vec![Value::Array(vec![s("a")])]),
            Value::Array(vec![obj(&[])]),
        ] {
            assert_ask("read_file", &obj(&[(key, v.clone())]), VALUE);
        }
    }
}

#[test]
fn every_safe_number_key_allows_numbers_only() {
    for key in [
        "limit",
        "offset",
        "page",
        "page_size",
        "per_page",
        "start",
        "end",
        "line",
        "lines",
        "start_line",
        "end_line",
        "depth",
        "max_results",
        "maxDepth",
        "max-count",
    ] {
        for v in [
            Value::Int(10),
            Value::Float(2.5),
            Value::Null,
            Value::Array(vec![Value::Int(1), Value::Int(2)]),
        ] {
            assert_allow("list_rows", &obj(&[(key, v)]));
        }
        for v in [
            s("10"),
            s("DROP TABLE users"),
            Value::Bool(false),
            Value::Array(vec![Value::Float(1.0)]),
            Value::Array(vec![s("1")]),
            obj(&[]),
        ] {
            assert_ask("list_rows", &obj(&[(key, v.clone())]), VALUE);
        }
    }
    // `max` alone and `max_` are not the prefix form.
    assert_ask("list_rows", &obj(&[("max", Value::Int(1))]), KEY);
    assert_ask("list_rows", &obj(&[("max_", Value::Int(1))]), KEY);
}

#[test]
fn the_bool_key_allows_flags_only() {
    for v in [Value::Bool(true), Value::Bool(false), Value::Null] {
        assert_allow("list_dir", &obj(&[("recursive", v)]));
    }
    for v in [
        s("true"),
        Value::Int(1),
        Value::Array(vec![Value::Bool(true)]),
    ] {
        assert_ask("list_dir", &obj(&[("recursive", v.clone())]), VALUE);
    }
}

#[test]
fn key_spelling_normalised_but_only_from_plain_characters() {
    for key in [
        "fileName",
        "FILE_NAME",
        "file-name",
        "FileName",
        "Path",
        "maxResults",
    ] {
        let v = if key.starts_with('m') {
            Value::Int(1)
        } else {
            s("x")
        };
        assert_allow("read_file", &obj(&[(key, v)]));
    }
    for key in [
        "file.name",
        "file name",
        " path",
        "path ",
        "pa\u{0}th",
        "p\u{e4}th",
        "",
        "path;",
        "path2",
        "_",
        "-",
    ] {
        assert_ask("read_file", &obj(&[(key, s("x"))]), KEY);
    }
}

#[test]
fn unknown_and_free_form_keys_ask() {
    for key in [
        "sql",
        "query",
        "q",
        "input",
        "filter",
        "pipeline",
        "command",
        "cmd",
        "code",
        "script",
        "statement",
        "expression",
        "eval",
        "shell",
        "pattern",
        "url",
        "text",
        "body",
        "args",
        "params",
        "description",
        "codename",
        "owner",
        "zzz",
    ] {
        assert_ask("read_records", &obj(&[(key, s("x"))]), KEY);
    }
    // One unknown key among safe ones is enough, wherever it is.
    let later = obj(&[("path", s("/a")), ("limit", Value::Int(3)), ("sql", s("x"))]);
    assert_ask("read_records", &later, KEY);
    let first = obj(&[("sql", s("x")), ("path", s("/a"))]);
    assert_ask("read_records", &first, KEY);
}

#[test]
fn non_object_arguments_ask_and_empty_object_allows() {
    for args in [
        Value::Array(vec![s("DROP TABLE users")]),
        s("DROP TABLE users"),
        Value::Int(1),
        Value::Bool(true),
        Value::Null,
    ] {
        assert_ask("read_rows", &args, NOT_OBJECT);
    }
    assert_allow("list_repos", &Value::Object(vec![]));
    // The static check (tools/list) has no arguments and keeps the oracle answer.
    let m = eval_with(&policy(""), "query_database", None, &[]);
    assert_eq!(
        (m.decision, m.reason.as_str()),
        (Decision::Allow, ALLOW_REASON)
    );
}

#[test]
fn readonly_hint_is_held_to_the_same_rule() {
    let ro = ["hint:readOnly".to_string()];
    let p = policy("");
    let m = eval_with(
        &p,
        "frobnicate",
        Some(&obj(&[("command", s("rm -rf /"))])),
        &ro,
    );
    assert_eq!(m.decision, Decision::Ask);
    assert_eq!(m.purpose, "profile:balanced:read");
    let m = eval_with(&p, "frobnicate", Some(&obj(&[("path", s("/a"))])), &ro);
    assert_eq!(m.decision, Decision::Allow);
}

#[test]
fn scope_is_the_balanced_read_fallback_only() {
    let args = obj(&[("sql", s("DROP TABLE users"))]);
    let open = policy("profile = \"open\"\n");
    assert_eq!(
        eval_with(&open, "query_database", Some(&args), &[]).decision,
        Decision::Allow
    );
    let strict = policy("profile = \"strict\"\n");
    let m = eval_with(&strict, "query_database", Some(&args), &[]);
    assert_eq!(
        (m.decision, m.reason.as_str()),
        (Decision::Ask, "strict profile asks for read-only tools")
    );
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
    let m = evaluate(&policy(""), &call, &learned, &posix());
    assert_eq!((m.decision, m.source), (Decision::Allow, Source::Learned));
    let m = eval("execute_sql", &args);
    assert_eq!(m.reason, "balanced profile asks for state-changing tools");
    let m = eval("frobnicate", &args);
    assert_eq!(m.reason, "balanced profile asks for unclassified tools");
    // The oracle-facing classifier is unchanged.
    assert_eq!(classify_tool("query_database", &[]), ToolKind::Read);
}

#[test]
fn deep_arguments_need_no_recursion() {
    let mut deep = Value::Object(vec![("path".into(), s("x"))]);
    for _ in 0..100_000 {
        deep = Value::Array(vec![deep]);
    }
    let deep = Value::Object(vec![("paths".into(), deep)]);
    let decision = eval("read_rows", &deep).decision;
    std::mem::forget(deep); // dropping a 100k-deep Value recurses; not under test here
    assert_eq!(decision, Decision::Ask);
}
