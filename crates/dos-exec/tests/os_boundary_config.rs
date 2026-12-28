//! The OS boundary's JSON configuration (what `decision-os` reads): unknown keys, wrong types
//! and missing required keys refuse, so a typo cannot silently drop a restriction.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use dos_exec::boundary::EgressTarget;
use dos_exec::boundary::config::{agent_boundary_from_json, parse_egress, tool_boundary_from_json};

#[test]
fn tool_config_accepts_the_documented_shape() {
    let ok = r#"{"uids": [61000, 61015], "gid": 61000, "workdir": "/w", "read": ["/r"],
                 "exec": ["/x"], "protect": ["/p"], "env": {"K": "V"}, "launcher": "/l"}"#;
    assert!(tool_boundary_from_json(ok).is_ok());
    assert!(tool_boundary_from_json(r#"{"uid": 61000, "gid": 61000, "workdir": "/w"}"#).is_ok());
}

#[test]
fn tool_config_refuses_anything_unclear() {
    for bad in [
        "",
        "[]",
        r#"{"uid": 61000, "gid": 61000}"#,
        r#"{"uid": 61000, "workdir": "/w"}"#,
        r#"{"gid": 61000, "workdir": "/w"}"#,
        r#"{"uid": 61000, "uids": [1, 2], "gid": 61000, "workdir": "/w"}"#,
        r#"{"uids": [1], "gid": 61000, "workdir": "/w"}"#,
        r#"{"uids": [1, -2], "gid": 61000, "workdir": "/w"}"#,
        r#"{"uid": 4294967296, "gid": 61000, "workdir": "/w"}"#,
        r#"{"uid": "61000", "gid": 61000, "workdir": "/w"}"#,
        r#"{"uid": 61000, "gid": 61000, "workdir": ""}"#,
        r#"{"uid": 61000, "gid": 61000, "workdir": "/w", "protec": ["/p"]}"#,
        r#"{"uid": 61000, "gid": 61000, "workdir": "/w", "read": "/r"}"#,
        r#"{"uid": 61000, "gid": 61000, "workdir": "/w", "env": {"K": 1}}"#,
    ] {
        assert!(tool_boundary_from_json(bad).is_err(), "accepted: {bad}");
    }
}

#[test]
fn agent_config_accepts_the_documented_shape_and_refuses_typos() {
    let ok = r#"{"uid": 61500, "gid": 61500, "workdir": "/w", "write": ["/a"], "read": [],
                 "exec": [], "protect": ["/g"], "env": {},
                 "egress": {"8788": "127.0.0.1:8788", "2222": "unix:/run/gate.sock"}}"#;
    assert!(agent_boundary_from_json(ok).is_ok());
    for bad in [
        r#"{"uid": 61500}"#,
        r#"{"workdir": "/w", "egres": {}}"#,
        r#"{"workdir": "/w", "egress": {"x": "127.0.0.1:1"}}"#,
        r#"{"workdir": "/w", "egress": {"70000": "127.0.0.1:1"}}"#,
        r#"{"workdir": "/w", "egress": {"1": "localhost:1"}}"#,
        r#"{"workdir": "/w", "egress": {"1": "unix:relative.sock"}}"#,
        r#"{"workdir": "/w", "egress": ["1"]}"#,
    ] {
        assert!(agent_boundary_from_json(bad).is_err(), "accepted: {bad}");
    }
}

#[test]
fn egress_flag_parses_ip_or_unix_only() {
    assert_eq!(
        parse_egress("8788=127.0.0.1:9000").unwrap(),
        (8788, EgressTarget::Tcp("127.0.0.1:9000".parse().unwrap()))
    );
    assert!(matches!(
        parse_egress("22=unix:/run/g.sock").unwrap().1,
        EgressTarget::Unix(_)
    ));
    for bad in [
        "8788",
        "x=127.0.0.1:1",
        "1=example.com:443",
        "1=unix:g.sock",
        "99999=1.2.3.4:5",
    ] {
        assert!(parse_egress(bad).is_err(), "accepted: {bad}");
    }
}
