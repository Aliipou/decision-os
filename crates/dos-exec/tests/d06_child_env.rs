//! D-06: the upstream MCP server starts from an empty environment plus an explicit
//! allow-list. This test process runs under cargo, so its environment holds `CARGO*`
//! variables; none of them (nor anything else off the list) may reach the child. On the base
//! (rust/integrate 6a0bbc4) the child inherited the gateway's whole environment, so this
//! fails there.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use dos_exec::{
    CallRequest, DecisionEngine, EngineError, Forward, MediationRefusal, Mediator, Proxy,
    StaticVerdict, Verdict,
};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::sync::Arc;

const FAKE: &str = env!("CARGO_BIN_EXE_dos-exec-fake-mcp");

/// The allow-list D-06 fixes (dos_exec::CHILD_ENV_ALLOW), repeated so the test does not
/// trust the code it checks.
const ALLOWED: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TERM",
    "TMPDIR",
    "TZ",
    "PATHEXT",
    "SystemRoot",
    "SystemDrive",
    "windir",
    "ComSpec",
    "TEMP",
    "TMP",
    "USERPROFILE",
    "HOMEDRIVE",
    "HOMEPATH",
    "USERNAME",
    "APPDATA",
    "LOCALAPPDATA",
    "ProgramData",
    "ProgramFiles",
    "ProgramFiles(x86)",
    "ProgramW6432",
    "CommonProgramFiles",
    "NUMBER_OF_PROCESSORS",
    "PROCESSOR_ARCHITECTURE",
    "OS",
];

struct AllowAll;
impl DecisionEngine for AllowAll {
    fn decide(&self, _: &CallRequest, _: Option<&str>) -> Result<Verdict, EngineError> {
        Ok(Verdict::Allow {
            reason: "ok".into(),
        })
    }
    fn static_decision(
        &self,
        _: &str,
        _: &str,
        _: &[String],
    ) -> Result<StaticVerdict, EngineError> {
        Ok(StaticVerdict::Allow)
    }
    fn hide_denied_tools(&self) -> bool {
        false
    }
}

/// Forwards the client's arguments once (a stand-in for the PEP).
struct Pass;
impl Mediator for Pass {
    fn mediate(&self, r: &CallRequest, f: &mut Forward<'_>) -> Result<Value, MediationRefusal> {
        f(&r.arguments).map_err(|e| MediationRefusal::Indeterminate {
            code: "effect_failed".into(),
            message: e,
        })
    }
}

#[test]
fn the_upstream_server_gets_only_the_allow_listed_environment() {
    assert!(
        std::env::vars_os().any(|(k, _)| k.to_string_lossy().starts_with("CARGO")),
        "premise: cargo sets CARGO* variables for this test process"
    );
    let proxy = Proxy::new(Arc::new(AllowAll), "fs").with_mediator(Arc::new(Pass));
    let argv = vec![FAKE.to_owned()];
    let (in_r, mut in_w) = std::io::pipe().unwrap();
    let (out_r, out_w) = std::io::pipe().unwrap();
    let h = std::thread::spawn(move || proxy.run(&argv, in_r, out_w));
    let reader = std::thread::spawn(move || {
        BufReader::new(out_r)
            .lines()
            .map_while(Result::ok)
            .filter_map(|l| serde_json::from_str::<Value>(&l).ok())
            .collect::<Vec<_>>()
    });
    let m = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "env_names", "arguments": {}}});
    writeln!(in_w, "{m}").unwrap();
    drop(in_w);
    h.join().unwrap();
    let replies = reader.join().unwrap();
    let r = replies
        .iter()
        .find(|v| v["id"] == json!(1))
        .unwrap_or_else(|| panic!("no reply: {replies:?}"));
    let text = r["result"]["content"][0]["text"].as_str().unwrap_or("");
    let names: Vec<&str> = text.split(',').filter(|n| !n.is_empty()).collect();
    assert!(
        names.iter().any(|n| n.eq_ignore_ascii_case("PATH")),
        "PATH must still reach the server: {text}"
    );
    let leaked: Vec<&&str> = names
        .iter()
        .filter(|n| !ALLOWED.iter().any(|a| a.eq_ignore_ascii_case(n)))
        .collect();
    assert!(
        leaked.is_empty(),
        "variables off the allow-list reached the upstream server: {leaked:?}"
    );
}
