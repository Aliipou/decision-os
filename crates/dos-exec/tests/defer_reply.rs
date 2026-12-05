//! Typed DEFER reasons through the proxy (`design/constitution.md`): an unresolved Ask is
//! refused with its typed reason in the MCP reply (`_meta["decision-os/defer"]`, the text) and
//! in the audit event; a plain Deny carries none; an Ask built from a bare string is typed
//! `consent_missing`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use dos_exec::{
    AskReason, AuditEvent, AuditSink, CallRequest, DecisionEngine, DeferReason, EngineError, Proxy,
    StaticVerdict, Verdict,
};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::sync::{Arc, Mutex};

struct E;
impl DecisionEngine for E {
    fn decide(&self, r: &CallRequest, _: Option<&str>) -> Result<Verdict, EngineError> {
        Ok(match r.tool.as_str() {
            "conflict" => Verdict::Ask {
                reason: AskReason::new(DeferReason::RuleConflict, "choices disagree"),
                approval_id: "a1".into(),
            },
            "unknown" => Verdict::Ask {
                reason: AskReason::new(DeferReason::UnknownEffect, "unclassified"),
                approval_id: "a2".into(),
            },
            "plain" => Verdict::Ask {
                reason: "needs approval".into(),
                approval_id: "a3".into(),
            },
            _ => Verdict::Deny {
                reason: "denied by rule".into(),
            },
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

#[derive(Default)]
struct Rec(Mutex<Vec<(AuditEvent, Option<DeferReason>)>>);
impl AuditSink for Rec {
    fn record(&self, ev: &AuditEvent) -> Result<(), String> {
        self.0.lock().unwrap().push((ev.clone(), None));
        Ok(())
    }
    fn record_deferred(&self, ev: &AuditEvent, defer: DeferReason) -> Result<(), String> {
        self.0.lock().unwrap().push((ev.clone(), Some(defer)));
        Ok(())
    }
}

fn run(tools: &[&str]) -> (Vec<Value>, Vec<(AuditEvent, Option<DeferReason>)>) {
    let audit = Arc::new(Rec::default());
    // No approvals configured: every Ask is refused at once (NonInteractive).
    let proxy = Proxy::new(Arc::new(E), "fs").with_audit(audit.clone());
    let argv = vec![env!("CARGO_BIN_EXE_dos-exec-fake-mcp").to_owned()];
    let (in_r, mut in_w) = std::io::pipe().unwrap();
    let (out_r, out_w) = std::io::pipe().unwrap();
    let h = std::thread::spawn(move || proxy.run(&argv, in_r, out_w));
    let reader = std::thread::spawn(move || {
        BufReader::new(out_r)
            .lines()
            .map_while(Result::ok)
            .filter_map(|l| serde_json::from_str::<Value>(&l).ok())
            .collect::<Vec<Value>>()
    });
    for (i, t) in tools.iter().enumerate() {
        let m = json!({"jsonrpc":"2.0","id":i,"method":"tools/call","params":{"name":t,"arguments":{}}});
        writeln!(in_w, "{m}").unwrap();
    }
    in_w.flush().unwrap();
    drop(in_w);
    let _ = h.join();
    let out = reader.join().unwrap();
    let ev = audit.0.lock().unwrap().clone();
    (out, ev)
}

fn reply(out: &[Value], id: usize) -> Value {
    out.iter()
        .find(|v| v["id"] == json!(id))
        .cloned()
        .unwrap_or_else(|| panic!("no reply for {id}: {out:?}"))
}

#[test]
fn unresolved_asks_are_refused_with_the_typed_reason_in_reply_and_audit() {
    let (out, ev) = run(&["conflict", "unknown", "plain", "rm"]);
    for (id, code) in [
        (0, "rule_conflict"),
        (1, "unknown_effect"),
        (2, "consent_missing"),
    ] {
        let r = reply(&out, id);
        assert_eq!(r["result"]["isError"], json!(true), "{r}");
        assert_eq!(
            r["result"]["_meta"]["decision-os/defer"],
            json!(code),
            "{r}"
        );
        let text = r["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains(&format!("DEFER {code}")), "{text}");
    }
    let deny = reply(&out, 3);
    assert_eq!(deny["result"]["isError"], json!(true), "{deny}");
    assert!(deny["result"].get("_meta").is_none(), "{deny}");

    let typed: Vec<_> = ev.iter().filter_map(|(_, d)| *d).collect();
    assert_eq!(
        typed,
        vec![
            DeferReason::RuleConflict,
            DeferReason::UnknownEffect,
            DeferReason::ConsentMissing
        ],
        "{ev:?}"
    );
    assert!(
        ev.iter().all(|(e, _)| !e.executed && e.verdict == "DENY"),
        "{ev:?}"
    );
    assert_eq!(ev.iter().filter(|(_, d)| d.is_none()).count(), 1, "{ev:?}");
}

#[test]
fn ask_reason_from_a_bare_string_is_consent_missing() {
    let r: AskReason = "x".into();
    assert_eq!(r.defer, DeferReason::ConsentMissing);
    assert_eq!(r.to_string(), "x");
}
