//! `dos-llm` in the binary: the model proxy relays one chat completion from a fake upstream
//! and gates every tool call in it through the trusted path (the minter asks the policy, the
//! kernel signs, the PEP spends and audits). A denied call is removed with a note; an
//! allowed one is delivered; observe mode does not lift a deny. Throwaway temp dirs only.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use dos_gateway::model::{ModelProxy, TrustedGate, Upstream};
use dos_gateway::{GatewaySettings, build_model_proxy};
use dos_llm::{Gate, Outcome};
use dos_ui::home::Home;
use serde_json::{Map, Value, json};

const POLICY: &str =
    "profile = \"open\"\n\n[[rule]]\ntool = \"rm\"\ndecision = \"deny\"\nreason = \"never\"\n";

fn home(name: &str, policy: &str) -> (PathBuf, Home) {
    let root = std::env::temp_dir().join(format!("dos-mp-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let h = Home(root.join("home"));
    std::fs::create_dir_all(&h.0).unwrap();
    std::fs::write(h.policy(), policy).unwrap();
    (root, h)
}

fn settings(h: &Home) -> GatewaySettings {
    GatewaySettings::from_home(h, "t", "llm").unwrap()
}

fn audit_lines(h: &Home) -> Vec<Value> {
    std::fs::read_to_string(h.audit())
        .unwrap_or_default()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

#[test]
fn https_upstream_is_refused_at_start() {
    assert!(Upstream::parse("https://api.example.com").is_err());
    assert!(Upstream::parse("http://127.0.0.1:1/v1").is_ok());
}

#[test]
fn the_gate_delivers_allowed_calls_and_removes_denied_ones_even_in_observe_mode() {
    for (name, policy) in [
        ("gate", POLICY.to_owned()),
        ("gate-observe", format!("mode = \"observe\"\n{POLICY}")),
    ] {
        let (_root, h) = home(name, &policy);
        let mp = build_model_proxy(settings(&h), "http://127.0.0.1:9").unwrap();
        let mut gate = TrustedGate::new(&mp.path, mp.audit.as_ref());
        let mut a = Map::new();
        a.insert("path".into(), json!("/x"));
        assert_eq!(gate.govern("read_file", &a), Outcome::Allow(a.clone()));
        match gate.govern("rm", &a) {
            Outcome::Deny(_) => {}
            o => panic!("{name}: rm was not denied: {o:?}"),
        }
        let log = audit_lines(&h);
        let ran: Vec<&Value> = log
            .iter()
            .filter(|e| e["executed"] == json!(true))
            .collect();
        assert_eq!(ran.len(), 1, "{name}: {log:?}");
        let intents: Vec<&Value> = log
            .iter()
            .filter(|e| e["kind"] == json!("intent"))
            .collect();
        assert_eq!(intents.len(), 1, "{name}: {log:?}");
        assert_eq!(intents[0]["tool"], json!("llm/read_file"), "{log:?}");
        assert!(
            log.iter()
                .any(|e| e["kind"] == json!("refused") && e["capability"] == json!("tool:llm/rm")),
            "{name}: {log:?}"
        );
    }
}

/// One-shot fake model API: replies to the first request with `body`.
fn fake_upstream(body: String) -> (String, std::thread::JoinHandle<String>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let h = std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let n = s.read(&mut chunk).unwrap();
            buf.extend_from_slice(&chunk[..n]);
            if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&buf[..i]).to_lowercase();
                let len: usize = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .map_or(0, |v| v.trim().parse().unwrap());
                if buf.len() >= i + 4 + len || n == 0 {
                    break;
                }
            }
            if n == 0 {
                break;
            }
        }
        let resp = format!(
            "HTTP/1.0 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
            body.len()
        );
        s.write_all(resp.as_bytes()).unwrap();
        String::from_utf8_lossy(&buf).into_owned()
    });
    (format!("http://{addr}"), h)
}

#[test]
fn model_proxy_end_to_end_removes_a_denied_tool_call() {
    let (_root, h) = home("e2e", POLICY);
    let completion = json!({
        "id": "c1", "object": "chat.completion", "model": "m",
        "choices": [{"index": 0, "finish_reason": "tool_calls", "message": {
            "role": "assistant", "content": null,
            "tool_calls": [
                {"id": "a", "type": "function",
                 "function": {"name": "read_file", "arguments": "{\"path\": \"/ok\"}"}},
                {"id": "b", "type": "function",
                 "function": {"name": "rm", "arguments": "{\"path\": \"/\"}"}}
            ]}}]
    })
    .to_string();
    let (up, up_thread) = fake_upstream(completion);
    let mp: Arc<ModelProxy> = build_model_proxy(settings(&h), &format!("{up}/v1")).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || mp.serve(listener));

    let req_body = r#"{"model":"m","messages":[]}"#;
    let mut c = TcpStream::connect(addr).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    write!(
        c,
        "POST /chat/completions HTTP/1.1\r\nhost: x\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{req_body}",
        req_body.len()
    )
    .unwrap();
    let mut out = Vec::new();
    c.read_to_end(&mut out).unwrap();
    let text = String::from_utf8_lossy(&out).into_owned();
    let sent = up_thread.join().unwrap();
    assert!(
        sent.starts_with("POST /v1/chat/completions HTTP/1.0"),
        "{sent}"
    );
    assert!(text.starts_with("HTTP/1.1 200"), "{text}");
    let body = &text[text.find("\r\n\r\n").unwrap() + 4..];
    let v: Value = serde_json::from_str(body).unwrap();
    let calls = v["choices"][0]["message"]["tool_calls"].as_array().unwrap();
    let names: Vec<&str> = calls
        .iter()
        .map(|c| c["function"]["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["read_file"], "{body}");
    assert!(body.contains("Blocked the `rm` tool call"), "{body}");
    let log = audit_lines(&h);
    let kinds: Vec<&str> = log
        .iter()
        .map(|e| e["kind"].as_str().or(e["verdict"].as_str()).unwrap_or("?"))
        .collect();
    assert_eq!(kinds, ["intent", "outcome", "refused"], "{log:?}");
    assert_eq!(log[0]["tool"], json!("llm/read_file"));
}
