//! task/decide-tighten (design/decide-tighten.md): an "always" choice is recorded for the
//! client (agent) that asked, never for every agent.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::io::{Read as _, Write as _};
use std::net::{Shutdown, TcpStream};
use std::path::PathBuf;
use std::time::Duration;

use dos_decision::learned_key;
use dos_ui::approvals::{pending, resolve_for, write_pending_for};
use dos_ui::home::Home;
use dos_ui::learned::{load, record_for, remember};
use dos_ui::{Config, Server};

fn tmpdir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("dos-ui-dt-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

struct T {
    port: u16,
    token: String,
    home: PathBuf,
}

fn start(name: &str) -> T {
    let home = tmpdir(name);
    let mut cfg = Config::new(home.clone());
    cfg.request_timeout = Duration::from_millis(800);
    let server = Server::bind(cfg).unwrap();
    let (port, token) = (server.port(), server.token().to_owned());
    std::thread::spawn(move || server.run());
    T { port, token, home }
}

fn post(t: &T, target: &str, body: &str) -> (u16, serde_json::Value) {
    let r = format!(
        "POST {target} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nX-DOS-Token: {}\r\nContent-Length: {}\r\n\r\n{body}",
        t.port,
        t.token,
        body.len()
    );
    let mut s = TcpStream::connect(("127.0.0.1", t.port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(r.as_bytes()).unwrap();
    let _ = s.shutdown(Shutdown::Write);
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    let out = String::from_utf8_lossy(&out).into_owned();
    let code = out.split(' ').nth(1).unwrap().parse().unwrap();
    let body = out.split_once("\r\n\r\n").map_or("", |(_, b)| b);
    (code, serde_json::from_str(body).unwrap_or_default())
}

#[test]
fn dashboard_always_is_recorded_for_the_asking_agent_only() {
    let t = start("always");
    let dir = t.home.join("approvals");
    let learned = Home(t.home.clone()).learned();
    write_pending_for(&dir, "ask-1", "agent-a", "srv", "write_file", "asks").unwrap();
    assert_eq!(pending(&dir)[0].client, "agent-a");
    let (code, r) = post(&t, "/api/approvals/ask-1/approve?always=1", "");
    assert_eq!(code, 200, "{r}");
    assert_eq!(r["remembered"], true, "{r}");
    assert_eq!(
        load(&learned),
        vec![(
            learned_key("agent-a", "srv", "write_file"),
            "allow".to_owned()
        )]
    );
    // agent B's "always deny" is its own and leaves A's choice alone
    write_pending_for(&dir, "ask-2", "agent-b", "srv", "write_file", "asks").unwrap();
    let (code, r) = post(&t, "/api/approvals/ask-2/deny", r#"{"always":true}"#);
    assert_eq!(code, 200, "{r}");
    let mut got = load(&learned);
    got.sort();
    assert_eq!(
        got,
        vec![
            (
                learned_key("agent-a", "srv", "write_file"),
                "allow".to_owned()
            ),
            (
                learned_key("agent-b", "srv", "write_file"),
                "deny".to_owned()
            ),
        ]
    );
    assert!(
        got.iter().all(|(k, _)| !k.starts_with("*|")),
        "nothing for every agent: {got:?}"
    );
}

#[test]
fn record_for_refuses_no_agent_or_every_agent() {
    let d = tmpdir("refuse");
    let f = d.join("learned.json");
    for client in ["", "*"] {
        assert!(
            record_for(&f, client, "srv", "t", "allow").is_err(),
            "{client:?}"
        );
        assert!(
            record_for(&f, client, "srv", "t", "deny").is_err(),
            "{client:?}"
        );
    }
    assert!(!f.exists());
    record_for(&f, "a|b", "srv", "t", "allow").unwrap();
    assert_eq!(
        load(&f),
        vec![(learned_key("a|b", "srv", "t"), "allow".to_owned())]
    );
}

#[test]
fn resolve_for_reports_the_client_and_remember_uses_it() {
    let d = tmpdir("resolve");
    let dir = d.join("approvals");
    let f = d.join("learned.json");
    write_pending_for(&dir, "ask-1", "agent-a", "srv", "rm", "r").unwrap();
    let r = resolve_for(&dir, "ask-1", true).unwrap();
    assert_eq!(
        (r.client.as_str(), r.server.as_str(), r.tool.as_str()),
        ("agent-a", "srv", "rm")
    );
    assert!(resolve_for(&dir, "ask-1", true).is_none(), "resolved once");
    remember(&f, &r, "allow").unwrap();
    assert_eq!(
        load(&f),
        vec![(learned_key("agent-a", "srv", "rm"), "allow".to_owned())]
    );
    // a record without a client (written by an older gateway) is listed with an empty client
    dos_ui::approvals::write_pending(&dir, "ask-2", "srv", "rm", "r").unwrap();
    assert_eq!(pending(&dir)[0].client, "");
}
