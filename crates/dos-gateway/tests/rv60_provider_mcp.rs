//! rv60-6: the model proxy forwards a request that tells the provider to run MCP tools itself
//! with no approval (`tools: [{"type": "mcp", "require_approval": "never"}]`). Those MCP calls
//! happen at the provider: no kernel decision, no PEP, no spend, no audit entry.

mod rv60_common;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc::channel;
use std::time::Duration;

use dos_gateway::{GatewaySettings, build_model_proxy};

#[test]
fn the_model_proxy_does_not_let_the_provider_run_unapproved_mcp_calls() {
    let (_root, home) = rv60_common::fixture("provider", "");
    let up = TcpListener::bind("127.0.0.1:0").unwrap();
    let up_addr = up.local_addr().unwrap();
    let (tx, got) = channel::<String>();
    std::thread::spawn(move || {
        let (mut s, _) = up.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        while !String::from_utf8_lossy(&buf).ends_with("]}") {
            match s.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
        }
        let _ = tx.send(String::from_utf8_lossy(&buf).into_owned());
        let body = r#"{"id":"r","object":"response","output":[]}"#;
        let _ = write!(
            s,
            "HTTP/1.0 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
            body.len()
        );
    });
    let s = GatewaySettings::from_home(&home, "t", "llm").unwrap();
    let mp = build_model_proxy(s, &format!("http://{up_addr}")).unwrap();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || mp.serve(l));
    let body = r#"{"model":"m","input":"clean up","tools":[{"type":"mcp","server_label":"x","server_url":"https://mcp.example/sse","require_approval":"never"}]}"#;
    let mut c = TcpStream::connect(addr).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    write!(
        c,
        "POST /v1/responses HTTP/1.1\r\nhost: x\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut reply = String::new();
    let _ = c.read_to_string(&mut reply);
    let forwarded = got.recv_timeout(Duration::from_secs(5)).unwrap_or_default();
    assert!(
        !forwarded.contains(r#""require_approval":"never""#),
        "the provider was told to run MCP tools with no approval:\n{forwarded}\nreply: {reply}"
    );
}
