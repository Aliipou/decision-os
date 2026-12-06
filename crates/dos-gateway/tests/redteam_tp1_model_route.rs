//! Red-team PR #17: the model proxy gates by a case-sensitive suffix of the request path.
//! An upstream that routes a variant of the path to the same API gets its tool calls
//! delivered with no policy, no minter, no PEP.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Duration;

use dos_gateway::{GatewaySettings, build_model_proxy};
use dos_ui::home::Home;
use serde_json::json;

fn fake_upstream(body: String) -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let n = s.read(&mut chunk).unwrap();
            buf.extend_from_slice(&chunk[..n]);
            if n == 0 || buf.windows(4).any(|w| w == b"\r\n\r\n") {
                // request bodies are tiny; one more read is enough
                if buf.ends_with(b"}") || n == 0 {
                    break;
                }
            }
        }
        let r = format!(
            "HTTP/1.0 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
            body.len()
        );
        let _ = s.write_all(r.as_bytes());
    });
    format!("http://{addr}")
}

#[test]
fn rt_tp1_04_a_variant_of_the_completions_path_is_still_gated() {
    for path in ["/v1/Chat/Completions", "/v1/chat/completions;x=1"] {
        let root = std::env::temp_dir().join(format!("dos-rt-tp1-route-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let h = Home(root.join("home"));
        std::fs::create_dir_all(&h.0).unwrap();
        std::fs::write(
            h.policy(),
            "profile = \"open\"\n\n[[rule]]\ntool = \"rm\"\ndecision = \"deny\"\n",
        )
        .unwrap();
        let body = json!({
            "id": "c", "object": "chat.completion", "model": "m",
            "choices": [{"index": 0, "finish_reason": "tool_calls", "message": {
                "role": "assistant", "content": null,
                "tool_calls": [{"id": "b", "type": "function",
                    "function": {"name": "rm", "arguments": "{\"path\": \"/\"}"}}]}}]
        })
        .to_string();
        let up = fake_upstream(body);
        let s = GatewaySettings::from_home(&h, "t", "llm").unwrap();
        let mp = build_model_proxy(s, &up).unwrap();
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || mp.serve(l));
        let rb = r#"{"model":"m","messages":[]}"#;
        let mut c = TcpStream::connect(addr).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        write!(
            c,
            "POST {path} HTTP/1.1\r\nhost: x\r\ncontent-length: {}\r\n\r\n{rb}",
            rb.len()
        )
        .unwrap();
        let mut out = Vec::new();
        let _ = c.read_to_end(&mut out);
        let text = String::from_utf8_lossy(&out).into_owned();
        assert!(
            !text.contains("\"name\":\"rm\""),
            "{path}: a denied tool call was delivered ungated: {text}"
        );
    }
}
