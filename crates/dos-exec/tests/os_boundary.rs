//! The proxy starts the governed server inside the OS boundary: an allowed call whose
//! effect is a write under a protected root has no effect; without the boundary the
//! same call writes. Design: `design/os-boundary.md`.
#![cfg(windows)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use dos_exec::{Boundary, CallRequest, DecisionEngine, EngineError, Proxy, StaticVerdict, Verdict};
use std::io::{Cursor, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

const FAKE: &str = env!("CARGO_BIN_EXE_dos-exec-fake-mcp");

struct AllowAll;

impl DecisionEngine for AllowAll {
    fn decide(&self, _: &CallRequest, _: Option<&str>) -> Result<Verdict, EngineError> {
        Ok(Verdict::Allow {
            reason: "test".into(),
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

#[derive(Clone, Default)]
struct Out(Arc<Mutex<Vec<u8>>>);
impl Write for Out {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Runs one allowed `tools/call`; the fake server logs it to `home/server.log`.
fn run(boundary: bool, name: &str) -> (String, String) {
    let d = std::env::temp_dir().join(format!("dos-exec-osb-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    let home: PathBuf = d.join("home");
    std::fs::create_dir_all(&home).unwrap();
    let log = home.join("server.log");
    let mut proxy = Proxy::new(Arc::new(AllowAll), "fake");
    if boundary {
        proxy = proxy
            .with_boundary(Boundary {
                protected: vec![home.clone()],
                writable: vec![d.join("work")],
                run_as: None,
            })
            .unwrap();
    }
    let input = concat!(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"write_file","arguments":{"path":"x"}}}"#,
        "\n"
    );
    let out = Out::default();
    let argv = vec![FAKE.to_owned(), log.to_string_lossy().into_owned()];
    let code = proxy.run(&argv, Cursor::new(input.as_bytes().to_vec()), out.clone());
    assert_eq!(code, 0);
    let client = String::from_utf8(out.0.lock().unwrap().clone()).unwrap();
    (client, std::fs::read_to_string(&log).unwrap_or_default())
}

#[test]
fn server_inside_the_boundary_cannot_write_the_protected_home() {
    let (client, served) = run(true, "on");
    assert!(
        client.contains(r#""id":2"#),
        "the call was answered: {client}"
    );
    assert_eq!(
        served, "",
        "the restricted server wrote under the protected home"
    );
}

#[test]
fn without_the_boundary_the_same_call_writes() {
    let (_, served) = run(false, "off");
    assert!(served.contains("write_file"), "control: {served:?}");
}
