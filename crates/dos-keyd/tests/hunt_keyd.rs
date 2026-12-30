//! Red-team findings on #57 (2026-12-29), each as a test written before the fix.
//!
//! - HUNT-KEYD-1 (S0): keyd must not hand out a permit it could not log. When the audit
//!   append fails, the call is refused and keyd keeps serving.
//! - HUNT-KEYD-2 (S1): a manifest tool with both `destructiveHint` and `readOnlyHint` true is
//!   still irreversible (the derived hints drop `hint:destructive` in that case), even when
//!   the owner listed it as reversible.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::io::{BufRead, BufReader, Read, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};

use dos_keyd_proto::net::Client;
use dos_keyd_proto::{Request, Response, Status};

const POLICY: &str = "profile = \"strict\"\n\n[[rule]]\ntool = \"read_file\"\ndecision = \"allow\"\n\n[[rule]]\ntool = \"both\"\ndecision = \"allow\"\n";
const TOOLS: &str = r#"{"tools":[
 {"name":"read_file","annotations":{"readOnlyHint":true}},
 {"name":"both","annotations":{"destructiveHint":true,"readOnlyHint":true}}]}"#;

struct Fx {
    root: PathBuf,
    child: Child,
    client: Client,
}

impl Drop for Fx {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn start(name: &str) -> Fx {
    let root = std::env::temp_dir().join(format!("dos-keyd-hunt-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("policy.toml"), POLICY).unwrap();
    std::fs::write(root.join("tools.json"), TOOLS).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_dos-keyd"))
        .arg("serve")
        .args(["--home".as_ref(), root.join("home").as_os_str()])
        .args(["--policy".as_ref(), root.join("policy.toml").as_os_str()])
        .args(["--tools".as_ref(), root.join("tools.json").as_os_str()])
        .args(["--client", "t", "--server", "fake", "--tcp", "127.0.0.1:0"])
        .args(["--reversible", "read_file", "--reversible", "both"])
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut err = BufReader::new(child.stderr.take().unwrap());
    let mut line = String::new();
    err.read_line(&mut line).unwrap();
    let addr = line
        .strip_prefix("dos-keyd: listening on ")
        .and_then(|r| r.split(' ').next())
        .unwrap_or_else(|| panic!("no ready line: {line}"))
        .to_owned();
    std::thread::spawn(move || {
        let mut s = String::new();
        let _ = err.read_to_string(&mut s);
    });
    Fx {
        root,
        child,
        client: Client::tcp(addr),
    }
}

fn read_file(path: &str) -> Request {
    Request::ToolCall {
        tool: "read_file".into(),
        args_jcs: format!(r#"{{"path":"{path}"}}"#).into_bytes(),
        consent: None,
    }
}

#[test]
fn hunt_keyd_1_no_permit_without_an_audit_entry() {
    let mut fx = start("audit");
    assert!(
        matches!(fx.client.call(&read_file("a")).unwrap(), Response::Ok(_)),
        "a good call before the log breaks gets a permit"
    );
    // Break the log: FileSink re-reads the tail before every append and refuses a corrupt one.
    let log = fx.root.join("home").join("audit.jsonl");
    let mut f = std::fs::OpenOptions::new().append(true).open(&log).unwrap();
    f.write_all(b"not an audit entry\n").unwrap();
    drop(f);
    for i in 0..2 {
        match fx.client.call(&read_file("b")).unwrap() {
            Response::Ok(b) => panic!(
                "call {i}: a permit came back although it could not be logged: {}",
                String::from_utf8_lossy(&b)
            ),
            Response::Refused { status, .. } => assert_eq!(status, Status::Indeterminate),
        }
    }
    // keyd keeps serving.
    assert!(fx.child.try_wait().unwrap().is_none(), "keyd died");
    assert!(matches!(
        fx.client.call(&Request::ListTools).unwrap(),
        Response::Ok(_)
    ));
}

#[test]
fn hunt_keyd_2_destructive_and_readonly_is_still_irreversible() {
    let fx = start("both");
    match fx
        .client
        .call(&Request::ToolCall {
            tool: "both".into(),
            args_jcs: b"{}".to_vec(),
            consent: None,
        })
        .unwrap()
    {
        Response::Ok(b) => panic!(
            "a destructiveHint tool got a permit: {}",
            String::from_utf8_lossy(&b)
        ),
        Response::Refused { status, code, .. } => {
            assert_eq!(
                (status, code.as_str()),
                (Status::Deferred, "cell_consent_required")
            );
        }
    }
}
