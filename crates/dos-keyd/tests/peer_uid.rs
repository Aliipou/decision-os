//! E-KEYD-1 / D-44: on the unix socket keyd answers TOOL_CALL and LIST_TOOLS only for the
//! relay's uid and SPEND only for the executor's uid (`SO_PEERCRED`). A wrong-uid peer is
//! refused. The test process has one uid, so "wrong uid" is made by configuring keyd with
//! another uid for the role under test. Also: keyd refuses to start on a unix socket without
//! the uids, and with uids on TCP (they could not be checked there).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const POLICY: &str =
    "profile = \"strict\"\n\n[[rule]]\ntool = \"read_file\"\ndecision = \"allow\"\n";
const TOOLS: &str = r#"{"tools":[{"name":"read_file","annotations":{"readOnlyHint":true}}]}"#;

fn root(name: &str) -> PathBuf {
    let r = std::env::temp_dir().join(format!("dos-keyd-peer-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&r);
    std::fs::create_dir_all(&r).unwrap();
    std::fs::write(r.join("policy.toml"), POLICY).unwrap();
    std::fs::write(r.join("tools.json"), TOOLS).unwrap();
    r
}

fn keyd(root: &Path) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_dos-keyd"));
    c.arg("serve")
        .args(["--home".as_ref(), root.join("home").as_os_str()])
        .args(["--policy".as_ref(), root.join("policy.toml").as_os_str()])
        .args(["--tools".as_ref(), root.join("tools.json").as_os_str()])
        .args([
            "--client",
            "t",
            "--server",
            "fake",
            "--reversible",
            "read_file",
        ])
        .stdin(Stdio::null());
    c
}

#[test]
fn keyd_refuses_to_start_without_a_checkable_peer_rule() {
    let r = root("start");
    // TCP with uids: refused (the uid cannot be known on TCP).
    let out = keyd(&r)
        .args([
            "--tcp",
            "127.0.0.1:0",
            "--relay-uid",
            "1",
            "--executor-uid",
            "2",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("use --unix"));
    #[cfg(unix)]
    {
        // A unix socket without both uids: refused.
        let out = keyd(&r)
            .args(["--unix".as_ref(), r.join("k.sock").as_os_str()])
            .args(["--relay-uid", "1"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{out:?}");
        assert!(String::from_utf8_lossy(&out.stderr).contains("--executor-uid"));
    }
    let _ = std::fs::remove_dir_all(&r);
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use dos_keyd_proto::net::Client;
    use dos_keyd_proto::permit::Permit;
    use dos_keyd_proto::{Request, Response, Status};
    use std::io::{BufRead, BufReader, Read};
    use std::os::unix::fs::MetadataExt as _;

    struct Kill(std::process::Child, PathBuf);
    impl Drop for Kill {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
            let _ = std::fs::remove_dir_all(&self.1);
        }
    }

    fn my_uid(r: &Path) -> u32 {
        std::fs::metadata(r.join("policy.toml")).unwrap().uid()
    }

    /// Starts keyd on a unix socket with the given uids; returns it and a client.
    fn start(
        name: &str,
        relay: impl Fn(u32) -> u32,
        executor: impl Fn(u32) -> u32,
    ) -> (Kill, Client) {
        let r = root(name);
        let me = my_uid(&r);
        let sock = r.join("keyd.sock");
        let mut child = keyd(&r)
            .args(["--unix".as_ref(), sock.as_os_str()])
            .args(["--relay-uid", &relay(me).to_string()])
            .args(["--executor-uid", &executor(me).to_string()])
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut err = BufReader::new(child.stderr.take().unwrap());
        let mut line = String::new();
        err.read_line(&mut line).unwrap();
        assert!(line.starts_with("dos-keyd: listening on "), "{line}");
        std::thread::spawn(move || {
            let mut s = String::new();
            let _ = err.read_to_string(&mut s);
        });
        let client = Client::from_flag("unix", sock.to_str().unwrap()).unwrap();
        (Kill(child, r), client)
    }

    fn call() -> Request {
        Request::ToolCall {
            tool: "read_file".into(),
            args_jcs: br#"{"path":"a"}"#.to_vec(),
            consent: None,
        }
    }

    fn refused_code(r: Response) -> (Status, String) {
        match r {
            Response::Refused { status, code, .. } => (status, code),
            Response::Ok(b) => panic!("not refused: {}", String::from_utf8_lossy(&b)),
        }
    }

    const SPEND: Request = Request::Spend {
        token: [3; 16],
        expires_at_ms: 4_000_000_000_000,
    };

    #[test]
    fn a_peer_that_is_not_the_relay_gets_no_permit() {
        // keyd believes the relay is another uid; the test process is the executor's uid.
        let (_k, c) = start("not-relay", |me| me.wrapping_add(1), |me| me);
        for r in [call(), Request::ListTools] {
            assert_eq!(
                refused_code(c.call(&r).unwrap()),
                (Status::Denied, "peer_not_allowed".to_owned())
            );
        }
        // The executor's uid may spend.
        match c.call(&SPEND).unwrap() {
            Response::Ok(b) => assert!(String::from_utf8_lossy(&b).contains("\"first\"")),
            r => panic!("{r:?}"),
        }
    }

    #[test]
    fn a_peer_that_is_not_the_executor_cannot_spend() {
        let (_k, c) = start("not-exec", |me| me, |me| me.wrapping_add(1));
        // The relay's uid gets a permit...
        let permit = match c.call(&call()).unwrap() {
            Response::Ok(b) => Permit::parse(&b).unwrap(),
            r => panic!("{r:?}"),
        };
        // ...but cannot burn it (or any token) at keyd.
        let spend = Request::Spend {
            token: permit.token_bytes().unwrap(),
            expires_at_ms: 4_000_000_000_000,
        };
        assert_eq!(
            refused_code(c.call(&spend).unwrap()),
            (Status::Denied, "peer_not_allowed".to_owned())
        );
        assert_eq!(
            refused_code(c.call(&SPEND).unwrap()),
            (Status::Denied, "peer_not_allowed".to_owned())
        );
    }
}
