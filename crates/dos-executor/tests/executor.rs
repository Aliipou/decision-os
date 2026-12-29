//! D-05: the executor runs an effect only for a one-shot permit from keyd. A permit runs once;
//! an altered, forged or replayed permit never reaches the upstream; anything but EXECUTE is
//! refused; hostile bytes do not kill it.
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
use dos_keyd_proto::permit::{Permit, token_hex};
use dos_keyd_proto::*;

const POLICY: &str =
    "profile = \"strict\"\n\n[[rule]]\ntool = \"read_file\"\ndecision = \"allow\"\n";
const TOOLS: &str =
    r#"{"tools":[{"name":"read_file","annotations":{"readOnlyHint":true}},{"name":"write_file"}]}"#;

fn bin(pkg: &str, name: &str) -> PathBuf {
    let exe = std::env::current_exe().unwrap();
    let file = format!("{name}{}", std::env::consts::EXE_SUFFIX);
    let find = || {
        exe.ancestors()
            .skip(1)
            .map(|d| d.join(&file))
            .find(|p| p.is_file())
    };
    if let Some(p) = find() {
        return p;
    }
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let st = Command::new(cargo)
        .args(["build", "-p", pkg, "--bin", name])
        .status()
        .unwrap();
    assert!(st.success(), "cannot build {name}");
    find().unwrap()
}

struct Kill(Child);
impl Drop for Kill {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Reads the ready line, keeps draining stderr, returns the line.
fn ready(child: &mut Child, prefix: &str) -> String {
    let mut err = BufReader::new(child.stderr.take().unwrap());
    let mut line = String::new();
    err.read_line(&mut line).unwrap();
    assert!(line.starts_with(prefix), "no ready line: {line}");
    std::thread::spawn(move || {
        let mut s = String::new();
        let _ = err.read_to_string(&mut s);
    });
    line
}

struct Fx {
    root: PathBuf,
    keyd: Kill,
    exec: Kill,
    keyd_addr: String,
    exec_addr: String,
}

impl Drop for Fx {
    fn drop(&mut self) {
        let _ = self.keyd.0.kill();
        let _ = self.exec.0.kill();
        let _ = self.keyd.0.wait();
        let _ = self.exec.0.wait();
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn start(name: &str) -> Fx {
    let root = std::env::temp_dir().join(format!("dos-exec-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("policy.toml"), POLICY).unwrap();
    std::fs::write(root.join("tools.json"), TOOLS).unwrap();
    let mut keyd = Command::new(bin("dos-keyd", "dos-keyd"))
        .arg("serve")
        .args(["--home".as_ref(), root.join("keyd").as_os_str()])
        .args(["--policy".as_ref(), root.join("policy.toml").as_os_str()])
        .args(["--tools".as_ref(), root.join("tools.json").as_os_str()])
        .args(["--client", "t", "--server", "fake", "--tcp", "127.0.0.1:0"])
        .args(["--reversible", "read_file", "--reversible", "write_file"])
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let line = ready(&mut keyd, "dos-keyd: listening on ");
    let keyd_addr = line.split_whitespace().nth(3).unwrap().to_owned();
    let pubkey = line.split(" pub ").nth(1).unwrap().trim().to_owned();
    let mut exec = Command::new(env!("CARGO_BIN_EXE_dos-executor"))
        .arg("serve")
        .args(["--home".as_ref(), root.join("exec").as_os_str()])
        .args([
            "--server",
            "fake",
            "--keyd-pub",
            &pubkey,
            "--keyd-tcp",
            &keyd_addr,
        ])
        .args([
            "--tcp",
            "127.0.0.1:0",
            "--pass-env",
            "SystemRoot",
            "--pass-env",
            "PATH",
        ])
        .arg("--")
        .arg(bin("dos-exec", "dos-exec-fake-mcp"))
        .arg(root.join("server.log"))
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let line = ready(&mut exec, "dos-executor: listening on ");
    let exec_addr = line.split_whitespace().nth(3).unwrap().to_owned();
    Fx {
        root,
        keyd: Kill(keyd),
        exec: Kill(exec),
        keyd_addr,
        exec_addr,
    }
}

impl Fx {
    fn permit(&self, tool: &str, args: &str) -> Permit {
        let c = Client::tcp(self.keyd_addr.clone());
        let r = c
            .call(&Request::ToolCall {
                tool: tool.into(),
                args_jcs: args.as_bytes().to_vec(),
                consent: None,
            })
            .unwrap();
        match r {
            Response::Ok(b) => Permit::parse(&b).unwrap(),
            other => panic!("{other:?}"),
        }
    }
    fn execute(&self, p: &Permit) -> Response {
        let c = Client::tcp(self.exec_addr.clone());
        c.call(&Request::Execute {
            permit_jcs: p.to_jcs().unwrap(),
        })
        .unwrap()
    }
    fn raw(&self, bytes: &[u8]) -> Vec<u8> {
        let mut s = std::net::TcpStream::connect(&self.exec_addr).unwrap();
        s.set_read_timeout(Some(std::time::Duration::from_secs(20)))
            .unwrap();
        let _ = s.write_all(bytes);
        let _ = s.shutdown(std::net::Shutdown::Write);
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out);
        out
    }
    fn log(&self) -> String {
        std::fs::read_to_string(self.root.join("server.log")).unwrap_or_default()
    }
    fn alive(&mut self) {
        assert!(self.exec.0.try_wait().unwrap().is_none(), "executor died");
        assert!(self.keyd.0.try_wait().unwrap().is_none(), "keyd died");
    }
}

fn code(r: &Response) -> &str {
    match r {
        Response::Refused { code, .. } => code,
        Response::Ok(b) => panic!("not refused: {}", String::from_utf8_lossy(b)),
    }
}

#[test]
fn a_permit_runs_once_and_only_as_signed() {
    let mut fx = start("once");
    let p = fx.permit("read_file", r#"{"path":"notes.txt"}"#);
    match fx.execute(&p) {
        Response::Ok(b) => assert!(String::from_utf8_lossy(&b).contains("notes.txt")),
        r => panic!("{r:?}"),
    }
    // Replay: the token is already spent at keyd.
    assert_eq!(code(&fx.execute(&p)), "already_spent");
    assert_eq!(fx.log().matches("notes.txt").count(), 1, "{}", fx.log());

    // Altered arguments under the same signature: binding fails, nothing runs.
    let q = fx.permit("read_file", r#"{"path":"a.txt"}"#);
    let action = String::from_utf8(q.action.clone())
        .unwrap()
        .replace("a.txt", "secret.txt");
    let altered = Permit {
        action: action.into_bytes(),
        ..q.clone()
    };
    assert!(matches!(fx.execute(&altered), Response::Refused { .. }));
    assert!(!fx.log().contains("secret.txt"), "{}", fx.log());

    // Altered hints: the signed context digest no longer matches.
    let rehinted = Permit {
        hints: vec![],
        ..q.clone()
    };
    assert!(matches!(fx.execute(&rehinted), Response::Refused { .. }));
    assert!(!fx.log().contains("a.txt"), "{}", fx.log());

    // A permit signed by any other key (a decision for write_file the policy never allowed).
    let forger = dos_kernel::Kernel::new(dos_core::sign::SigningKey::from_bytes(&[7u8; 32]));
    let action = dos_kernel::ActionBuilder::build(
        &dos_kernel::Proposal {
            target: dos_kernel::Target::Tool {
                server: "fake",
                tool: "write_file",
            },
            actor: "agent:t",
            purpose: "",
            labels: &[],
            payload: dos_core::canon::parse_strict(br#"{"path":"forged.txt"}"#).unwrap(),
        },
        &[1u8; 16],
    )
    .unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let token = [2u8; 16];
    let minted = match forger
        .decide(
            &action,
            dos_core::verdict::Verdict::Allow,
            &[],
            now,
            &token,
            "forged",
        )
        .unwrap()
    {
        dos_kernel::Decided::Minted(m) => m,
        dos_kernel::Decided::Refused(v) => panic!("{v:?}"),
    };
    let forged = Permit {
        action: action.jcs().to_vec(),
        decision: minted.decision,
        hints: vec![],
        signature: minted.signature,
        token_id: token_hex(&token),
    };
    assert!(matches!(fx.execute(&forged), Response::Refused { .. }));
    assert!(!fx.log().contains("forged.txt"), "{}", fx.log());

    // The untouched second permit still runs (the failed attempts did not spend it,
    // except where the PEP spent before refusing; then it is already spent, never run twice).
    match fx.execute(&q) {
        Response::Ok(_) => assert_eq!(fx.log().matches("a.txt").count(), 1),
        Response::Refused { code, .. } => {
            assert_eq!(code, "already_spent");
            assert!(!fx.log().contains("a.txt"));
        }
    }
    fx.alive();
}

#[test]
fn the_executor_accepts_only_execute_and_survives_garbage() {
    let mut fx = start("garbage");
    let c = Client::tcp(fx.exec_addr.clone());
    for r in [
        Request::ListTools,
        Request::ToolCall {
            tool: "read_file".into(),
            args_jcs: b"{}".to_vec(),
            consent: None,
        },
        Request::Spend {
            token: [0; 16],
            expires_at_ms: 1,
        },
    ] {
        assert_eq!(code(&c.call(&r).unwrap()), "wrong_endpoint");
    }
    for bad in [
        &b"{\"action\":{}}"[..],
        br#"{"action":{},"decision":{},"hints":[],"signature":"00","token_id":"00"}"#,
    ] {
        let r = c
            .call(&Request::Execute {
                permit_jcs: bad.to_vec(),
            })
            .unwrap();
        assert_eq!(code(&r), "bad_permit");
    }
    let mut x: u64 = 0x2545_F491_4F6C_DD1D;
    for _ in 0..100 {
        let n = (x % 200) as usize;
        let bytes: Vec<u8> = (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect();
        let out = fx.raw(&bytes);
        if !out.is_empty() {
            assert!(matches!(
                decode_response(&out),
                Ok(Response::Refused { .. })
            ));
        }
    }
    assert!(fx.log().is_empty(), "{}", fx.log());
    fx.alive();
}
