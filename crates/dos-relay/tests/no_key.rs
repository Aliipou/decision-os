//! The untrusted relay holds no key: it does not link the key-holding crates, its binary
//! carries none of their code, and (on Linux) after a full round trip its memory and
//! environment contain neither keyd's seeds nor the upstream's credential.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use serde_json::{Value, json};

/// Crates whose code may hold or use a secret. The relay must link none of them.
const FORBIDDEN: [&str; 7] = [
    "dos-kernel",
    "dos-pep",
    "dos-store",
    "dos-audit",
    "dos-authority",
    "dos-decision",
    "rusqlite",
];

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
        .args(["build", "-p", pkg, "--bin", name, "--offline"])
        .status()
        .unwrap();
    assert!(st.success(), "cannot build {name}");
    find().unwrap()
}

#[test]
fn relay_dependency_tree_has_no_key_crates() {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let out = Command::new(&cargo)
        .args([
            "tree",
            "-p",
            "dos-relay",
            "-e",
            "normal",
            "--prefix",
            "none",
            "--offline",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let tree = String::from_utf8_lossy(&out.stdout);
    let names: Vec<&str> = tree.lines().filter_map(|l| l.split(' ').next()).collect();
    for f in FORBIDDEN {
        assert!(!names.contains(&f), "dos-relay links {f}:\n{tree}");
    }
    // Positive control: keyd does link the minter, so the check can see it.
    let out = Command::new(&cargo)
        .args([
            "tree",
            "-p",
            "dos-keyd",
            "-e",
            "normal",
            "--prefix",
            "none",
            "--offline",
        ])
        .output()
        .unwrap();
    let tree = String::from_utf8_lossy(&out.stdout);
    assert!(tree.lines().any(|l| l.starts_with("dos-kernel ")), "{tree}");
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn relay_binary_carries_no_key_crate_code() {
    let relay = std::fs::read(env!("CARGO_BIN_EXE_dos-relay")).unwrap();
    let keyd = std::fs::read(bin("dos-keyd", "dos-keyd")).unwrap();
    let marks: Vec<String> = FORBIDDEN
        .iter()
        .flat_map(|c| [c.to_string(), c.replace('-', "_")])
        .collect();
    for m in &marks {
        assert!(
            !contains(&relay, m.as_bytes()),
            "the relay binary contains {m}"
        );
    }
    // Positive control: the same scan finds the kernel in keyd's binary.
    assert!(
        contains(&keyd, b"dos_kernel") || contains(&keyd, b"dos-kernel"),
        "scan cannot see crate names in a binary; the check above would be vacuous"
    );
}

const POLICY: &str = "profile = \"strict\"\n\n[[rule]]\ntool = \"read_file\"\ndecision = \"allow\"\n\n[[rule]]\ntool = \"write_file\"\ndecision = \"deny\"\n";

struct Kill(Child, PathBuf);
impl Drop for Kill {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
        if !self.1.as_os_str().is_empty() {
            let _ = std::fs::remove_dir_all(&self.1);
        }
    }
}

fn start_keyd(root: &Path, token: &str) -> (Kill, String) {
    std::fs::write(root.join("policy.toml"), POLICY).unwrap();
    let mut child = Command::new(bin("dos-keyd", "dos-keyd"))
        .arg("serve")
        .args(["--home".as_ref(), root.join("home").as_os_str()])
        .args(["--policy".as_ref(), root.join("policy.toml").as_os_str()])
        .args([
            "--client",
            "t",
            "--server",
            "fake",
            "--tcp",
            "127.0.0.1:0",
            "--",
        ])
        .arg(bin("dos-exec", "dos-exec-fake-mcp"))
        .arg(root.join("server.log"))
        .env("UPSTREAM_API_TOKEN", token)
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut err = BufReader::new(child.stderr.take().unwrap());
    let mut line = String::new();
    err.read_line(&mut line).unwrap();
    std::thread::spawn(move || {
        let mut s = String::new();
        let _ = err.read_to_string(&mut s);
    });
    let addr = line
        .strip_prefix("dos-keyd: listening on ")
        .and_then(|r| r.split(' ').next())
        .unwrap_or_else(|| panic!("no ready line: {line}"))
        .to_owned();
    (Kill(child, root.to_path_buf()), addr)
}

#[test]
fn end_to_end_through_keyd_and_the_relay_holds_no_secret() {
    let root = std::env::temp_dir().join(format!("dos-relay-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let token = format!("tok-{}-{}", std::process::id(), "c0ffee5ecret");
    let (_keyd, addr) = start_keyd(&root, &token);
    let mut relay = Command::new(env!("CARGO_BIN_EXE_dos-relay"))
        .args(["--tcp", &addr])
        .env_remove("UPSTREAM_API_TOKEN")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = relay.stdin.take().unwrap();
    let mut output = BufReader::new(relay.stdout.take().unwrap());
    let mut rpc = |msg: Value| -> Value {
        writeln!(input, "{msg}").unwrap();
        input.flush().unwrap();
        let mut line = String::new();
        output.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap()
    };
    let init = rpc(
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}),
    );
    assert_eq!(init["result"]["serverInfo"]["name"], "decision-os-relay");
    let list = rpc(json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}));
    let names: Vec<&str> = list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(names.contains(&"read_file"), "{list}");
    let ok = rpc(json!({"jsonrpc":"2.0","id":3,"method":"tools/call",
        "params":{"name":"read_file","arguments":{"path":"notes.txt"}}}));
    assert!(
        ok["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("notes.txt"),
        "{ok}"
    );
    let no = rpc(json!({"jsonrpc":"2.0","id":4,"method":"tools/call",
        "params":{"name":"write_file","arguments":{"path":"x"}}}));
    assert_eq!(no["error"]["code"], -32001, "{no}");
    assert!(
        no["error"]["message"]
            .as_str()
            .unwrap()
            .contains("not_permitting"),
        "{no}"
    );
    let log = std::fs::read_to_string(root.join("server.log")).unwrap();
    assert!(
        log.contains("notes.txt") && !log.contains("write_file"),
        "{log}"
    );

    let seed_hex = std::fs::read_to_string(root.join("home").join("kernel.key")).unwrap();
    let audit_hex = std::fs::read_to_string(root.join("home").join("audit.key")).unwrap();
    assert_eq!(seed_hex.trim().len(), 64);
    scan_relay(relay.id(), &[seed_hex.trim(), audit_hex.trim()], &token);
    drop(input);
    let _ = relay.kill();
    let _ = relay.wait();
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// Linux: read the relay's whole readable address space and its environment. The test
/// process is the relay's parent, so Yama ptrace scope 1 allows it.
#[cfg(target_os = "linux")]
fn scan_relay(pid: u32, seeds_hex: &[&str], token: &str) {
    use std::io::{Seek, SeekFrom};
    let env = std::fs::read(format!("/proc/{pid}/environ")).unwrap();
    assert!(
        !contains(&env, token.as_bytes()),
        "upstream token in the relay environment"
    );
    let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).unwrap();
    let mut mem = std::fs::File::open(format!("/proc/{pid}/mem")).unwrap();
    let mut needles: Vec<Vec<u8>> = vec![token.as_bytes().to_vec()];
    for h in seeds_hex {
        needles.push(h.as_bytes().to_vec());
        needles.push(unhex(h));
    }
    let mut scanned = 0usize;
    for line in maps.lines() {
        let mut f = line.split_whitespace();
        let (Some(range), Some(perms)) = (f.next(), f.next()) else {
            continue;
        };
        if !perms.starts_with('r') || line.ends_with("[vvar]") || line.ends_with("[vsyscall]") {
            continue;
        }
        let (a, b) = range.split_once('-').unwrap();
        let (a, b) = (
            u64::from_str_radix(a, 16).unwrap(),
            u64::from_str_radix(b, 16).unwrap(),
        );
        let mut buf = vec![0u8; (b - a) as usize];
        if mem.seek(SeekFrom::Start(a)).is_err() || mem.read_exact(&mut buf).is_err() {
            continue;
        }
        scanned += buf.len();
        for n in &needles {
            assert!(
                !contains(&buf, n),
                "secret found in relay memory at region {range}"
            );
        }
    }
    assert!(
        scanned > 1 << 20,
        "scanned only {scanned} bytes; the scan did not work"
    );
}

#[cfg(not(target_os = "linux"))]
fn scan_relay(_pid: u32, _seeds_hex: &[&str], _token: &str) {
    let _ = unhex;
    eprintln!("note: process memory scan runs on Linux only; skipped on this platform");
}
