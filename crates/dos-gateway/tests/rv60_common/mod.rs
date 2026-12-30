//! Shared by the rv60 probes (review of PR #60 at 171025b).
#![allow(dead_code)]

use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::Command;
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use dos_gateway::{GatewaySettings, build_proxy};
use dos_ui::home::Home;
use serde_json::Value;

pub fn fixture(name: &str, policy: &str) -> (PathBuf, Home) {
    let root = std::env::temp_dir().join(format!("dos-rv60-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let home = Home(root.join("home"));
    std::fs::create_dir_all(&home.0).unwrap();
    std::fs::write(home.policy(), policy).unwrap();
    (root, home)
}

pub fn fake_server() -> String {
    let exe = std::env::current_exe().unwrap();
    let name = format!("dos-exec-fake-mcp{}", std::env::consts::EXE_SUFFIX);
    let find = || {
        exe.ancestors()
            .skip(1)
            .map(|d| d.join(&name))
            .find(|p| p.is_file())
    };
    if find().is_none() {
        let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
        let st = Command::new(cargo)
            .args(["build", "-p", "dos-exec", "--bin", "dos-exec-fake-mcp"])
            .status()
            .unwrap();
        assert!(st.success());
    }
    find().unwrap().to_string_lossy().into_owned()
}

/// A running gateway (the public default builder) in front of `argv`.
pub struct Gate {
    w: Option<std::io::PipeWriter>,
    q: Receiver<Value>,
    seen: Vec<Value>,
    run: Option<std::thread::JoinHandle<i32>>,
}

impl Gate {
    pub fn start(home: &Home, server_name: &str, argv: Vec<String>) -> Gate {
        let s = GatewaySettings::from_home(home, "t", server_name).unwrap();
        let proxy = build_proxy(s).unwrap();
        let (in_r, in_w) = std::io::pipe().unwrap();
        let (out_r, out_w) = std::io::pipe().unwrap();
        let run = std::thread::spawn(move || proxy.run(&argv, in_r, out_w));
        let (tx, q) = channel();
        std::thread::spawn(move || {
            for l in BufReader::new(out_r).lines().map_while(Result::ok) {
                if let Ok(v) = serde_json::from_str::<Value>(&l) {
                    let _ = tx.send(v);
                }
            }
        });
        Gate {
            w: Some(in_w),
            q,
            seen: Vec::new(),
            run: Some(run),
        }
    }

    pub fn send(&mut self, line: &str) {
        let w = self.w.as_mut().unwrap();
        w.write_all(line.as_bytes()).unwrap();
        w.write_all(b"\n").unwrap();
        w.flush().unwrap();
    }

    /// The first reply with this id, if one arrives in `secs`.
    pub fn reply(&mut self, id: i64, secs: u64) -> Option<Value> {
        let end = Instant::now() + Duration::from_secs(secs);
        loop {
            if let Some(v) = self.seen.iter().find(|v| v["id"] == id) {
                return Some(v.clone());
            }
            let left = end.saturating_duration_since(Instant::now());
            self.seen.push(self.q.recv_timeout(left).ok()?);
        }
    }

    /// Closes the client side and returns every reply.
    pub fn finish(mut self) -> Vec<Value> {
        self.w.take();
        self.run.take().unwrap().join().unwrap();
        while let Ok(v) = self.q.recv_timeout(Duration::from_secs(2)) {
            self.seen.push(v);
        }
        self.seen
    }
}
