//! DOS-P01/A05 across OS processes (harness = false): N child processes run random
//! spend / purge / mark workloads against one File or Sqlite store; one child per round
//! is killed inside a committed spend (failpoint abort) and a replacement process
//! ("restart") continues. Each child logs invoke/return lines with wall-clock
//! nanoseconds; the parent merges the logs and checks the history (the killed call is
//! pending: it may or may not have taken effect).
//!
//! Scale: `DOS_LIN_PROC_ROUNDS` (default 4) rounds per backend.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use dos_lincheck::checker::{at_most_once, check, explain};
use dos_lincheck::history::{decode, encode_call, encode_ret, wall_nanos};
use dos_lincheck::workload::{Backend, Rng, Workload, next_op};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const ROLE: &str = "DOS_LIN_CHILD";

fn main() {
    let code = match std::env::var(ROLE) {
        Ok(_) => child(),
        Err(_) => parent(),
    };
    std::process::exit(code);
}

fn env(k: &str) -> String {
    std::env::var(k).unwrap_or_else(|_| panic!("missing {k}"))
}

fn child() -> i32 {
    let backend = match env("DOS_LIN_BACKEND").as_str() {
        "file" => Backend::File(PathBuf::from(env("DOS_LIN_PATH"))),
        _ => Backend::Sqlite(PathBuf::from(env("DOS_LIN_PATH"))),
    };
    let client: u32 = env("DOS_LIN_CLIENT").parse().unwrap();
    let seed: u64 = env("DOS_LIN_SEED").parse().unwrap();
    // Expiries come from the ROUND seed, shared by every process of the round: one token
    // id has one expiry, as a real token does. (With the per-client seed, two processes
    // spent the same id with different expiries, so after a purge the later expiry was a
    // legitimate new First and at_most_once failed: Windows CI run 51269013866.)
    let exp_seed: u64 = env("DOS_LIN_EXP_SEED").parse().unwrap();
    let start: u32 = env("DOS_LIN_START").parse().unwrap();
    let w = Workload {
        clients: 1,
        ops_per_client: 30,
        tokens: 4,
        seed: exp_seed,
        fixed_exp: true,
    };
    let mut log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(env("DOS_LIN_LOG"))
        .unwrap();
    let mut h = backend.open().unwrap();
    let mut rng = Rng::new(seed ^ u64::from(client).wrapping_mul(7919));
    for i in start..start + w.ops_per_client {
        match next_op(&w, &mut rng, i) {
            Some(op) => {
                writeln!(log, "{}", encode_call(client, wall_nanos(), &op)).unwrap();
                let r = h.apply(&op);
                writeln!(log, "{}", encode_ret(client, wall_nanos(), &r)).unwrap();
            }
            None => {
                drop(h);
                h = backend.open().unwrap();
            }
        }
    }
    0
}

#[allow(clippy::too_many_arguments)]
fn spawn(
    backend: &str,
    path: &Path,
    log: &Path,
    client: u32,
    seed: u64,
    exp_seed: u64,
    start: u32,
    fp: Option<&str>,
) -> std::process::Child {
    let mut c = Command::new(std::env::current_exe().unwrap());
    c.env(ROLE, "1")
        .env("DOS_LIN_BACKEND", backend)
        .env("DOS_LIN_PATH", path)
        .env("DOS_LIN_LOG", log)
        .env("DOS_LIN_CLIENT", client.to_string())
        .env("DOS_LIN_SEED", seed.to_string())
        .env("DOS_LIN_EXP_SEED", exp_seed.to_string())
        .env("DOS_LIN_START", start.to_string())
        .env_remove("DOS_FAILPOINTS")
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    if let Some(fp) = fp {
        c.env("DOS_FAILPOINTS", fp);
    }
    c.spawn().unwrap()
}

fn parent() -> i32 {
    let rounds: u64 = std::env::var("DOS_LIN_PROC_ROUNDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(4);
    let mut failed = false;
    for backend in ["file", "sqlite"] {
        let (mut ops, mut pending, mut firsts) = (0usize, 0usize, 0usize);
        // Whether client 0 reaches its kill point depends on how the OS interleaves the four
        // processes. Every round is checked; if none of the first `rounds` left a pending
        // (killed) call, up to 3 x `rounds` extra rounds (new seeds) run until one does.
        // Still none after that: vacuous, the test fails.
        let mut round = 0u64;
        while round < rounds || (pending == 0 && round < rounds.saturating_mul(4)) {
            let dir = std::env::temp_dir().join(format!(
                "dos-linproc-{backend}-{}-{round}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let path = if backend == "file" {
                dir.join("spent")
            } else {
                dir.join("spent.db")
            };
            let point = if backend == "file" {
                "file.spend.after_commit=abort@2"
            } else {
                "sqlite.spend.after_commit=abort@2"
            };
            let seed = 1000 + round;
            let mut kids = Vec::new();
            for c in 0..4u32 {
                let log = dir.join(format!("client-{c}.log"));
                let fp = (c == 0).then_some(point);
                kids.push((
                    c,
                    log.clone(),
                    spawn(backend, &path, &log, c, seed + u64::from(c), seed, 0, fp),
                ));
            }
            let mut crashed = false;
            for (c, _log, kid) in kids {
                let out = kid.wait_with_output().unwrap();
                let err = String::from_utf8_lossy(&out.stderr);
                if c == 0 {
                    if out.status.success() || !err.contains("FAILPOINT-HIT") {
                        // not reached (the client never spent First twice): still a valid run
                        eprintln!("round {round}: kill point not reached ({})", out.status);
                    } else {
                        crashed = true;
                    }
                } else if !out.status.success() {
                    eprintln!("{backend} round {round}: client {c} failed: {err}");
                    failed = true;
                }
            }
            if crashed {
                // restart: a new process continues where the killed one stopped
                let log = dir.join("client-9.log");
                let out = spawn(backend, &path, &log, 9, seed, seed, 15, None)
                    .wait_with_output()
                    .unwrap();
                if !out.status.success() {
                    eprintln!("restart child failed");
                    failed = true;
                }
            }
            let mut text = String::new();
            for entry in std::fs::read_dir(&dir).unwrap() {
                let p = entry.unwrap().path();
                if p.extension().is_some_and(|e| e == "log") {
                    text.push_str(&std::fs::read_to_string(&p).unwrap());
                }
            }
            let h = decode(&text).unwrap();
            ops += h.len();
            pending += h.iter().filter(|e| e.ret.is_none()).count();
            firsts += h
                .iter()
                .filter(|e| {
                    matches!(
                        e.ret,
                        Some((_, dos_lincheck::spec::Ret::Spend { first: true, .. }))
                    )
                })
                .count();
            let v = check(&h, 20_000_000);
            if !v.is_linearizable() {
                eprintln!("{backend} round {round}: {}", explain(&h, &v));
                failed = true;
            }
            if let Err(e) = at_most_once(&h) {
                eprintln!("{backend} round {round}: {e}");
                failed = true;
            }
            let _ = std::fs::remove_dir_all(&dir);
            round += 1;
        }
        println!(
            "LIN-PROC-EVIDENCE backend={backend} rounds={round} processes_per_round=4(+1 restart) ops={ops} pending_after_kill={pending} first={firsts}"
        );
        if pending == 0 {
            eprintln!("{backend}: no child was killed inside a spend: vacuous");
            failed = true;
        }
    }
    if failed {
        println!("lin_procs: FAILED");
        1
    } else {
        println!("lin_procs: ok");
        0
    }
}
