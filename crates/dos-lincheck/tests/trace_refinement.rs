//! Trace validation (refine/trace-spentstore, owner limit L3): runs of the REAL
//! FileSpentStore / SqliteSpentStore, recorded step by step under their locks (feature
//! `trace`), must be behaviours of formal/persistence/SpentStoreDurable.tla. TLC decides
//! each trace (crates/dos-lincheck/src/tla.rs). harness = false.
//!
//! A: the lincheck thread workloads (spend / purge / restart, 4 clients), File and Sqlite.
//! B: process workloads, one child killed (abort) inside a committed spend, a restart.
//! C: self-tests: traces that a wrong store or a wrong instrumentation would produce
//!    (mark step missing, delete before the mark (RT-4 order), a second First, a second
//!    effect) must be REJECTED; the real deterministic trace they derive from is ACCEPTED.
//! The crash matrix (tests/crash_matrix.rs) checks the trace of each of its 68 rows too.
//!
//! Needs DOS_TLA2TOOLS (path to tla2tools.jar) and `java`. Without it the test prints
//! SKIPPED and passes, unless DOS_TRACE_REQUIRE=1 (CI), where it fails.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use dos_lincheck::tla::{Outcome, check, parse};
use dos_lincheck::workload::{Backend, Rng, Workload, next_op, run};
use dos_store::{FileSpentStore, SpentStore};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const ROLE: &str = "DOS_TRACE_CHILD";

fn main() {
    let code = if std::env::var(ROLE).is_ok() {
        child()
    } else {
        parent()
    };
    std::process::exit(code);
}

fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("dos-trace-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn verdict(jar: &Path, text: &str, work: &Path) -> Outcome {
    let tr = parse(text).unwrap_or_else(|e| panic!("bad trace: {e}\n{text}"));
    check(&tr, jar, work).unwrap_or_else(|e| panic!("{e}"))
}

fn child() -> i32 {
    let backend = match std::env::var("DOS_TRACE_BACKEND").unwrap().as_str() {
        "file" => Backend::File(PathBuf::from(std::env::var("DOS_TRACE_PATH").unwrap())),
        _ => Backend::Sqlite(PathBuf::from(std::env::var("DOS_TRACE_PATH").unwrap())),
    };
    let seed: u64 = std::env::var("DOS_TRACE_SEED").unwrap().parse().unwrap();
    let w = Workload {
        clients: 1,
        ops_per_client: 30,
        tokens: 4,
        seed,
        fixed_exp: true,
    };
    let mut h = backend.open().unwrap();
    let mut rng = Rng::new(seed);
    for i in 0..w.ops_per_client {
        match next_op(&w, &mut rng, i) {
            Some(op) => {
                let _ = h.apply(&op);
            }
            None => {
                drop(h);
                h = backend.open().unwrap();
            }
        }
    }
    0
}

/// Append `X <pid>`: the process ended (killed or exited); its in-memory grants are gone.
fn ended(trace: &Path, pid: u32) {
    dos_failpoint::set_trace_file(Some(trace));
    dos_failpoint::trace(format_args!("X {pid}"));
    dos_failpoint::set_trace_file(None);
}

fn part_a(jar: &Path, runs: u64) -> bool {
    let mut ok = true;
    for kind in ["file", "sqlite"] {
        for fixed in [true, false] {
            let (mut events, mut accepted) = (0usize, 0u64);
            let mut kinds = std::collections::BTreeMap::<String, u64>::new();
            for seed in 0..runs {
                let dir = scratch(&format!("a-{kind}-{fixed}-{seed}"));
                let backend = if kind == "file" {
                    Backend::File(dir.join("spent"))
                } else {
                    Backend::Sqlite(dir.join("spent.db"))
                };
                let trace = dir.join("trace.log");
                dos_failpoint::set_trace_file(Some(&trace));
                let w = Workload {
                    clients: 4,
                    ops_per_client: 30,
                    tokens: 4,
                    seed,
                    fixed_exp: fixed,
                };
                let h = run(&backend, &w);
                dos_failpoint::set_trace_file(None);
                h.unwrap();
                let text = std::fs::read_to_string(&trace).unwrap();
                count_kinds(&text, &mut kinds);
                match verdict(jar, &text, &dir.join("tlc")) {
                    Outcome::Accepted { events: n } => {
                        events += n;
                        accepted += 1;
                    }
                    r => {
                        eprintln!("A {kind} fixed={fixed} seed {seed}: {r:?}");
                        ok = false;
                    }
                }
                let _ = std::fs::remove_dir_all(&dir);
            }
            println!(
                "TRACE-EVIDENCE part=A backend={kind} fixed_exp={fixed} traces={runs} accepted={accepted} events={events} kinds={kinds:?}"
            );
            if !(kinds.contains_key("S1")
                && kinds.contains_key("D")
                && (kind == "sqlite" || kinds.contains_key("M")))
            {
                // sqlite raises the mark inside the spend unit (S); file has separate M units.
                eprintln!("A {kind}: no first spend, delete or (file) mark step: vacuous");
                ok = false;
            }
        }
    }
    ok
}

/// Count event kinds (`S1` / `S0` for first / not-first spends).
fn count_kinds(text: &str, kinds: &mut std::collections::BTreeMap<String, u64>) {
    for l in text.lines() {
        let mut f = l.split_whitespace().skip(1);
        let k = match (f.next(), f.nth(3)) {
            (Some("S"), Some(first)) => format!("S{first}"),
            (Some(k), _) => k.to_string(),
            _ => continue,
        };
        *kinds.entry(k).or_default() += 1;
    }
}

fn part_b(jar: &Path, rounds: u64) -> bool {
    let mut all_ok = true;
    for kind in ["file", "sqlite"] {
        // Verdict per backend: a failure of one backend must not relabel the other.
        let mut ok = true;
        let (mut events, mut kills) = (0usize, 0u32);
        // Whether child 0 reaches its kill point depends on how the OS interleaves the
        // four processes (others may spend the shared tokens first). Every round is checked;
        // if none of the first `rounds` killed a child, up to 3 x `rounds` extra rounds (new
        // seeds) run until one does, so the kill evidence is not left to scheduling luck.
        // Still no kill after that: vacuous, the test fails.
        let mut round = 0u64;
        while round < rounds || (kills == 0 && round < rounds.saturating_mul(4)) {
            let dir = scratch(&format!("b-{kind}-{round}"));
            let path = if kind == "file" {
                dir.join("spent")
            } else {
                dir.join("spent.db")
            };
            let trace = dir.join("trace.log");
            let point = format!("{kind}.spend.after_commit=abort@2");
            let spawn = |seed: u64, fp: Option<&str>| {
                let mut c = Command::new(std::env::current_exe().unwrap());
                c.env(ROLE, "1")
                    .env("DOS_TRACE_BACKEND", kind)
                    .env("DOS_TRACE_PATH", &path)
                    .env("DOS_TRACE_SEED", seed.to_string())
                    .env("DOS_TRACE_FILE", &trace)
                    .env_remove("DOS_FAILPOINTS")
                    .stdout(Stdio::null())
                    .stderr(Stdio::piped());
                if let Some(fp) = fp {
                    c.env("DOS_FAILPOINTS", fp);
                }
                c.spawn().unwrap()
            };
            let kids: Vec<_> = (0..4u64)
                .map(|c| spawn(500 + round * 10 + c, (c == 0).then_some(point.as_str())))
                .collect();
            for k in kids {
                let pid = k.id();
                let out = k.wait_with_output().unwrap();
                if String::from_utf8_lossy(&out.stderr).contains("FAILPOINT-HIT") {
                    kills += 1;
                }
                ended(&trace, pid);
            }
            let r = spawn(900 + round, None);
            let pid = r.id();
            let _ = r.wait_with_output().unwrap();
            ended(&trace, pid);
            let text = std::fs::read_to_string(&trace).unwrap();
            match verdict(jar, &text, &dir.join("tlc")) {
                Outcome::Accepted { events: n } => events += n,
                r => {
                    eprintln!("B {kind} round {round}: {r:?}");
                    ok = false;
                }
            }
            let _ = std::fs::remove_dir_all(&dir);
            round += 1;
        }
        println!(
            "TRACE-EVIDENCE part=B backend={kind} rounds={round} kills={kills} events={events} verdict={}",
            if ok { "accepted" } else { "REJECTED" }
        );
        if kills == 0 {
            eprintln!("B {kind}: no child was killed in {round} rounds: vacuous");
            ok = false;
        }
        all_ok &= ok;
    }
    all_ok
}

/// A deterministic real trace: First, replay, purge past the expiry (mark unit, delete
/// unit), replay at the old time (refused at the mark), with the effect logged.
fn base_trace(dir: &Path) -> String {
    let trace = dir.join("trace.log");
    let s = FileSpentStore::open(dir.join("spent")).unwrap();
    dos_failpoint::set_trace_file(Some(&trace));
    let a = s.try_spend_at("tok-1", 100, 10).unwrap();
    dos_failpoint::trace(format_args!("F tok-1"));
    let b = s.try_spend_at("tok-1", 100, 20).unwrap();
    let n = s.purge_expired(200).unwrap();
    let c = s.try_spend_at("tok-1", 100, 10).unwrap();
    dos_failpoint::set_trace_file(None);
    assert_eq!(
        (a.spend, b.spend, n, c.high_water),
        (
            dos_store::Spend::First,
            dos_store::Spend::AlreadySpent,
            1,
            101
        )
    );
    std::fs::read_to_string(&trace).unwrap()
}

fn lines(t: &str) -> Vec<String> {
    t.lines().map(str::to_string).collect()
}

fn ev(l: &str) -> &str {
    l.split_whitespace().nth(1).unwrap_or("")
}

fn part_c(jar: &Path) -> bool {
    let dir = scratch("c");
    let base = base_trace(&dir);
    let mut ok = true;
    let l = lines(&base);
    let first_d = l.iter().position(|x| ev(x) == "D").expect("a delete");
    let mark_before_d = (0..first_d)
        .rev()
        .find(|&i| ev(&l[i]) == "M")
        .expect("a mark");
    // (i) mis-instrumentation: the purge's mark step is not recorded
    let mut i1 = l.clone();
    i1.remove(mark_before_d);
    // (ii) RT-4 order: the delete unit before the mark unit
    let mut i2 = l.clone();
    let mark_unit: Vec<String> = i2.drain(mark_before_d - 1..=mark_before_d + 1).collect();
    let d_at = i2.iter().position(|x| ev(x) == "D").unwrap();
    for (k, m) in mark_unit.into_iter().enumerate() {
        i2.insert(d_at + 2 + k, m);
    }
    // (iii) a second First: the replay claims first = 1
    let mut i3 = l.clone();
    let replay = i3
        .iter()
        .position(|x| ev(x) == "S" && x.split_whitespace().nth(5) == Some("0"))
        .unwrap();
    let mut f: Vec<String> = i3[replay].split_whitespace().map(str::to_string).collect();
    f[5] = "1".into();
    i3[replay] = f.join(" ");
    // (iv) a second effect
    let mut i4 = l.clone();
    let fpos = i4.iter().position(|x| ev(x) == "F").unwrap();
    let dup = i4[fpos].clone();
    i4.insert(fpos + 1, dup);

    match verdict(jar, &base, &dir.join("tlc0")) {
        Outcome::Accepted { events } => {
            println!("SELFTEST-TRACE base real trace ACCEPTED ({events} events)")
        }
        r => {
            eprintln!("base trace not accepted: {r:?}\n{base}");
            ok = false;
        }
    }
    for (name, t) in [
        ("mark step missing", i1),
        ("delete before mark (RT-4)", i2),
        ("second First", i3),
        ("second effect", i4),
    ] {
        let text = t.join("\n");
        match verdict(jar, &text, &dir.join("tlc1")) {
            Outcome::Rejected {
                events,
                matched,
                at,
            } => println!(
                "SELFTEST-TRACE {name}: REJECTED (matched {matched} of {events}; first impossible: {at})"
            ),
            r => {
                eprintln!("self-test {name} NOT rejected: {r:?}");
                ok = false;
            }
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    ok
}

fn parent() -> i32 {
    let Some(jar) = std::env::var_os("DOS_TLA2TOOLS").map(PathBuf::from) else {
        if std::env::var("DOS_TRACE_REQUIRE").as_deref() == Ok("1") {
            eprintln!("trace_refinement: DOS_TLA2TOOLS not set but DOS_TRACE_REQUIRE=1");
            return 1;
        }
        println!("trace_refinement: SKIPPED (set DOS_TLA2TOOLS to tla2tools.jar)");
        return 0;
    };
    let runs: u64 = std::env::var("DOS_TRACE_RUNS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(4);
    let rounds: u64 = std::env::var("DOS_TRACE_PROC_ROUNDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(2);
    let only = std::env::var("DOS_TRACE_ONLY").unwrap_or_default();
    let mut ok = true;
    if only.is_empty() || only == "C" {
        ok &= part_c(&jar);
    }
    if only.is_empty() || only == "A" {
        ok &= part_a(&jar, runs);
    }
    if only.is_empty() || only == "B" {
        ok &= part_b(&jar, rounds);
    }
    if ok {
        println!("trace_refinement: ok");
        0
    } else {
        println!("trace_refinement: FAILED");
        1
    }
}
