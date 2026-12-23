//! DOS-P02/A06: crash and fault injection at every boundary of a guarded call
//! (harness = false). For each row a child process runs the real `dos_pep::Pep` over a
//! real `FileSpentStore` / `SqliteSpentStore` and a real `dos_audit::FileSink`, arms one
//! failpoint and is aborted there (or fails there, for `error` rows). The parent then
//! inspects the durable state, restarts (fresh stores, fresh PEP, torn-tail repair),
//! replays the same signed decision (same old `now`, later `now`, after a purge) and a
//! fresh token, and asserts on the crash state and again on the final state:
//!
//! - P1 no effect without authorization: an effect has a durable intent for its token
//!   and its token is spent (record present, or purged with the mark above its expiry);
//! - P2 no double effect: at most one effect per token, across crash, restart, replays;
//! - P3 spent => outcome recorded or unknown-outcome alarm: every spent token has an
//!   intent that has an outcome or is listed by `unknown_outcomes`; an effect is never
//!   covered only by `executed:false` outcomes;
//! - P4 the durable mark is above every purged expiry.
//!
//! The matrix is printed (and written to `DOS_EF_MATRIX_OUT` if set). Exit 1 on any
//! failing row or any failpoint that was not reached (non-vacuity).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use dos_audit::FileSink;
use dos_core::store::{AuditReceipt, AuditSink, Spend, SpendAt, SpentStore, StoreError};
use dos_core::verdict::Verdict;
use dos_lincheck::fixture::{
    ACTION, EXPIRES, NOW, NoRevocations, TrustOne, audit_entries, bool_field, decision, field,
    token_digest,
};
use dos_pep::{Pep, Request, unknown_outcomes};
use dos_store::{FileSpentStore, SqliteSpentStore, StoreOptions};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const SECRET: [u8; 32] = [9u8; 32];
const ROLE: &str = "DOS_EF_CHILD";

// ---- stores and fault wrappers ---------------------------------------------------

enum Store {
    File(FileSpentStore),
    Sqlite(SqliteSpentStore),
}

fn open_store(backend: &str, dir: &Path) -> Result<Store, StoreError> {
    let o = StoreOptions {
        lock_timeout: Duration::from_millis(500),
    };
    Ok(match backend {
        "file" => Store::File(FileSpentStore::open_with(dir.join("spent"), o)?),
        _ => Store::Sqlite(SqliteSpentStore::open_with(dir.join("spent.db"), o)?),
    })
}

impl Store {
    fn purge(&self, now: i64) -> Result<u64, StoreError> {
        match self {
            Store::File(s) => s.purge_expired(now),
            Store::Sqlite(s) => s.purge_expired(now),
        }
    }
    fn inner(&self) -> &dyn SpentStore {
        match self {
            Store::File(s) => s,
            Store::Sqlite(s) => s,
        }
    }
}

fn fp(name: &str) -> Result<(), StoreError> {
    dos_failpoint::hit(name).map_err(|_| StoreError::Unavailable)
}

/// The PEP's spent store, with failpoints just before and just after the spend commit.
struct FaultSpent<'a>(&'a Store);

impl SpentStore for FaultSpent<'_> {
    fn try_spend(&self, id: &str, exp: i64) -> Result<Spend, StoreError> {
        self.0.inner().try_spend(id, exp)
    }
    fn high_water(&self) -> Result<Option<i64>, StoreError> {
        self.0.inner().high_water()
    }
    fn time_ceiling(&self) -> Result<Option<i64>, StoreError> {
        self.0.inner().time_ceiling()
    }
    fn try_spend_at(&self, id: &str, exp: i64, now: i64) -> Result<SpendAt, StoreError> {
        fp("pep.spend.before")?;
        let r = self.0.inner().try_spend_at(id, exp, now);
        fp("pep.spend.after")?;
        r
    }
}

/// The PEP's audit sink, with failpoints around the intent and the outcome appends.
///
/// Finding F-EF-1: the PEP's intent entry carries a `kid` field, which `FileSink`
/// reserves for its own signing key id and refuses (`InvalidInput`), so a `Pep` over a
/// bare `FileSink` refuses every permitted call with `audit_unavailable`
/// (tests/pep_filesink_compat.rs). This harness renames it to `decision_kid` before the
/// append, so the matrix exercises the durable sink; the adapter is test-only.
struct FaultAudit<'a>(&'a FileSink);

fn rename_kid(entry: &[u8]) -> Result<Vec<u8>, StoreError> {
    use dos_core::canon::{Value, parse_strict, to_jcs};
    let Value::Object(mut f) = parse_strict(entry).map_err(|_| StoreError::InvalidInput)? else {
        return Err(StoreError::InvalidInput);
    };
    for (k, _) in f.iter_mut() {
        if k == "kid" {
            *k = "decision_kid".to_string();
        }
    }
    to_jcs(&Value::Object(f)).map_err(|_| StoreError::InvalidInput)
}

impl AuditSink for FaultAudit<'_> {
    fn append(&self, entry: &[u8]) -> Result<AuditReceipt, StoreError> {
        let entry = &rename_kid(entry)?[..];
        let text = String::from_utf8_lossy(entry);
        let kind = if text.contains(r#""kind":"intent""#) {
            "intent"
        } else if text.contains(r#""kind":"outcome""#) {
            "outcome"
        } else {
            "refused"
        };
        fp(&format!("pep.{kind}.before"))?;
        let r = self.0.append(entry);
        fp(&format!("pep.{kind}.after"))?;
        r
    }
}

// ---- one guarded call -------------------------------------------------------------

/// Run the PEP for `token` (decision expiring at `exp`) at `now`. The effect appends a
/// durable line to effects.log. Returns "granted" or the refusal code.
fn call(dir: &Path, store: &Store, sink: &FileSink, token: &str, exp: i64, now: i64) -> String {
    let keys = TrustOne::default();
    let rev = NoRevocations;
    let spent = FaultSpent(store);
    let audit = FaultAudit(sink);
    let pep = Pep::new(&keys, &rev, &spent, &audit);
    let (bytes, sig) = decision(token, exp).unwrap();
    let req = Request {
        decision: &bytes,
        signature: &sig,
        action: ACTION.as_bytes(),
        token_id: token,
        now_unix_ms: now,
        authority: Verdict::Allow,
        evaluators: &[],
    };
    let r = pep.execute(&req, |p| -> Result<(), ()> {
        dos_failpoint::hit("pep.effect.before").map_err(|_| ())?;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(dir.join("effects.log"))
            .map_err(|_| ())?;
        writeln!(f, "EFFECT {}", p.token_id()).map_err(|_| ())?;
        f.sync_all().map_err(|_| ())?;
        // trace validation: the effect is durable (inert unless DOS_TRACE_FILE is set)
        dos_failpoint::trace(format_args!("F {}", p.token_id()));
        dos_failpoint::hit("pep.effect.after").map_err(|_| ())?;
        Ok(())
    });
    match r {
        Ok(_) => "granted".into(),
        Err(e) => e.code.as_str().into(),
    }
}

// ---- rows ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Scenario {
    /// One request on a fresh store (after one warm-up audit entry).
    Spend,
    /// Three tokens spent, then purge at EXPIRES + 1 (deletes tok-1 and tok-2).
    Purge,
    /// tok-1 spent, then replayed with a later expiry (the extend path).
    Extend,
}

struct Row {
    backend: &'static str,
    scenario: Scenario,
    /// `name=abort[@n]` or `name=error[@n]`
    spec: String,
}

impl Row {
    fn point(&self) -> &str {
        self.spec.split('=').next().unwrap()
    }
    fn action(&self) -> &str {
        let a = self.spec.split('=').nth(1).unwrap();
        a.split('@').next().unwrap()
    }
    fn nth(&self) -> usize {
        self.spec
            .split('@')
            .nth(1)
            .map_or(1, |n| n.parse().unwrap())
    }
}

fn rows() -> Vec<Row> {
    let mut v = Vec::new();
    let mut add = |backend: &'static str, scenario, spec: &str| {
        v.push(Row {
            backend,
            scenario,
            spec: spec.to_string(),
        })
    };
    for b in ["file", "sqlite"] {
        use Scenario::*;
        // intent write
        for s in [
            "pep.intent.before=abort",
            "audit.append.before_write=abort@1",
            "audit.append.after_write=abort@1",
            "audit.append.after_fsync=abort@1",
            "audit.append.after_publish=abort@1",
            "pep.intent.after=abort",
            // spend commit
            "pep.spend.before=abort",
        ] {
            add(b, Spend, s);
        }
        if b == "file" {
            for s in [
                "file.clock.tmp_created=abort",
                "file.clock.tmp_written=abort",
                "file.clock.before_rename=abort",
                "file.clock.after_rename=abort",
                "file.spend_at.after_mark=abort",
                "file.spend.after_create=abort",
                "file.spend.after_write=abort",
                "file.spend.after_fsync=abort",
                "file.spend.after_commit=abort",
            ] {
                add(b, Spend, s);
            }
        } else {
            add(b, Spend, "sqlite.spend.before_commit=abort");
            add(b, Spend, "sqlite.spend.after_commit=abort");
        }
        for s in [
            "pep.spend.after=abort",
            // effect
            "pep.effect.before=abort",
            "pep.effect.after=abort",
            // outcome write
            "pep.outcome.before=abort",
            "audit.append.before_write=abort@2",
            "audit.append.after_write=abort@2",
            "audit.append.after_fsync=abort@2",
            "audit.append.after_publish=abort@2",
            "pep.outcome.after=abort",
        ] {
            add(b, Spend, s);
        }
        // purge and the mark persist during a purge
        if b == "file" {
            for s in [
                "file.clock.tmp_created=abort",
                "file.clock.tmp_written=abort",
                "file.clock.before_rename=abort",
                "file.clock.after_rename=abort",
                "file.purge.after_mark=abort",
                "file.purge.after_delete=abort@1",
                "file.purge.after_delete=abort@2",
            ] {
                add(b, Purge, s);
            }
            add(b, Extend, "file.extend.before_rename=abort");
        } else {
            add(b, Purge, "sqlite.purge.before_commit=abort");
            add(b, Purge, "sqlite.purge.after_commit=abort");
        }
        // faults (the call fails there and the process carries on)
        for s in [
            "audit.append.after_fsync=error@1",
            "audit.append.after_fsync=error@2",
            "pep.spend.after=error",
            "pep.effect.before=error",
        ] {
            add(b, Spend, s);
        }
        if b == "file" {
            add(b, Spend, "file.clock.before_rename=error");
            add(b, Spend, "file.spend.after_write=error");
            add(b, Purge, "file.purge.after_delete=error@1");
            add(b, Purge, "file.clock.before_rename=error");
            add(b, Extend, "file.extend.before_rename=error");
        } else {
            add(b, Spend, "sqlite.spend.before_commit=error");
            add(b, Purge, "sqlite.purge.before_commit=error");
        }
    }
    v
}

// ---- child ----------------------------------------------------------------------------

fn child() -> i32 {
    let dir = PathBuf::from(std::env::var("DOS_EF_DIR").unwrap());
    let backend = std::env::var("DOS_EF_BACKEND").unwrap();
    let scenario = std::env::var("DOS_EF_SCENARIO").unwrap();
    let spec = std::env::var("DOS_EF_SPEC").unwrap();
    let store = open_store(&backend, &dir).unwrap();
    let sink = FileSink::open(dir.join("audit.log"), &SECRET).unwrap();
    // warm-up: one refused call, so the log and its anchor exist
    let keys = TrustOne::default();
    let spent = FaultSpent(&store); // unarmed here: plain delegation
    let audit = FaultAudit(&sink);
    let pep = Pep::new(&keys, &NoRevocations, &spent, &audit);
    let (bytes, _) = decision("tok-0", EXPIRES).unwrap();
    let bad = Request {
        decision: &bytes,
        signature: "00",
        action: ACTION.as_bytes(),
        token_id: "tok-0",
        now_unix_ms: NOW,
        authority: Verdict::Allow,
        evaluators: &[],
    };
    let _ = pep.execute(&bad, |_| Ok::<(), ()>(()));
    let mut results = Vec::new();
    match scenario.as_str() {
        "Spend" => {
            dos_failpoint::configure(&spec).unwrap();
            results.push(call(&dir, &store, &sink, "tok-1", EXPIRES, NOW));
        }
        "Purge" => {
            for (t, e) in [
                ("tok-1", EXPIRES),
                ("tok-2", EXPIRES),
                ("tok-3", 2 * EXPIRES),
            ] {
                assert_eq!(call(&dir, &store, &sink, t, e, NOW), "granted");
            }
            dos_failpoint::configure(&spec).unwrap();
            results.push(format!("purge {:?}", store.purge(EXPIRES + 1)));
        }
        _ => {
            assert_eq!(call(&dir, &store, &sink, "tok-1", EXPIRES, NOW), "granted");
            dos_failpoint::configure(&spec).unwrap();
            results.push(call(&dir, &store, &sink, "tok-1", EXPIRES + 5_000, NOW));
        }
    }
    dos_failpoint::clear();
    println!("CHILD-RESULT {}", results.join(","));
    0
}

// ---- parent: observation and properties ------------------------------------------------

const TOKENS: [&str; 4] = ["tok-1", "tok-2", "tok-3", "tok-9"];

struct Observed {
    effects: BTreeMap<String, usize>,
    present: BTreeMap<String, bool>,
    mark: Result<Option<i64>, StoreError>,
    entries: Vec<dos_core::canon::Value>,
    unknown: Vec<String>,
}

fn record_present(backend: &str, dir: &Path, token: &str) -> bool {
    if backend == "file" {
        dir.join("spent")
            .join(FileSpentStore::marker_file_name(token).unwrap())
            .exists()
    } else {
        let c = rusqlite::Connection::open(dir.join("spent.db")).unwrap();
        c.query_row(
            "SELECT COUNT(*) FROM spent WHERE token_id = ?1",
            [token.as_bytes()],
            |r| r.get::<_, i64>(0),
        )
        .unwrap()
            > 0
    }
}

fn observe(backend: &str, dir: &Path) -> Observed {
    let mut effects = BTreeMap::new();
    if let Ok(t) = std::fs::read_to_string(dir.join("effects.log")) {
        for l in t.lines() {
            if let Some(tok) = l.strip_prefix("EFFECT ") {
                *effects.entry(tok.to_string()).or_insert(0) += 1;
            }
        }
    }
    let present = TOKENS
        .iter()
        .map(|t| (t.to_string(), record_present(backend, dir, t)))
        .collect();
    let mark = open_store(backend, dir).and_then(|s| s.inner().high_water());
    let entries = audit_entries(&std::fs::read(dir.join("audit.log")).unwrap_or_default()).unwrap();
    let unknown = unknown_outcomes(&entries);
    Observed {
        effects,
        present,
        mark,
        entries,
        unknown,
    }
}

fn expiry(scenario: Scenario, token: &str) -> i64 {
    match (scenario, token) {
        (Scenario::Purge, "tok-3") => 2 * EXPIRES,
        (_, "tok-9") => 3 * EXPIRES,
        _ => EXPIRES,
    }
}

/// P1-P4 over an observation. `spent_before`: tokens known spent before the crash
/// (setup of the purge scenario), whose record may have been purged since.
fn properties(o: &Observed, scenario: Scenario, spent_before: &[&str]) -> Vec<String> {
    let mut bad = Vec::new();
    let mark = o.mark.clone().ok().flatten();
    let intents = |tok: &str| -> Vec<String> {
        let d = token_digest(tok);
        o.entries
            .iter()
            .filter(|e| field(e, "kind") == Some("intent") && field(e, "token_digest") == Some(&d))
            .filter_map(|e| field(e, "entry_hash").map(str::to_string))
            .collect()
    };
    let outcomes = |h: &str| -> Vec<bool> {
        o.entries
            .iter()
            .filter(|e| field(e, "kind") == Some("outcome") && field(e, "intent_hash") == Some(h))
            .filter_map(|e| bool_field(e, "executed"))
            .collect()
    };
    for tok in TOKENS {
        let n = o.effects.get(tok).copied().unwrap_or(0);
        let present = o.present.get(tok).copied().unwrap_or(false);
        let exp = expiry(scenario, tok);
        let purged_safely = mark.is_some_and(|m| m > exp);
        // P2
        if n > 1 {
            bad.push(format!("P2 {tok}: effect ran {n} times"));
        }
        // P1
        if n > 0 && intents(tok).is_empty() {
            bad.push(format!("P1 {tok}: effect without a durable intent"));
        }
        if n > 0 && !present && !purged_safely {
            bad.push(format!(
                "P1 {tok}: effect but token not spent and mark {mark:?} <= {exp}"
            ));
        }
        // P3
        if present {
            let covered = intents(tok)
                .iter()
                .any(|h| o.unknown.contains(h) || !outcomes(h).is_empty());
            if !covered {
                bad.push(format!(
                    "P3 {tok}: spent with neither an outcome nor an unknown-outcome alarm"
                ));
            }
        }
        if n > 0 {
            let honest = intents(tok)
                .iter()
                .any(|h| o.unknown.contains(h) || outcomes(h).contains(&true));
            if !honest {
                bad.push(format!("P3 {tok}: effect ran but the log says not run"));
            }
        }
        // P4
        if spent_before.contains(&tok) && !present && !purged_safely {
            bad.push(format!(
                "P4 {tok}: record purged but mark {mark:?} <= expiry {exp}"
            ));
        }
    }
    if o.mark.is_err() {
        bad.push("mark unreadable".into());
    }
    bad
}

fn summary(o: &Observed) -> String {
    let spent: Vec<&str> = o
        .present
        .iter()
        .filter(|(_, p)| **p)
        .map(|(t, _)| t.as_str())
        .collect();
    let eff: Vec<String> = o.effects.iter().map(|(t, n)| format!("{t}x{n}")).collect();
    format!(
        "spent [{}]; effects [{}]; alarms {}; mark {}",
        spent.join(" "),
        eff.join(" "),
        o.unknown.len(),
        match &o.mark {
            Ok(Some(m)) => m.to_string(),
            Ok(None) => "none".into(),
            Err(_) => "ERR".into(),
        }
    )
}

fn run_row(i: usize, row: &Row) -> (bool, String) {
    let dir = std::env::temp_dir().join(format!("dos-ef-{}-{i}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let err_path = dir.join("child.stderr");
    let out_path = dir.join("child.stdout");
    let mut child = Command::new(std::env::current_exe().unwrap())
        .env(ROLE, "1")
        .env("DOS_EF_DIR", &dir)
        .env("DOS_EF_BACKEND", row.backend)
        .env("DOS_EF_SCENARIO", format!("{:?}", row.scenario))
        .env("DOS_EF_SPEC", &row.spec)
        .env("DOS_FAILPOINTS_TRACE", "1")
        .env("DOS_TRACE_FILE", dir.join("trace.log"))
        .env_remove("DOS_FAILPOINTS")
        .stdout(Stdio::from(std::fs::File::create(&out_path).unwrap()))
        .stderr(Stdio::from(std::fs::File::create(&err_path).unwrap()))
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(120);
    let status = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break Some(s);
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            break None;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let stderr = std::fs::read_to_string(&err_path).unwrap_or_default();
    let stdout = std::fs::read_to_string(&out_path).unwrap_or_default();
    let point = row.point();
    let mut bad = Vec::new();
    let reached = match row.action() {
        "abort" => {
            if status.is_some_and(|s| s.success()) {
                bad.push("child was not aborted".to_string());
            }
            stderr.contains(&format!("FAILPOINT-HIT {point}\n"))
                || stderr.contains(&format!("FAILPOINT-HIT {point}\r\n"))
        }
        _ => {
            if !status.is_some_and(|s| s.success()) {
                bad.push(format!("child failed: {stderr}"));
            }
            stderr.matches(&format!("FAILPOINT-PASS {point}")).count() >= row.nth()
        }
    };
    if !reached {
        bad.push(format!("failpoint {} not reached", row.spec));
    }
    let child_result = stdout
        .lines()
        .find_map(|l| l.strip_prefix("CHILD-RESULT "))
        .unwrap_or("(aborted)")
        .to_string();

    let spent_before: &[&str] = match row.scenario {
        Scenario::Purge => &["tok-1", "tok-2", "tok-3"],
        Scenario::Extend => &["tok-1"],
        Scenario::Spend => &[],
    };
    let crash = observe(row.backend, &dir);
    for b in properties(&crash, row.scenario, spent_before) {
        bad.push(format!("crash state: {b}"));
    }

    // restart and replay; the trace records that the child process is gone (X), then the
    // parent's steps
    let trace = dir.join("trace.log");
    dos_failpoint::set_trace_file(Some(&trace));
    dos_failpoint::trace(format_args!("X {}", child.id()));
    let mut replays = Vec::new();
    let mut live = false;
    match (
        open_store(row.backend, &dir),
        FileSink::open(dir.join("audit.log"), &SECRET),
    ) {
        (Ok(store), Ok(sink)) => {
            let _ = sink.repair_torn_tail();
            replays.push(call(&dir, &store, &sink, "tok-1", EXPIRES, NOW));
            replays.push(call(&dir, &store, &sink, "tok-1", EXPIRES, NOW + 1_000));
            if row.scenario == Scenario::Purge {
                replays.push(call(&dir, &store, &sink, "tok-2", EXPIRES, NOW));
            }
            replays.push(format!(
                "purge={:?}",
                store.purge(EXPIRES + 1).map_err(|e| e.code())
            ));
            replays.push(call(&dir, &store, &sink, "tok-1", EXPIRES, NOW));
            let fresh = call(&dir, &store, &sink, "tok-9", 3 * EXPIRES, EXPIRES + 2_000);
            live = fresh == "granted";
            replays.push(format!("fresh={fresh}"));
        }
        (s, a) => replays.push(format!(
            "reopen failed: store {:?} audit {:?}",
            s.err(),
            a.err()
        )),
    }
    dos_failpoint::set_trace_file(None);
    let fin = observe(row.backend, &dir);
    for b in properties(&fin, row.scenario, spent_before) {
        bad.push(format!("after restart: {b}"));
    }
    let refinement = refine(&trace, &dir, &mut bad);
    let _ = std::fs::remove_dir_all(&dir);
    let verdict = if bad.is_empty() {
        "PASS".to_string()
    } else {
        format!("FAIL: {}", bad.join("; "))
    };
    let line = format!(
        "| {} | {} | {:?} | `{}` | {} ; child: {} | replays: {} ; final: {} ; new requests served: {} | {} | {} |",
        i + 1,
        row.backend,
        row.scenario,
        row.spec,
        summary(&crash),
        child_result,
        replays.join(", "),
        summary(&fin),
        if live { "yes" } else { "NO" },
        refinement,
        verdict
    );
    (bad.is_empty(), line)
}

/// Trace validation of the row's recorded run (child + restart) against
/// formal/persistence/SpentStoreDurable.tla with TLC, if DOS_TLA2TOOLS names
/// tla2tools.jar (DOS_TRACE_REQUIRE=1 makes it mandatory).
fn refine(trace: &Path, dir: &Path, bad: &mut Vec<String>) -> String {
    let Some(jar) = std::env::var_os("DOS_TLA2TOOLS").map(PathBuf::from) else {
        if std::env::var("DOS_TRACE_REQUIRE").as_deref() == Ok("1") {
            bad.push("trace: DOS_TLA2TOOLS not set".into());
        }
        return "not checked".into();
    };
    let text = std::fs::read_to_string(trace).unwrap_or_default();
    let result = dos_lincheck::tla::parse(&text)
        .and_then(|tr| dos_lincheck::tla::check(&tr, &jar, &dir.join("tlc")));
    match result {
        Ok(dos_lincheck::tla::Outcome::Accepted { events }) => format!("accepted ({events} steps)"),
        Ok(dos_lincheck::tla::Outcome::Rejected {
            events,
            matched,
            at,
        }) => {
            bad.push(format!(
                "trace REJECTED by SpentStoreDurable: matched {matched} of {events}; {at}"
            ));
            "REJECTED".into()
        }
        Err(e) => {
            bad.push(format!("trace: {e}"));
            "error".into()
        }
    }
}

fn parent() -> i32 {
    let only = std::env::var("DOS_EF_ONLY").ok();
    let mut out = String::from(
        "| # | backend | scenario | failpoint | observed crash state | recovery (restart + replays) | trace vs SpentStoreDurable.tla | verdict |\n|---|---|---|---|---|---|---|---|\n",
    );
    let mut failed = 0;
    let mut n = 0;
    for (i, row) in rows().iter().enumerate() {
        if let Some(f) = &only
            && !row.spec.contains(f.as_str())
        {
            continue;
        }
        n += 1;
        let (ok, line) = run_row(i, row);
        println!("{line}");
        out.push_str(&line);
        out.push('\n');
        if !ok {
            failed += 1;
        }
    }
    if let Ok(p) = std::env::var("DOS_EF_MATRIX_OUT") {
        std::fs::write(p, &out).unwrap();
    }
    println!("crash_matrix: {n} rows, {failed} failing");
    if failed > 0 || n == 0 { 1 } else { 0 }
}

fn main() {
    let code = if std::env::var(ROLE).is_ok() {
        child()
    } else {
        parent()
    };
    std::process::exit(code);
}
