//! Trace validation (refine/trace-spentstore): turn a trace recorded from the real
//! stores and PEP (`dos_failpoint::trace`, feature `trace` of dos-store) into the TLA+
//! module `TraceData`, and ask TLC whether it is a behaviour of
//! formal/persistence/SpentStoreDurable.tla (via SpentStoreTrace.tla).
//!
//! Trace lines: `<pid>.<thread> <event>`, events
//! `B` | `M <mark>` | `S <token> <exp> <now> <0|1> <high_water>` | `D <token|marker> <cutoff>`
//! | `E` | `U` | `F <token>` (effect) | `X <pid>` (that process crashed / ended).

use dos_store::FileSpentStore;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;

/// One event, ready for TLA+.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ev {
    pub k: char,
    pub p: String,
    pub t: i64,
    pub x: i64,
    pub n: i64,
    pub f: bool,
    pub h: i64,
    pub m: i64,
    pub c: i64,
}

/// A parsed trace: events plus the process and token universes.
#[derive(Clone, Debug, Default)]
pub struct Trace {
    pub events: Vec<Ev>,
    pub procs: Vec<String>,
    pub tokens: BTreeMap<String, i64>,
}

fn num(s: Option<&&str>, line: &str) -> Result<i64, String> {
    s.ok_or_else(|| format!("short trace line: {line}"))?
        .parse()
        .map_err(|_| format!("bad number in trace line: {line}"))
}

/// Parse trace text. Marker names (file store deletes) are mapped back to the token ids
/// seen in spend events; an unknown marker is an instrumentation error.
pub fn parse(text: &str) -> Result<Trace, String> {
    let mut tr = Trace::default();
    // first pass: tokens named in spend / effect events
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if matches!(f.get(1), Some(&"S") | Some(&"F"))
            && let Some(tok) = f.get(2)
            && !tr.tokens.contains_key(*tok)
        {
            let id = i64::try_from(tr.tokens.len()).map_err(|_| "too many tokens")?;
            tr.tokens.insert((*tok).to_string(), id);
        }
    }
    let mut by_marker: BTreeMap<String, i64> = BTreeMap::new();
    for (tok, id) in &tr.tokens {
        if let Ok(m) = FileSpentStore::marker_file_name(tok) {
            by_marker.insert(m, *id);
        }
    }
    let mut actors: Vec<String> = Vec::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let f: Vec<&str> = line.split_whitespace().collect();
        let actor = f.first().ok_or("empty line")?.to_string();
        let kind = f.get(1).ok_or_else(|| format!("no event: {line}"))?;
        let base = Ev {
            k: 'B',
            p: actor.clone(),
            t: 0,
            x: 0,
            n: 0,
            f: false,
            h: 0,
            m: 0,
            c: 0,
        };
        let tok = |s: Option<&&str>| -> Result<i64, String> {
            let s = s.ok_or_else(|| format!("no token: {line}"))?;
            tr.tokens
                .get(*s)
                .or_else(|| by_marker.get(*s))
                .copied()
                .ok_or_else(|| format!("unknown token or marker {s}"))
        };
        let mut push = |e: Ev, actors: &mut Vec<String>| {
            if !actors.contains(&e.p) {
                actors.push(e.p.clone());
            }
            tr.events.push(e);
        };
        match *kind {
            "B" | "E" | "U" => push(
                Ev {
                    k: kind.chars().next().unwrap_or('B'),
                    ..base
                },
                &mut actors,
            ),
            "M" => push(
                Ev {
                    k: 'M',
                    m: num(f.get(2), line)?,
                    ..base
                },
                &mut actors,
            ),
            "S" => push(
                Ev {
                    k: 'S',
                    t: tok(f.get(2))?,
                    x: num(f.get(3), line)?,
                    n: num(f.get(4), line)?,
                    f: num(f.get(5), line)? == 1,
                    h: num(f.get(6), line)?,
                    ..base
                },
                &mut actors,
            ),
            "D" => push(
                Ev {
                    k: 'D',
                    t: tok(f.get(2))?,
                    c: num(f.get(3), line)?,
                    ..base
                },
                &mut actors,
            ),
            "F" => push(
                Ev {
                    k: 'F',
                    t: tok(f.get(2))?,
                    ..base
                },
                &mut actors,
            ),
            "X" => {
                // the process <pid> is gone: every actor of it crashes
                let pid = f.get(2).ok_or_else(|| format!("no pid: {line}"))?;
                let prefix = format!("{pid}.");
                let gone: Vec<String> = actors
                    .iter()
                    .filter(|a| a.starts_with(&prefix))
                    .cloned()
                    .collect();
                for a in gone {
                    push(
                        Ev {
                            k: 'X',
                            p: a,
                            ..base.clone()
                        },
                        &mut actors,
                    );
                }
            }
            other => return Err(format!("unknown trace event {other}: {line}")),
        }
    }
    tr.procs = actors;
    Ok(tr)
}

/// Render `TraceData.tla` (and the trace limit used for prefix diagnostics).
pub fn module(tr: &Trace, limit: usize) -> String {
    let mut s = String::from("---- MODULE TraceData ----\nEXTENDS Integers, Sequences\n");
    let procs: Vec<String> = tr.procs.iter().map(|p| format!("\"{p}\"")).collect();
    let _ = writeln!(s, "TProcs == {{{}}}", procs.join(", "));
    let ntok = tr.tokens.len().max(1);
    let _ = writeln!(s, "TTokens == 0..{}", ntok - 1);
    s.push_str("TTimes == {0}\nTExp == [t \\in TTokens |-> 0]\n");
    let _ = writeln!(s, "TraceLimit == {limit}");
    s.push_str("Trace == <<\n");
    for (i, e) in tr.events.iter().enumerate() {
        let _ = write!(
            s,
            "  [k |-> \"{}\", p |-> \"{}\", t |-> {}, x |-> {}, n |-> {}, f |-> {}, h |-> {}, m |-> {}, c |-> {}]",
            e.k,
            e.p,
            e.t,
            e.x,
            e.n,
            if e.f { "TRUE" } else { "FALSE" },
            e.h,
            e.m,
            e.c
        );
        s.push_str(if i + 1 < tr.events.len() { ",\n" } else { "\n" });
    }
    s.push_str(">>\n====\n");
    s
}

const CFG: &str = "CONSTANTS\n  Procs <- TProcs\n  Tokens <- TTokens\n  Times <- TTimes\n  Exp <- TExp\n  CheckMarkOnDel = TRUE\nINIT TraceInit\nNEXT TraceNext\nINVARIANT NotDone\nCHECK_DEADLOCK FALSE\n";
const CFG_PREFIX: &str = "CONSTANTS\n  Procs <- TProcs\n  Tokens <- TTokens\n  Times <- TTimes\n  Exp <- TExp\n  CheckMarkOnDel = TRUE\nINIT TraceInit\nNEXT TraceNext\nINVARIANT BelowLimit\nCHECK_DEADLOCK FALSE\n";

/// Verdict of TLC on one trace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The whole trace is a behaviour of the spec.
    Accepted { events: usize },
    /// No behaviour of the spec matches it; `matched` is the longest matching prefix and
    /// `at` the first event no behaviour can take.
    Rejected {
        events: usize,
        matched: usize,
        at: String,
    },
}

/// The repository's formal/persistence directory.
pub fn spec_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../formal/persistence")
}

/// `true` if TLC found a behaviour reaching the limit (the invariant was violated).
fn tlc(jar: &Path, work: &Path, cfg: &str) -> Result<bool, String> {
    std::fs::write(work.join("SpentStoreTrace.cfg"), cfg).map_err(|e| e.to_string())?;
    let out = Command::new("java")
        .arg("-XX:+UseSerialGC")
        .arg("-cp")
        .arg(jar)
        .arg("tlc2.TLC")
        .args(["-workers", "1", "-nowarning", "-metadir"])
        .arg(work.join("meta"))
        .args(["-config", "SpentStoreTrace.cfg", "SpentStoreTrace"])
        .current_dir(work)
        .output()
        .map_err(|e| format!("cannot run java: {e}"))?;
    let text = String::from_utf8_lossy(&out.stdout);
    let _ = std::fs::remove_dir_all(work.join("meta"));
    if text.contains("is violated") {
        Ok(true)
    } else if text.contains("No error has been found") {
        Ok(false)
    } else {
        Err(format!(
            "TLC failed (exit {:?}):\n{}\n{}",
            out.status.code(),
            text,
            String::from_utf8_lossy(&out.stderr)
        ))
    }
}

/// Check `tr` with TLC (jar at `jar`) in the scratch directory `work`.
pub fn check(tr: &Trace, jar: &Path, work: &Path) -> Result<Outcome, String> {
    std::fs::create_dir_all(work).map_err(|e| e.to_string())?;
    for m in ["SpentStoreDurable.tla", "SpentStoreTrace.tla"] {
        std::fs::copy(spec_dir().join(m), work.join(m)).map_err(|e| format!("{m}: {e}"))?;
    }
    let n = tr.events.len();
    std::fs::write(work.join("TraceData.tla"), module(tr, n)).map_err(|e| e.to_string())?;
    if tlc(jar, work, CFG)? {
        return Ok(Outcome::Accepted { events: n });
    }
    // longest prefix a behaviour can match: binary search on the limit
    let (mut lo, mut hi) = (0usize, n); // lo reachable, hi not
    while hi - lo > 1 {
        let mid = lo + (hi - lo) / 2;
        std::fs::write(work.join("TraceData.tla"), module(tr, mid)).map_err(|e| e.to_string())?;
        if tlc(jar, work, CFG_PREFIX)? {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    let at = tr
        .events
        .get(lo)
        .map_or_else(|| "?".to_string(), |e| format!("event {} {e:?}", lo + 1));
    Ok(Outcome::Rejected {
        events: n,
        matched: lo,
        at,
    })
}
