//! Test-only failpoints for crash and fault injection (DOS-P02, verif/methods-ef).
//!
//! A crate links this only through its own `failpoints` feature (off by default), and
//! calls [`hit`] at a named boundary. With no failpoint armed, [`hit`] does nothing.
//! In a build without `debug_assertions` (a release build) [`hit`] is inert even when
//! linked, so a release binary can never abort or fail at a failpoint.
//!
//! Arming: [`configure`] with a spec, or the `DOS_FAILPOINTS` environment variable read
//! on first use. Spec: `name=action[@n]` items separated by `;`, where action is
//! `abort` (print `FAILPOINT-HIT <name>` to stderr, then `std::process::abort`, the
//! in-process equivalent of `kill -9`) or `error` (the caller fails as if the I/O at that
//! point had failed), and `@n` fires only on the n-th hit (1-based; default: every hit).
//! `DOS_FAILPOINTS_TRACE=1` prints `FAILPOINT-PASS <name>` for every hit, so a harness
//! can prove that a point is reachable in a scenario (non-vacuity).
#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::io::Write as _;
use std::sync::{Mutex, MutexGuard, OnceLock};

/// Environment variable read on first use.
pub const ENV: &str = "DOS_FAILPOINTS";
/// Environment variable that turns on the reachability trace.
pub const TRACE_ENV: &str = "DOS_FAILPOINTS_TRACE";

/// What an armed failpoint does when it fires.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Abort the process (no unwinding, no destructors, no flushes beyond the OS's).
    Abort,
    /// Return [`Injected`] to the caller, which fails as if its I/O had failed.
    Error,
}

/// An injected error: the caller must fail closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Injected;

#[derive(Clone, Copy, Debug)]
struct Point {
    action: Action,
    /// Fire on this hit only (1-based); 0 means every hit.
    on_hit: u64,
    hits: u64,
}

struct Registry {
    points: HashMap<String, Point>,
    trace: bool,
}

fn registry() -> MutexGuard<'static, Registry> {
    static R: OnceLock<Mutex<Registry>> = OnceLock::new();
    R.get_or_init(|| {
        let points = std::env::var(ENV)
            .ok()
            .and_then(|s| parse(&s).ok())
            .unwrap_or_default();
        let trace = std::env::var(TRACE_ENV).is_ok_and(|v| v == "1");
        Mutex::new(Registry { points, trace })
    })
    .lock()
    .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Parse a spec (see the crate docs). An empty spec arms nothing.
fn parse(spec: &str) -> Result<HashMap<String, Point>, String> {
    let mut out = HashMap::new();
    for item in spec.split(';').map(str::trim).filter(|s| !s.is_empty()) {
        let (name, rest) = item
            .split_once('=')
            .ok_or_else(|| format!("failpoint spec item without '=': {item}"))?;
        let (action, on_hit) = match rest.split_once('@') {
            Some((a, n)) => (
                a,
                n.parse::<u64>()
                    .map_err(|_| format!("bad hit count in {item}"))?,
            ),
            None => (rest, 0),
        };
        let action = match action {
            "abort" => Action::Abort,
            "error" => Action::Error,
            other => return Err(format!("unknown failpoint action {other}")),
        };
        out.insert(
            name.to_string(),
            Point {
                action,
                on_hit,
                hits: 0,
            },
        );
    }
    Ok(out)
}

/// Replace every armed failpoint with `spec` (hit counters restart from zero).
pub fn configure(spec: &str) -> Result<(), String> {
    let points = parse(spec)?;
    registry().points = points;
    Ok(())
}

/// Disarm every failpoint.
pub fn clear() {
    registry().points.clear();
}

/// Turn the reachability trace on or off.
pub fn set_trace(on: bool) {
    registry().trace = on;
}

/// A named boundary. `Ok(())`: carry on. `Err(Injected)`: fail as if the I/O here failed.
/// Does not return if an `abort` failpoint fires.
pub fn hit(name: &str) -> Result<(), Injected> {
    if !cfg!(debug_assertions) {
        return Ok(());
    }
    let fire = {
        let mut r = registry();
        if r.trace {
            let mut e = std::io::stderr().lock();
            let _ = writeln!(e, "FAILPOINT-PASS {name}");
        }
        match r.points.get_mut(name) {
            None => None,
            Some(p) => {
                p.hits = p.hits.saturating_add(1);
                (p.on_hit == 0 || p.hits == p.on_hit).then_some(p.action)
            }
        }
    };
    match fire {
        None => Ok(()),
        Some(Action::Error) => Err(Injected),
        Some(Action::Abort) => {
            let mut e = std::io::stderr().lock();
            let _ = writeln!(e, "FAILPOINT-HIT {name}");
            let _ = e.flush();
            std::process::abort()
        }
    }
}

// ---- trace events (refine/trace-spentstore) ---------------------------------------

/// Environment variable naming the trace file (append-only, one event per line).
pub const TRACE_FILE_ENV: &str = "DOS_TRACE_FILE";

fn trace_sink() -> MutexGuard<'static, Option<std::fs::File>> {
    static T: OnceLock<Mutex<Option<std::fs::File>>> = OnceLock::new();
    T.get_or_init(|| {
        Mutex::new(
            std::env::var(TRACE_FILE_ENV)
                .ok()
                .and_then(|p| open_trace(std::path::Path::new(&p))),
        )
    })
    .lock()
    .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn open_trace(p: &std::path::Path) -> Option<std::fs::File> {
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(p)
        .ok()
}

/// Send trace events of this process to `path` from now on (`None`: stop tracing).
pub fn set_trace_file(path: Option<&std::path::Path>) {
    *trace_sink() = path.and_then(open_trace);
}

/// This thread's trace identity: `<pid>.<thread ordinal>`.
fn actor() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    thread_local! {
        static ME: u64 = NEXT.fetch_add(1, Ordering::Relaxed);
    }
    ME.with(|n| format!("{}.{n}", std::process::id()))
}

/// Append one trace event `<pid>.<thread> <event>` (one `write` call, O_APPEND), if a
/// trace file is set. The stores call this while holding their exclusive lock, so the
/// order of lines in the file is the order of the steps. Inert in release builds.
pub fn trace(event: std::fmt::Arguments<'_>) {
    if !cfg!(debug_assertions) {
        return;
    }
    let mut sink = trace_sink();
    if let Some(f) = sink.as_mut() {
        let line = format!("{} {event}\n", actor());
        let _ = f.write_all(line.as_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spec_parses_and_rejects_garbage() {
        let p = parse("a=abort; b=error@3").unwrap_or_default();
        assert_eq!(p.len(), 2);
        assert_eq!(
            p.get("b").map(|x| (x.action, x.on_hit)),
            Some((Action::Error, 3))
        );
        assert!(parse("a").is_err());
        assert!(parse("a=boom").is_err());
        assert!(parse("a=abort@x").is_err());
        assert!(parse("").is_ok_and(|m| m.is_empty()));
    }

    #[test]
    fn error_fires_on_the_nth_hit_only() {
        assert!(configure("t.nth=error@2").is_ok());
        assert_eq!(hit("t.nth"), Ok(()));
        assert_eq!(hit("t.nth"), Err(Injected));
        assert_eq!(hit("t.nth"), Ok(()));
        assert_eq!(hit("t.unarmed"), Ok(()));
        clear();
        assert_eq!(hit("t.nth"), Ok(()));
    }
}
