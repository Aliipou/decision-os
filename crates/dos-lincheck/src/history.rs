//! Concurrent histories: one entry per operation with its invoke and return times.
//!
//! Threads: [`Recorder`] takes both times from one `SeqCst` counter. A return ticket is
//! taken after the call returned and an invoke ticket before the call starts, so
//! `a.ret < b.call` implies `a` really finished before `b` started (real-time order is
//! sound). Processes: [`wall_nanos`] (system clock); see linearizability_report.md for
//! the assumption that the clock is not stepped during a run.

use crate::spec::{Op, Ret};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// One operation. `ret == None`: the caller crashed (killed) inside the call: pending.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    pub client: u32,
    pub op: Op,
    pub call: u64,
    pub ret: Option<(u64, Ret)>,
}

/// Thread-safe recorder on a logical clock.
#[derive(Default)]
pub struct Recorder {
    clock: AtomicU64,
    entries: Mutex<Vec<Entry>>,
}

impl Recorder {
    pub fn new() -> Recorder {
        Recorder::default()
    }

    /// Record the invocation; returns the entry's index.
    pub fn call(&self, client: u32, op: Op) -> usize {
        let mut e = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // ticket taken under the lock so indices and tickets agree; still before the call
        let call = self.clock.fetch_add(1, Ordering::SeqCst);
        e.push(Entry {
            client,
            op,
            call,
            ret: None,
        });
        e.len().saturating_sub(1)
    }

    /// Record the return of entry `id`.
    pub fn ret(&self, id: usize, r: Ret) {
        let t = self.clock.fetch_add(1, Ordering::SeqCst);
        let mut e = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(x) = e.get_mut(id) {
            x.ret = Some((t, r));
        }
    }

    pub fn history(&self) -> Vec<Entry> {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

/// Nanoseconds since the Unix epoch from the system clock (cross-process histories).
pub fn wall_nanos() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
}

/// Line format: `C <client> <call> <op>` at invocation, `R <client> <ret-time> <ret>` at
/// return (a client has at most one call outstanding). `op`: `S <token> <exp> <now>`,
/// `P <now>`, `H`. `ret`: `S <0|1> <high_water>`, `P <n>`, `H <mark|->`, `U`.
pub fn encode_call(client: u32, call: u64, op: &Op) -> String {
    match op {
        Op::SpendAt { token, exp, now } => format!("C {client} {call} S {token} {exp} {now}"),
        Op::Purge { now } => format!("C {client} {call} P {now}"),
        Op::HighWater => format!("C {client} {call} H"),
    }
}

pub fn encode_ret(client: u32, t: u64, r: &Ret) -> String {
    match r {
        Ret::Spend { first, high_water } => {
            format!("R {client} {t} S {} {high_water}", u8::from(*first))
        }
        Ret::Purged(n) => format!("R {client} {t} P {n}"),
        Ret::Mark(Some(m)) => format!("R {client} {t} H {m}"),
        Ret::Mark(None) => format!("R {client} {t} H -"),
        Ret::Unavailable => format!("R {client} {t} U"),
    }
}

/// Parse a log of lines (several clients' logs concatenated in any order) back into a
/// history. A call without a return is pending.
pub fn decode(text: &str) -> Result<Vec<Entry>, String> {
    let mut out: Vec<Entry> = Vec::new();
    // per client: index of its outstanding call, in file order of that client
    let mut open: std::collections::HashMap<u32, usize> = std::collections::HashMap::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let f: Vec<&str> = line.split_whitespace().collect();
        let num = |i: usize| -> Result<i64, String> {
            f.get(i)
                .ok_or_else(|| format!("short line: {line}"))?
                .parse::<i64>()
                .map_err(|_| format!("bad number in: {line}"))
        };
        let client = u32::try_from(num(1)?).map_err(|_| format!("bad client: {line}"))?;
        let t = u64::try_from(num(2)?).map_err(|_| format!("bad time: {line}"))?;
        match (f.first().copied(), f.get(3).copied()) {
            (Some("C"), Some(kind)) => {
                let op = match kind {
                    "S" => Op::SpendAt {
                        token: u32::try_from(num(4)?).map_err(|_| "bad token".to_string())?,
                        exp: num(5)?,
                        now: num(6)?,
                    },
                    "P" => Op::Purge { now: num(4)? },
                    "H" => Op::HighWater,
                    _ => return Err(format!("bad op: {line}")),
                };
                if open.contains_key(&client) {
                    return Err(format!("client {client} has two outstanding calls"));
                }
                open.insert(client, out.len());
                out.push(Entry {
                    client,
                    op,
                    call: t,
                    ret: None,
                });
            }
            (Some("R"), Some(kind)) => {
                let r = match kind {
                    "S" => Ret::Spend {
                        first: num(4)? == 1,
                        high_water: num(5)?,
                    },
                    "P" => Ret::Purged(u64::try_from(num(4)?).map_err(|_| "bad n".to_string())?),
                    "H" if f.get(4) == Some(&"-") => Ret::Mark(None),
                    "H" => Ret::Mark(Some(num(4)?)),
                    "U" => Ret::Unavailable,
                    _ => return Err(format!("bad ret: {line}")),
                };
                let i = open
                    .remove(&client)
                    .ok_or_else(|| format!("return without call: {line}"))?;
                if let Some(e) = out.get_mut(i) {
                    e.ret = Some((t, r));
                }
            }
            _ => return Err(format!("bad line: {line}")),
        }
    }
    Ok(out)
}
