//! Random concurrent workloads against a backend, recorded as a history.
//!
//! Each client is a thread with its own store handle (its own `FileSpentStore` /
//! `SqliteSpentStore` instance: separate file handles and sqlite connections, so the
//! cross-handle locking is what is exercised, as between processes). A client may
//! "restart": drop its handle and open a new one, which also loses any in-memory state.

use crate::doubles::LinTarget;
use crate::history::{Entry, Recorder};
use crate::spec::{Op, Ret, Token};
use dos_store::{FileSpentStore, Spend, SpentStore, SqliteSpentStore, StoreError, StoreOptions};
use std::path::PathBuf;
use std::sync::{Arc, Barrier};
use std::time::Duration;

/// Where the operations go.
#[derive(Clone)]
pub enum Backend {
    File(PathBuf),
    Sqlite(PathBuf),
    Double(Arc<dyn LinTarget>),
}

/// An open handle.
pub enum Handle {
    File(FileSpentStore),
    Sqlite(SqliteSpentStore),
    Double(Arc<dyn LinTarget>),
}

pub fn token_name(t: Token) -> String {
    format!("tok-{t}")
}

fn options() -> StoreOptions {
    StoreOptions {
        lock_timeout: Duration::from_secs(20),
    }
}

impl Backend {
    pub fn open(&self) -> Result<Handle, StoreError> {
        Ok(match self {
            Backend::File(p) => Handle::File(FileSpentStore::open_with(p, options())?),
            Backend::Sqlite(p) => Handle::Sqlite(SqliteSpentStore::open_with(p, options())?),
            Backend::Double(d) => Handle::Double(Arc::clone(d)),
        })
    }

    pub fn name(&self) -> &'static str {
        match self {
            Backend::File(_) => "file",
            Backend::Sqlite(_) => "sqlite",
            Backend::Double(_) => "double",
        }
    }
}

fn spend_ret(r: Result<dos_store::SpendAt, StoreError>) -> Ret {
    match r {
        Ok(at) => Ret::Spend {
            first: at.spend == Spend::First,
            high_water: at.high_water,
        },
        Err(_) => Ret::Unavailable,
    }
}

impl Handle {
    pub fn apply(&self, op: &Op) -> Ret {
        match (self, *op) {
            (Handle::Double(d), op) => d.apply(&op),
            (Handle::File(s), Op::SpendAt { token, exp, now }) => {
                spend_ret(s.try_spend_at(&token_name(token), exp, now))
            }
            (Handle::Sqlite(s), Op::SpendAt { token, exp, now }) => {
                spend_ret(s.try_spend_at(&token_name(token), exp, now))
            }
            (Handle::File(s), Op::Purge { now }) => {
                s.purge_expired(now).map_or(Ret::Unavailable, Ret::Purged)
            }
            (Handle::Sqlite(s), Op::Purge { now }) => {
                s.purge_expired(now).map_or(Ret::Unavailable, Ret::Purged)
            }
            (Handle::File(s), Op::HighWater) => s.high_water().map_or(Ret::Unavailable, Ret::Mark),
            (Handle::Sqlite(s), Op::HighWater) => {
                s.high_water().map_or(Ret::Unavailable, Ret::Mark)
            }
        }
    }
}

/// xorshift64*: deterministic per seed, no dependency.
#[derive(Clone)]
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Rng {
        Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    pub fn below(&mut self, n: u64) -> u64 {
        if n == 0 { 0 } else { self.next_u64() % n }
    }
}

/// Workload shape.
#[derive(Clone, Copy, Debug)]
pub struct Workload {
    pub clients: u32,
    pub ops_per_client: u32,
    pub tokens: u32,
    pub seed: u64,
    /// Every spend of a token carries the same expiry (as with one signed decision per
    /// token id); enables the direct at-most-once check. Otherwise expiries vary, which
    /// exercises the extend path.
    pub fixed_exp: bool,
}

/// What the `i`-th step of a client does: `Some(op)`, or `None` for a restart.
/// Time advances with `i` (25 ms a step) with +-100 ms jitter, so rolled-back clocks,
/// expiries passing mid-run and purges that delete records all occur.
pub fn next_op(w: &Workload, rng: &mut Rng, i: u32) -> Option<Op> {
    let base = 1_000 + 25 * i64::from(i);
    let jitter = i64::try_from(rng.below(201)).unwrap_or(0) - 100;
    let now = base + jitter;
    let token = u32::try_from(rng.below(u64::from(w.tokens.max(1)))).unwrap_or(0);
    let exp_base = 1_150 + 150 * i64::from(token) + i64::try_from(w.seed % 97).unwrap_or(0);
    let exp = if w.fixed_exp {
        exp_base
    } else {
        exp_base + i64::try_from(rng.below(3)).unwrap_or(0) * 120
    };
    match rng.below(100) {
        0..60 => Some(Op::SpendAt { token, exp, now }),
        60..72 => Some(Op::Purge { now }),
        72..94 => Some(Op::HighWater),
        _ => None,
    }
}

/// Run `w` against `backend` with one thread per client; returns the history.
pub fn run(backend: &Backend, w: &Workload) -> Result<Vec<Entry>, String> {
    let rec = Arc::new(Recorder::new());
    let barrier = Arc::new(Barrier::new(usize::try_from(w.clients).unwrap_or(1)));
    let mut threads = Vec::new();
    for c in 0..w.clients {
        let rec = Arc::clone(&rec);
        let barrier = Arc::clone(&barrier);
        let backend = backend.clone();
        let w = *w;
        threads.push(std::thread::spawn(move || -> Result<(), String> {
            let mut rng = Rng::new(w.seed ^ (u64::from(c) << 32) ^ 0xD05);
            let mut h = backend.open().map_err(|e| format!("open: {e:?}"))?;
            barrier.wait();
            for i in 0..w.ops_per_client {
                match next_op(&w, &mut rng, i) {
                    Some(op) => {
                        let id = rec.call(c, op);
                        let r = h.apply(&op);
                        rec.ret(id, r);
                    }
                    None => {
                        drop(h); // restart: a fresh handle, nothing carried over
                        h = backend.open().map_err(|e| format!("reopen: {e:?}"))?;
                    }
                }
            }
            Ok(())
        }));
    }
    for t in threads {
        t.join()
            .map_err(|_| "client thread panicked".to_string())??;
    }
    Ok(rec.history())
}
