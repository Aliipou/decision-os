//! DOS-P01/A05: linearizability of the durable spent stores under concurrent spend /
//! purge / mark / restart, checked with the WGL checker against the sequential spec;
//! and the checker's self-test (it must reject the broken doubles and hand-made
//! violations, and accept the model store).
//!
//! Scale: `DOS_LIN_RUNS` (default 12) histories per backend and mode.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use dos_lincheck::checker::{Verdict, at_most_once, check, explain};
use dos_lincheck::doubles::{CheckThenSetStore, MarkLaggingStore, ModelStore};
use dos_lincheck::history::Entry;
use dos_lincheck::spec::{Op, Ret};
use dos_lincheck::workload::{Backend, Workload, run};
use std::path::PathBuf;
use std::sync::Arc;

const BUDGET: u64 = 20_000_000;

fn runs() -> u64 {
    std::env::var("DOS_LIN_RUNS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(12)
}

fn scratch(name: &str, seed: u64) -> PathBuf {
    let d = std::env::temp_dir().join(format!("dos-lin-{name}-{}-{seed}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn workload(seed: u64, fixed_exp: bool) -> Workload {
    Workload {
        clients: 4,
        ops_per_client: 30,
        tokens: 4,
        seed,
        fixed_exp,
    }
}

struct Stats {
    histories: u64,
    ops: usize,
    firsts: usize,
    expired_refusals: usize,
    purged: u64,
    unavailable: usize,
}

fn stats(all: &[Vec<Entry>]) -> Stats {
    let mut s = Stats {
        histories: all.len() as u64,
        ops: 0,
        firsts: 0,
        expired_refusals: 0,
        purged: 0,
        unavailable: 0,
    };
    for h in all {
        s.ops += h.len();
        for e in h {
            match (e.op, e.ret) {
                (_, Some((_, Ret::Unavailable))) => s.unavailable += 1,
                (_, Some((_, Ret::Spend { first: true, .. }))) => s.firsts += 1,
                (Op::SpendAt { exp, .. }, Some((_, Ret::Spend { high_water, .. })))
                    if high_water >= exp =>
                {
                    s.expired_refusals += 1
                }
                (_, Some((_, Ret::Purged(n)))) => s.purged += n,
                _ => {}
            }
        }
    }
    s
}

/// Run `runs()` workloads on fresh stores of `kind`, check every history.
fn check_backend(kind: &str, fixed_exp: bool) {
    let mut all = Vec::new();
    for seed in 0..runs() {
        let dir = scratch(&format!("{kind}-{fixed_exp}"), seed);
        let backend = match kind {
            "file" => Backend::File(dir.join("spent")),
            "sqlite" => Backend::Sqlite(dir.join("spent.db")),
            "model" => Backend::Double(Arc::new(ModelStore::default())),
            _ => unreachable!(),
        };
        let h = run(&backend, &workload(seed, fixed_exp)).unwrap();
        let v = check(&h, BUDGET);
        assert!(
            v.is_linearizable(),
            "{kind} seed {seed}: {}\nhistory: {h:#?}",
            explain(&h, &v)
        );
        if fixed_exp {
            at_most_once(&h).unwrap_or_else(|e| panic!("{kind} seed {seed}: {e}"));
        }
        all.push(h);
        let _ = std::fs::remove_dir_all(&dir);
    }
    let s = stats(&all);
    println!(
        "LIN-EVIDENCE backend={kind} fixed_exp={fixed_exp} histories={} ops={} first={} expired_refusals={} purged={} unavailable={} verdict=all-linearizable",
        s.histories, s.ops, s.firsts, s.expired_refusals, s.purged, s.unavailable
    );
    // non-vacuity: the workload really spent, refused at the mark, and purged
    assert!(
        s.firsts > 0 && s.expired_refusals > 0 && s.purged > 0,
        "vacuous workload"
    );
}

#[test]
fn file_store_histories_are_linearizable() {
    check_backend("file", true);
}

#[test]
fn file_store_histories_with_extends_are_linearizable() {
    check_backend("file", false);
}

#[test]
fn sqlite_store_histories_are_linearizable() {
    check_backend("sqlite", true);
}

#[test]
fn sqlite_store_histories_with_extends_are_linearizable() {
    check_backend("sqlite", false);
}

#[test]
fn self_test_model_store_is_accepted() {
    check_backend("model", true);
    check_backend("model", false);
}

/// The broken double must be caught: by the checker on some history, and the checker
/// must agree with the direct at-most-once check wherever that one fires.
#[test]
fn self_test_check_then_set_store_is_rejected() {
    let mut rejected = 0;
    let mut double_first = 0;
    for seed in 0..40 {
        let backend = Backend::Double(Arc::new(CheckThenSetStore::default()));
        let w = Workload {
            clients: 6,
            ops_per_client: 25,
            tokens: 2,
            seed,
            fixed_exp: true,
        };
        let h = run(&backend, &w).unwrap();
        let v = check(&h, BUDGET);
        let dup = at_most_once(&h).is_err();
        if dup {
            double_first += 1;
            assert!(
                !v.is_linearizable(),
                "checker accepted a double First: {}",
                explain(&h, &v)
            );
        }
        if let Verdict::Violation { .. } = v {
            rejected += 1;
            if rejected == 1 {
                println!(
                    "SELFTEST-CTS first rejection (seed {seed}):\n{}",
                    explain(&h, &v)
                );
            }
        }
        assert!(
            !matches!(v, Verdict::Inconclusive { .. }),
            "budget exhausted"
        );
    }
    println!("SELFTEST-CTS histories=40 rejected={rejected} double_first={double_first}");
    assert!(
        rejected > 0,
        "checker never rejected the non-atomic check-then-set store"
    );
}

#[test]
fn self_test_lost_mark_raise_is_rejected() {
    let mut rejected = 0;
    for seed in 0..40 {
        let backend = Backend::Double(Arc::new(MarkLaggingStore::default()));
        let h = run(&backend, &workload(seed, true)).unwrap();
        let v = check(&h, BUDGET);
        assert!(
            !matches!(v, Verdict::Inconclusive { .. }),
            "budget exhausted"
        );
        if !v.is_linearizable() {
            rejected += 1;
        }
    }
    println!("SELFTEST-MARK histories=40 rejected={rejected}");
    assert!(rejected > 0, "checker never rejected the lost-mark store");
}

fn e(client: u32, op: Op, call: u64, ret: Option<(u64, Ret)>) -> Entry {
    Entry {
        client,
        op,
        call,
        ret,
    }
}

const SPEND: Op = Op::SpendAt {
    token: 1,
    exp: 100,
    now: 10,
};
const FIRST: Ret = Ret::Spend {
    first: true,
    high_water: 10,
};
const AGAIN: Ret = Ret::Spend {
    first: false,
    high_water: 10,
};

#[test]
fn self_test_hand_made_histories() {
    // two overlapping spends both First: not linearizable
    let h = vec![
        e(0, SPEND, 0, Some((3, FIRST))),
        e(1, SPEND, 1, Some((2, FIRST))),
    ];
    assert!(!check(&h, BUDGET).is_linearizable());
    // overlapping: one First, one AlreadySpent: linearizable either way round
    let h = vec![
        e(0, SPEND, 0, Some((3, AGAIN))),
        e(1, SPEND, 1, Some((2, FIRST))),
    ];
    assert!(check(&h, BUDGET).is_linearizable());
    // sequential AlreadySpent before the First: violates real-time order
    let h = vec![
        e(0, SPEND, 0, Some((1, AGAIN))),
        e(1, SPEND, 2, Some((3, FIRST))),
    ];
    assert!(!check(&h, BUDGET).is_linearizable());
    // RT-4 shape: purge returned 1 (raising the mark to 101), then a spend with the old
    // now is First again: not linearizable
    let h = vec![
        e(0, SPEND, 0, Some((1, FIRST))),
        e(0, Op::Purge { now: 101 }, 2, Some((3, Ret::Purged(1)))),
        e(1, SPEND, 4, Some((5, FIRST))),
    ];
    assert!(!check(&h, BUDGET).is_linearizable());
    // the mark must not go backwards between non-overlapping calls
    let h = vec![
        e(
            0,
            Op::SpendAt {
                token: 2,
                exp: 100,
                now: 50,
            },
            0,
            Some((
                1,
                Ret::Spend {
                    first: true,
                    high_water: 50,
                },
            )),
        ),
        e(1, Op::HighWater, 2, Some((3, Ret::Mark(Some(10))))),
    ];
    assert!(!check(&h, BUDGET).is_linearizable());
    // a refusal at a mark nobody raised: not linearizable
    let h = vec![e(
        0,
        SPEND,
        0,
        Some((
            1,
            Ret::Spend {
                first: false,
                high_water: 100,
            },
        )),
    )];
    assert!(!check(&h, BUDGET).is_linearizable());
    // a crashed (pending) First may or may not have happened
    let h = vec![e(0, SPEND, 0, None), e(1, SPEND, 1, Some((2, AGAIN)))];
    assert!(check(&h, BUDGET).is_linearizable());
    let h = vec![e(0, SPEND, 0, None), e(1, SPEND, 1, Some((2, FIRST)))];
    assert!(check(&h, BUDGET).is_linearizable());
    // an Unavailable spend that did take effect explains a later AlreadySpent
    let h = vec![
        e(0, SPEND, 0, Some((1, Ret::Unavailable))),
        e(1, SPEND, 2, Some((3, AGAIN))),
    ];
    assert!(check(&h, BUDGET).is_linearizable());
    // ... but nothing explains a second First after a completed one
    let h = vec![
        e(0, SPEND, 0, Some((1, FIRST))),
        e(1, SPEND, 2, Some((3, Ret::Unavailable))),
        e(2, SPEND, 4, Some((5, FIRST))),
    ];
    assert!(!check(&h, BUDGET).is_linearizable());
    println!("SELFTEST-HAND 10 hand-made histories classified as expected");
}
