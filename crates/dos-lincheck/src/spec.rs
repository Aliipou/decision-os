//! Sequential specification of a durable spent store with a high-water mark.
//!
//! Source of truth: the `SpentStore` contract in `crates/dos-core/src/store.rs`
//! (`try_spend_at`, `high_water`) and `purge_expired` of the file and sqlite backends
//! (design/pep-durable-clock.md, invariants (a)-(c)). Times in the workloads are far
//! below the wall-clock ceiling (`MAX_AHEAD_OF_WALL_MS`), so the ceiling never applies.

use std::collections::BTreeMap;

/// A token, as an index; the store sees `tok-<index>`.
pub type Token = u32;

/// One operation on the store.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Op {
    /// `try_spend_at(tok-<token>, exp, now)`.
    SpendAt { token: Token, exp: i64, now: i64 },
    /// `purge_expired(now)`.
    Purge { now: i64 },
    /// `high_water()`.
    HighWater,
}

/// What an operation returned.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Ret {
    /// `Ok(SpendAt { spend, high_water })`; `first` is `spend == Spend::First`.
    Spend { first: bool, high_water: i64 },
    /// `Ok(n)` from a purge.
    Purged(u64),
    /// `Ok(mark)` from `high_water`.
    Mark(Option<i64>),
    /// Any `Err`: the effect of the call is unknown (it may or may not have happened).
    Unavailable,
}

/// Abstract durable state: the mark and the spent records (token -> stored expiry).
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct State {
    pub mark: Option<i64>,
    pub spent: BTreeMap<Token, i64>,
}

impl State {
    /// Apply `op` atomically; returns the next state and the only correct return value.
    pub fn step(&self, op: &Op) -> (State, Ret) {
        let mut s = self.clone();
        let ret = match *op {
            Op::SpendAt { token, exp, now } => {
                // raise the mark to max(mark, now) in the same atomic step as the spend
                let hw = match s.mark {
                    Some(m) if m >= now => m,
                    _ => now,
                };
                s.mark = Some(hw);
                if hw >= exp {
                    // expired at the mark: nothing created or extended
                    Ret::Spend {
                        first: false,
                        high_water: hw,
                    }
                } else {
                    let first = match s.spent.get_mut(&token) {
                        None => {
                            s.spent.insert(token, exp);
                            true
                        }
                        Some(stored) => {
                            if *stored < exp {
                                *stored = exp; // replay with a later expiry extends
                            }
                            false
                        }
                    };
                    Ret::Spend {
                        first,
                        high_water: hw,
                    }
                }
            }
            Op::Purge { now } => {
                let doomed: Vec<(Token, i64)> = s
                    .spent
                    .iter()
                    .filter(|(_, e)| **e < now)
                    .map(|(t, e)| (*t, *e))
                    .collect();
                if let Some(largest) = doomed.iter().map(|(_, e)| *e).max() {
                    // the mark is raised above every deleted expiry before (atomically
                    // with) the delete: invariant (c)
                    let needed = largest.saturating_add(1);
                    if s.mark.is_none_or(|m| m < needed) {
                        s.mark = Some(needed);
                    }
                }
                for (t, _) in &doomed {
                    s.spent.remove(t);
                }
                Ret::Purged(u64::try_from(doomed.len()).unwrap_or(u64::MAX))
            }
            Op::HighWater => Ret::Mark(s.mark),
        };
        (s, ret)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spend_once_then_replay_then_purge_then_expired() {
        let s0 = State::default();
        let (s1, r1) = s0.step(&Op::SpendAt {
            token: 1,
            exp: 100,
            now: 10,
        });
        assert_eq!(
            r1,
            Ret::Spend {
                first: true,
                high_water: 10
            }
        );
        let (s2, r2) = s1.step(&Op::SpendAt {
            token: 1,
            exp: 100,
            now: 5,
        });
        assert_eq!(
            r2,
            Ret::Spend {
                first: false,
                high_water: 10
            }
        );
        let (s3, r3) = s2.step(&Op::Purge { now: 101 });
        assert_eq!(r3, Ret::Purged(1));
        assert_eq!(s3.mark, Some(101));
        // RT-4: replay with the old now after the purge is refused at the mark
        let (_, r4) = s3.step(&Op::SpendAt {
            token: 1,
            exp: 100,
            now: 10,
        });
        assert_eq!(
            r4,
            Ret::Spend {
                first: false,
                high_water: 101
            }
        );
    }
}
