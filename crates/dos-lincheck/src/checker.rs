//! Wing-Gong linearizability checking with Lowe's memoisation (the WGL algorithm that
//! Porcupine and Knossos implement), against [`crate::spec::State::step`].
//!
//! A history is linearizable iff there is a total order of its operations that (1)
//! respects real time (if `a` returned before `b` was invoked, `a` comes first) and (2)
//! replayed through the sequential spec yields exactly the recorded return values.
//!
//! - A *pending* operation (the caller was killed inside it) may be linearized at any
//!   point after its invocation, or never.
//! - An operation that returned `Unavailable` has an unknown effect: it may be
//!   linearized between its invocation and its return (with whatever the spec returns),
//!   or dropped.
//!
//! Search: repeatedly pick an un-linearized operation invoked before the earliest return
//! among the un-linearized ones (a "minimal" operation), apply it, recurse; a visited
//! `(linearized set, state)` pair is never explored twice. The search is exact; a node
//! budget turns a pathological history into `Inconclusive` (reported as a failure by
//! the tests, never as a pass).

use crate::history::Entry;
use crate::spec::{Op, Ret, State, Token};
use std::collections::{HashMap, HashSet};

#[derive(Debug)]
pub enum Verdict {
    /// A witness order (indices into the history).
    Linearizable { order: Vec<usize> },
    /// No linearization exists. `prefix` is the longest linearizable prefix found,
    /// `state` the spec state after it and `blocked` the operations none of which can
    /// be linearized next.
    Violation {
        prefix: Vec<usize>,
        state: State,
        blocked: Vec<usize>,
    },
    /// The node budget ran out.
    Inconclusive { explored: u64 },
}

impl Verdict {
    pub fn is_linearizable(&self) -> bool {
        matches!(self, Verdict::Linearizable { .. })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// Returned a value: must be linearized with exactly that value.
    Certain(Ret),
    /// Returned `Unavailable`: apply (any value) or drop, before its return.
    Unknown,
    /// Never returned: apply (any value) after its invocation, or never.
    Pending,
}

struct Search<'a> {
    h: &'a [Entry],
    kinds: Vec<Kind>,
    ret_time: Vec<u64>,
    seen: HashSet<(Vec<u64>, State)>,
    explored: u64,
    budget: u64,
    best: (Vec<usize>, State, Vec<usize>),
}

fn bit(done: &[u64], i: usize) -> bool {
    done.get(i / 64)
        .is_some_and(|w| w & (1u64 << (i % 64)) != 0)
}

fn set_bit(done: &mut [u64], i: usize) {
    if let Some(w) = done.get_mut(i / 64) {
        *w |= 1u64 << (i % 64);
    }
}

enum Step {
    Found,
    Dead,
    Budget,
}

impl Search<'_> {
    fn complete(&self, done: &[u64]) -> bool {
        (0..self.h.len()).all(|i| bit(done, i) || matches!(self.kinds.get(i), Some(Kind::Pending)))
    }

    fn dfs(&mut self, state: &State, done: &mut Vec<u64>, order: &mut Vec<usize>) -> Step {
        if self.complete(done) {
            return Step::Found;
        }
        self.explored = self.explored.saturating_add(1);
        if self.explored > self.budget {
            return Step::Budget;
        }
        if !self.seen.insert((done.clone(), state.clone())) {
            return Step::Dead;
        }
        let min_ret = (0..self.h.len())
            .filter(|&i| !bit(done, i))
            .filter_map(|i| self.ret_time.get(i).copied())
            .min()
            .unwrap_or(u64::MAX);
        let candidates: Vec<usize> = (0..self.h.len())
            .filter(|&i| !bit(done, i))
            .filter(|&i| self.h.get(i).is_some_and(|e| e.call < min_ret))
            .collect();
        for &c in &candidates {
            let (Some(entry), Some(kind)) = (self.h.get(c), self.kinds.get(c).copied()) else {
                continue;
            };
            let (next, got) = state.step(&entry.op);
            let apply = match kind {
                Kind::Certain(want) => got == want,
                Kind::Unknown | Kind::Pending => true,
            };
            let mut tries: Vec<Option<State>> = Vec::new();
            if apply {
                tries.push(Some(next));
            }
            if kind == Kind::Unknown {
                tries.push(None); // dropped: no effect
            }
            for t in tries {
                set_bit(done, c);
                order.push(c);
                let r = match &t {
                    Some(s) => self.dfs(s, done, order),
                    None => self.dfs(state, done, order),
                };
                match r {
                    Step::Found | Step::Budget => return r,
                    Step::Dead => {}
                }
                order.pop();
                if let Some(w) = done.get_mut(c / 64) {
                    *w &= !(1u64 << (c % 64));
                }
            }
        }
        if order.len() >= self.best.0.len() {
            self.best = (order.clone(), state.clone(), candidates);
        }
        Step::Dead
    }
}

/// Check `history` against the spec from the empty state.
pub fn check(history: &[Entry], budget: u64) -> Verdict {
    check_from(history, State::default(), budget)
}

/// Check `history` against the spec from `init`.
pub fn check_from(history: &[Entry], init: State, budget: u64) -> Verdict {
    let kinds: Vec<Kind> = history
        .iter()
        .map(|e| match e.ret {
            None => Kind::Pending,
            Some((_, Ret::Unavailable)) => Kind::Unknown,
            Some((_, r)) => Kind::Certain(r),
        })
        .collect();
    let ret_time: Vec<u64> = history
        .iter()
        .map(|e| e.ret.map_or(u64::MAX, |(t, _)| t))
        .collect();
    let mut s = Search {
        h: history,
        kinds,
        ret_time,
        seen: HashSet::new(),
        explored: 0,
        budget,
        best: (Vec::new(), init.clone(), Vec::new()),
    };
    let mut done = vec![0u64; history.len().div_ceil(64).max(1)];
    let mut order = Vec::new();
    match s.dfs(&init, &mut done, &mut order) {
        Step::Found => Verdict::Linearizable { order },
        Step::Budget => Verdict::Inconclusive {
            explored: s.explored,
        },
        Step::Dead => Verdict::Violation {
            prefix: s.best.0,
            state: s.best.1,
            blocked: s.best.2,
        },
    }
}

/// Direct U-ONCE check, valid when every spend of a token carries the same expiry: no
/// token is returned `First` twice (a completed `First`; a pending call counts if the
/// caller observed it, which it did not).
pub fn at_most_once(history: &[Entry]) -> Result<(), String> {
    let mut firsts: HashMap<Token, Vec<usize>> = HashMap::new();
    for (i, e) in history.iter().enumerate() {
        if let (Op::SpendAt { token, .. }, Some((_, Ret::Spend { first: true, .. }))) =
            (e.op, e.ret)
        {
            firsts.entry(token).or_default().push(i);
        }
    }
    match firsts.into_iter().find(|(_, v)| v.len() > 1) {
        Some((t, v)) => Err(format!(
            "token {t} spent First {} times: entries {v:?}",
            v.len()
        )),
        None => Ok(()),
    }
}

/// Human-readable explanation of a verdict for test failure messages.
pub fn explain(history: &[Entry], v: &Verdict) -> String {
    match v {
        Verdict::Linearizable { order } => format!("linearizable ({} ops)", order.len()),
        Verdict::Inconclusive { explored } => format!("INCONCLUSIVE after {explored} nodes"),
        Verdict::Violation {
            prefix,
            state,
            blocked,
        } => {
            let mut s = format!(
                "NOT LINEARIZABLE: longest prefix {} of {} ops; spec state after it: {state:?}\n",
                prefix.len(),
                history.len()
            );
            for &b in blocked {
                if let Some(e) = history.get(b) {
                    let (_, want) = state.step(&e.op);
                    s.push_str(&format!(
                        "  blocked #{b} client {} {:?} recorded {:?}, spec says {want:?}\n",
                        e.client, e.op, e.ret
                    ));
                }
            }
            s
        }
    }
}
