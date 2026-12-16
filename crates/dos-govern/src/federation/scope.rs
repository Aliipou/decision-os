//! Nested scopes (J8-19): a child scope's rights floor contains its parent's, and a root's
//! contains the core floor (every right op). A local rule may waive only what is not on
//! the floor. Theorems: `child_floor_contains_ancestor`, `local_rule_cannot_lower_floor`.

use std::collections::{BTreeMap, BTreeSet};

use dos_core::canon::Value;

use crate::GovError;
use crate::json::{self, obj, s, unum};
use crate::policy::{ALL_RIGHTS, Op};
use crate::sig::sha256;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scope {
    pub id: u64,
    pub parent: Option<u64>,
    pub floor: BTreeSet<Op>,
}

#[derive(Clone, Debug, Default)]
pub struct ScopeTree {
    scopes: BTreeMap<u64, Scope>,
}

impl ScopeTree {
    pub fn new() -> ScopeTree {
        ScopeTree::default()
    }

    pub fn add(&mut self, s: Scope) -> Result<(), GovError> {
        if self.scopes.contains_key(&s.id) {
            return Err(GovError::DuplicateScope);
        }
        let required: BTreeSet<Op> = match s.parent {
            None => ALL_RIGHTS.into_iter().map(Op::Right).collect(),
            Some(p) => self
                .scopes
                .get(&p)
                .ok_or(GovError::UnknownScope)?
                .floor
                .clone(),
        };
        if !required.is_subset(&s.floor) {
            return Err(GovError::FloorLowered);
        }
        self.scopes.insert(s.id, s);
        Ok(())
    }

    pub fn get(&self, id: u64) -> Option<&Scope> {
        self.scopes.get(&id)
    }

    /// The chain from `id` to its root, leaf first.
    pub fn chain(&self, id: u64) -> Result<Vec<&Scope>, GovError> {
        let mut out = Vec::new();
        let mut cur = Some(id);
        while let Some(c) = cur {
            let s = self.scopes.get(&c).ok_or(GovError::UnknownScope)?;
            if out.len() > self.scopes.len() {
                return Err(GovError::UnknownScope);
            }
            out.push(s);
            cur = s.parent;
        }
        Ok(out)
    }

    /// A local rule of scope `id` waiving `op` (for its members) is admissible only if no
    /// scope on the chain has `op` on its floor.
    pub fn check_waiver(&self, id: u64, op: Op) -> Result<(), GovError> {
        if self.chain(id)?.iter().any(|s| s.floor.contains(&op)) {
            return Err(GovError::FloorRight);
        }
        Ok(())
    }

    /// SHA-256 of the scope's floor (JCS), carried in the handshake hello.
    pub fn floor_hash(&self, id: u64) -> Result<[u8; 32], GovError> {
        let sc = self.scopes.get(&id).ok_or(GovError::UnknownScope)?;
        let v = obj(vec![
            (
                "floor",
                Value::Array(sc.floor.iter().map(|o| json::s(&o.wire())).collect()),
            ),
            ("format", s("dos-floor/v1")),
            ("scope", unum(id)),
        ]);
        Ok(sha256(&json::jcs(&v)?))
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
mod tests {
    use super::*;
    use crate::policy::{Matter, RightOp};

    fn rights() -> BTreeSet<Op> {
        ALL_RIGHTS.into_iter().map(Op::Right).collect()
    }

    #[test]
    fn only_tighten() {
        let mut t = ScopeTree::new();
        let mut short = rights();
        short.remove(&Op::Right(RightOp::Spend));
        assert_eq!(
            t.add(Scope {
                id: 1,
                parent: None,
                floor: short.clone()
            }),
            Err(GovError::FloorLowered)
        );
        t.add(Scope {
            id: 1,
            parent: None,
            floor: rights(),
        })
        .unwrap();
        let mut tighter = rights();
        tighter.insert(Op::Matter(Matter::Schedule));
        t.add(Scope {
            id: 2,
            parent: Some(1),
            floor: tighter.clone(),
        })
        .unwrap();
        // a grandchild cannot drop what its parent added
        assert_eq!(
            t.add(Scope {
                id: 3,
                parent: Some(2),
                floor: rights()
            }),
            Err(GovError::FloorLowered)
        );
        assert_eq!(
            t.add(Scope {
                id: 3,
                parent: Some(9),
                floor: tighter.clone()
            }),
            Err(GovError::UnknownScope)
        );
        assert_eq!(
            t.add(Scope {
                id: 2,
                parent: Some(1),
                floor: tighter
            }),
            Err(GovError::DuplicateScope)
        );
        assert_eq!(
            t.check_waiver(2, Op::Matter(Matter::Schedule)),
            Err(GovError::FloorRight)
        );
        assert_eq!(
            t.check_waiver(2, Op::Right(RightOp::Disclose)),
            Err(GovError::FloorRight)
        );
        assert_eq!(t.check_waiver(1, Op::Matter(Matter::Schedule)), Ok(()));
        assert_ne!(t.floor_hash(1).unwrap(), t.floor_hash(2).unwrap());
    }
}
