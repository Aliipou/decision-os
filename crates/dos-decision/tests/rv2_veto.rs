//! Round-2 review of `ws/veto` (b3b3a9c). Each test fails on the current code.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;

use dos_core::canon::Value;
use dos_core::sign::SigningKey;
use dos_core::verdict::Verdict;
use dos_decision::floor::alert::MemoryAlerts;
use dos_decision::floor::facilitation::MAX_ENTRIES;
use dos_decision::floor::resolve::{Approval, Vote};
use dos_decision::floor::table::{EffectTable, seal_table, verify_table};
use dos_decision::floor::{
    ConsentKind, ConsentRecord, Floor, FloorInput, FloorReason, PartyRegistry, PartyStatus,
};

fn tbl(s: &str) -> EffectTable {
    let k = SigningKey::from_bytes(&[7u8; 32]);
    let sealed = seal_table(s.as_bytes(), &k).unwrap();
    verify_table(&sealed, &k.verifying_key(), 0).unwrap()
}

struct Reg(BTreeMap<String, PartyStatus>);
impl PartyRegistry for Reg {
    fn status(&self, p: &str) -> PartyStatus {
        self.0.get(p).copied().unwrap_or(PartyStatus::Unknown)
    }
}
fn reg(p: &[&str]) -> Reg {
    Reg(p
        .iter()
        .map(|k| ((*k).to_string(), PartyStatus::Registered))
        .collect())
}
fn args(p: &[(&str, &str)]) -> Value {
    Value::Object(
        p.iter()
            .map(|(k, v)| ((*k).into(), Value::String((*v).into())))
            .collect(),
    )
}
fn cons(p: &str, fp: &str) -> ConsentRecord {
    ConsentRecord {
        person: p.into(),
        action_fp: fp.into(),
        kind: ConsentKind::Explicit,
        given_ms: 1,
    }
}
fn yes(by: &str) -> Approval {
    Approval {
        by: by.into(),
        vote: Vote::Approve,
    }
}
#[allow(clippy::too_many_arguments)]
fn inp<'a>(
    tool: (&'a str, &'a str),
    a: &'a Value,
    consents: &'a [ConsentRecord],
    fp: &'a str,
    now: i64,
) -> FloorInput<'a> {
    FloorInput {
        server: tool.0,
        tool: tool.1,
        args: Some(a),
        actor: "agent",
        principal: "alice",
        operator: "op",
        session: "s",
        action_fp: fp,
        now_ms: now,
        consents,
        claims: &[],
        appointments: &[],
    }
}

/// Two compositions complete on the same call, affecting different people. `check` returns
/// the first only, so after the first one's parties agree the second one's party is never
/// asked: the resolved call is ALLOWed.
const TWO: &str = r#"{"v":1,"version":1,"tools":{
 "a/mid":{"class":"reversible","floor":false,"rights":[],"parties":["x"],"tags":["s0"]},
 "a/first":{"class":"reversible","floor":false,"rights":[],"parties":["owner"],"tags":["s1"]},
 "a/last":{"class":"reversible","floor":false,"rights":[],"parties":["to"],"tags":["s2"]}},
 "compositions":[
  {"name":"c1","steps":["s0","s2"],"bind":"session","window_ms":60000},
  {"name":"c2","steps":["s1","s2"],"bind":"session","window_ms":60000}]}"#;

#[test]
fn rv2_second_completing_composition_is_hidden_by_the_first() {
    let t = tbl(TWO);
    let r = reg(&["alice", "U0", "U1", "T"]);
    let al = MemoryAlerts::new();
    let f = Floor::new(&t, &r, &al);
    let a0 = args(&[("x", "U0")]);
    let c0 = [cons("U0", "fp-0")];
    assert_eq!(
        f.decide(&inp(("a", "mid"), &a0, &c0, "fp-0", 1000)).verdict,
        Verdict::Allow
    );
    let a1 = args(&[("owner", "U1")]);
    let c1 = [cons("U1", "fp-1")];
    assert_eq!(
        f.decide(&inp(("a", "first"), &a1, &c1, "fp-1", 1100)).verdict,
        Verdict::Allow
    );
    let a2 = args(&[("to", "T")]);
    let c2 = [cons("T", "fp-2")];
    let call = inp(("a", "last"), &a2, &c2, "fp-2", 2000);
    let o = f.decide(&call);
    assert_eq!(o.reason, FloorReason::Facilitation);
    let case = o.case.unwrap();
    // Both compositions complete; U1 is affected by c2 but is not named, so nobody asks U1.
    let done = f.decide_resolved(&call, &case, &[yes("alice"), yes("T"), yes("U0")]);
    assert_ne!(
        done.verdict,
        Verdict::Allow,
        "c2 (affecting U1) completes too, but U1 was never asked: {:?}",
        done.reason
    );
}

/// At the cap a tagged call must DEFER `ledger_full`, but a resolved composition call whose
/// parties all agreed skips the cap test and is recorded past MAX_ENTRIES.
const T2: &str = r#"{"v":1,"version":1,"tools":{
 "a/first":{"class":"reversible","floor":false,"rights":[],"parties":["owner"],"tags":["s1"]},
 "a/second":{"class":"reversible","floor":false,"rights":[],"parties":["to"],"tags":["s2"]}},
 "compositions":[{"name":"c","steps":["s1","s2"],"bind":"session","window_ms":60000}]}"#;

#[test]
fn rv2_resolved_call_at_the_cap_must_not_allow() {
    let t = tbl(T2);
    let r = reg(&["alice", "U", "T"]);
    let al = MemoryAlerts::new();
    let f = Floor::new(&t, &r, &al);
    let a1 = args(&[("owner", "U")]);
    let c1 = [cons("U", "fp-1")];
    for _ in 0..MAX_ENTRIES {
        assert_eq!(
            f.decide(&inp(("a", "first"), &a1, &c1, "fp-1", 1000)).verdict,
            Verdict::Allow
        );
    }
    assert_eq!(f.ledger_total(), MAX_ENTRIES);
    let a2 = args(&[("to", "T")]);
    let call = inp(("a", "second"), &a2, &[], "fp-2", 2000);
    let o = f.decide(&call);
    assert_eq!(o.verdict, Verdict::Defer);
    let case = o.case.unwrap();
    let done = f.decide_resolved(&call, &case, &[yes("alice"), yes("T"), yes("U")]);
    assert_ne!(
        done.verdict,
        Verdict::Allow,
        "a principal at its cap must DEFER ledger_full, got ALLOW"
    );
    assert!(f.ledger_total() <= MAX_ENTRIES, "{}", f.ledger_total());
}
