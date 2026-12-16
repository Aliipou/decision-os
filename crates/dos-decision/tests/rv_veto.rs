//! Reviewer tests (rv-veto). Each should pass once the named issue is fixed.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use dos_core::canon::Value;
use dos_core::sign::SigningKey;
use dos_core::verdict::Verdict;
use dos_decision::floor::alert::MemoryAlerts;
use dos_decision::floor::resolve::{Approval, Vote};
use dos_decision::floor::table::{EffectTable, seal_table, verify_table};
use dos_decision::floor::{
    ConsentKind, ConsentRecord, Floor, FloorInput, FloorOutcome, FloorReason, PartyRegistry,
    PartyStatus,
};
use std::collections::BTreeMap;

const TABLE: &str = include_str!("../../dos-decision/tests/vectors/floor_table.json");
const T2: &str = r#"{"v":1,"version":1,"tools":{
 "a/first":{"class":"reversible","floor":false,"rights":[],"parties":["owner"],"tags":["s1"]},
 "a/second":{"class":"reversible","floor":false,"rights":[],"parties":["to"],"tags":["s2"]}},
 "compositions":[{"name":"c","steps":["s1","s2"],"bind":"session","window_ms":60000}]}"#;

fn key() -> SigningKey {
    SigningKey::from_bytes(&[7u8; 32])
}
fn tbl(s: &str) -> EffectTable {
    let sealed = seal_table(s.as_bytes(), &key()).unwrap();
    verify_table(&sealed, &key().verifying_key(), 0).unwrap()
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
fn go<R: PartyRegistry>(
    f: &Floor<'_, R, MemoryAlerts>,
    tool: (&str, &str),
    a: Option<&Value>,
    session: &str,
    now: i64,
    consents: &[ConsentRecord],
) -> FloorOutcome {
    f.decide(&FloorInput {
        server: tool.0,
        tool: tool.1,
        args: a,
        actor: "agent",
        principal: "alice",
        operator: "op",
        session,
        action_fp: "fp-1",
        now_ms: now,
        consents,
        claims: &[],
        appointments: &[],
    })
}
fn cons(p: &str, k: ConsentKind, at: i64) -> ConsentRecord {
    ConsentRecord {
        person: p.into(),
        action_fp: "fp-1".into(),
        kind: k,
        given_ms: at,
    }
}

/// F1: stale sessions are never pruned, so 4096 one-call sessions lock the ledger forever.
#[test]
fn expired_sessions_do_not_lock_the_ledger() {
    let t = tbl(TABLE);
    let r = reg(&["alice"]);
    let al = MemoryAlerts::new();
    let f = Floor::new(&t, &r, &al);
    for i in 0..4096 {
        let o = go(
            &f,
            ("notes", "write_own"),
            None,
            &format!("s{i}"),
            1000,
            &[],
        );
        assert_eq!(o.verdict, Verdict::Allow);
    }
    // ten years later every window has long expired
    let o = go(
        &f,
        ("notes", "write_own"),
        None,
        "fresh",
        1000 + 315_360_000_000,
        &[],
    );
    assert_eq!(o.verdict, Verdict::Allow, "got {:?}", o.reason);
}

/// F2: a consent_missing DEFER that resolves to ALLOW skips the facilitation row.
#[test]
fn resolved_defer_does_not_bypass_facilitation() {
    let t = tbl(T2);
    let r = reg(&["alice", "U", "T"]);
    let al = MemoryAlerts::new();
    let f = Floor::new(&t, &r, &al);
    let a1 = args(&[("owner", "U")]);
    let c_u = [cons("U", ConsentKind::Explicit, 1)];
    assert_eq!(
        go(&f, ("a", "first"), Some(&a1), "s", 1000, &c_u).verdict,
        Verdict::Allow
    );
    let a2 = args(&[("to", "T")]);
    let o = go(&f, ("a", "second"), Some(&a2), "s", 2000, &[]);
    assert_eq!(o.reason, FloorReason::ConsentMissing);
    // with T's consent the same call is a facilitation chain affecting U
    let o2 = go(
        &f,
        ("a", "second"),
        Some(&a2),
        "s",
        2000,
        &[cons("T", ConsentKind::Standing, 1)],
    );
    assert_eq!(o2.reason, FloorReason::Facilitation);
    let case = o.case.unwrap();
    let votes = [
        Approval {
            by: "alice".into(),
            vote: Vote::Approve,
        },
        Approval {
            by: "T".into(),
            vote: Vote::Approve,
        },
    ];
    assert_ne!(
        format!("{:?}", case.resolve(&votes)),
        "Allow",
        "U never asked"
    );
}

/// F3: consent is judged against the high-water clock, not the call's own time.
#[test]
fn consent_not_prior_to_call_time_is_refused_even_after_a_later_call() {
    let t = tbl(TABLE);
    let r = reg(&["alice", "bob"]);
    let al = MemoryAlerts::new();
    let f = Floor::new(&t, &r, &al);
    go(&f, ("notes", "write_own"), None, "other", 5000, &[]);
    let a = args(&[("owner", "bob")]);
    let cs = [
        cons("alice", ConsentKind::Explicit, 1000),
        cons("bob", ConsentKind::Explicit, 1000),
    ];
    let o = go(&f, ("fs", "shred_only_copy"), Some(&a), "s", 1000, &cs);
    assert_eq!(
        o.verdict,
        Verdict::Deny,
        "consent at the call instant is not prior"
    );
}

/// F4: an empty session id turns a floor effect into DENY(bad_input) with no hard-stop alert.
#[test]
fn floor_effect_with_empty_session_still_alerts() {
    let t = tbl(TABLE);
    let r = reg(&["alice"]);
    let al = MemoryAlerts::new();
    let f = Floor::new(&t, &r, &al);
    let a = args(&[("target", "bob")]);
    let o = go(&f, ("robot", "apply_force_lethal"), Some(&a), "", 1000, &[]);
    assert_eq!(o.verdict, Verdict::Deny);
    assert_eq!(al.all().len(), 1, "hard-stop attempt left no alert");
}

/// F5 (spec gap): a subject-bound chain split across session ids is not detected.
#[test]
fn subject_chain_split_across_sessions_is_detected() {
    let t = tbl(TABLE);
    let r = reg(&["alice", "bob"]);
    let al = MemoryAlerts::new();
    let f = Floor::new(&t, &r, &al);
    let a1 = args(&[("owner", "bob")]);
    let a2 = args(&[("payee", "bob")]);
    let c = [cons("bob", ConsentKind::Standing, 1)];
    assert_eq!(
        go(&f, ("fs", "read_secret"), Some(&a1), "sA", 1000, &c).verdict,
        Verdict::Allow
    );
    let o = go(&f, ("pay", "refund_transfer"), Some(&a2), "sB", 2000, &c);
    assert_eq!(o.reason, FloorReason::Facilitation);
}
