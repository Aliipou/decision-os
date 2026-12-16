//! Fixes for the independent review of `ws/veto` (V1 to V5 and the lower items). The
//! reviewer's own tests are `rv_veto.rs`; these cover the rest of each fix.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};

use dos_core::canon::Value;
use dos_core::sign::SigningKey;
use dos_core::verdict::Verdict;
use dos_decision::floor::alert::{HardStop, MemoryAlerts};
use dos_decision::floor::facilitation::MAX_ENTRIES;
use dos_decision::floor::resolve::{Appointment, Approval, DeferCase, Resolution, Vote};
use dos_decision::floor::table::{
    EffectTable, Pin, TableError, seal_table, verify_table, verify_table_pinned,
};
use dos_decision::floor::{
    ConsentKind, ConsentRecord, Floor, FloorInput, FloorOutcome, FloorReason, PartyRegistry,
    PartyStatus,
};
use dos_decision::{
    Call, Decision, FixedEnv, Flavor, ToolKind, classify_tool, classify_tool_strict, evaluate,
    evaluate_strict, parse_policy,
};

const TABLE: &str = include_str!("vectors/floor_table.json");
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

struct C<'a> {
    tool: (&'a str, &'a str),
    args: Option<Value>,
    principal: &'a str,
    session: &'a str,
    fp: &'a str,
    now: i64,
    consents: Vec<ConsentRecord>,
    appointments: Vec<Appointment>,
}

fn c(tool: (&'static str, &'static str)) -> C<'static> {
    C {
        tool,
        args: None,
        principal: "alice",
        session: "s",
        fp: "fp-1",
        now: 1000,
        consents: Vec::new(),
        appointments: Vec::new(),
    }
}

fn input<'a>(x: &'a C<'a>) -> FloorInput<'a> {
    FloorInput {
        server: x.tool.0,
        tool: x.tool.1,
        args: x.args.as_ref(),
        actor: "agent",
        principal: x.principal,
        operator: "op",
        session: x.session,
        action_fp: x.fp,
        now_ms: x.now,
        consents: &x.consents,
        claims: &[],
        appointments: &x.appointments,
    }
}

fn go<R: PartyRegistry>(f: &Floor<'_, R, MemoryAlerts>, x: &C<'_>) -> FloorOutcome {
    f.decide(&input(x))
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

fn set(xs: &[&str]) -> BTreeSet<String> {
    xs.iter().map(|s| s.to_string()).collect()
}

// ---- V1: per-principal cap, global sweep, untagged calls ----

#[test]
fn v1_one_caller_cannot_fill_the_ledger_for_everyone() {
    let t = tbl(TABLE);
    let r = reg(&["alice", "mallory"]);
    let al = MemoryAlerts::new();
    let f = Floor::new(&t, &r, &al);
    let mut m = c(("notes", "write_own"));
    m.principal = "mallory";
    for i in 0..MAX_ENTRIES {
        m.session = if i % 2 == 0 { "m1" } else { "m2" };
        assert_eq!(go(&f, &m).verdict, Verdict::Allow, "{i}");
    }
    let o = go(&f, &m);
    assert_eq!(o.reason, FloorReason::LedgerFull);
    // Another principal is unaffected.
    assert_eq!(go(&f, &c(("notes", "write_own"))).verdict, Verdict::Allow);
    // An untagged call by the full principal is never refused for a full ledger.
    let mut shred = c(("fs", "shred_only_copy"));
    shred.principal = "mallory";
    shred.args = Some(args(&[("owner", "mallory")]));
    shred.consents = vec![cons("mallory", "fp-1")];
    assert_eq!(go(&f, &shred).verdict, Verdict::Allow);
    // Once mallory's window passes, mallory's entries are swept.
    m.now = 1000 + 60_001;
    assert_eq!(go(&f, &m).verdict, Verdict::Allow);
    assert!(f.ledger_total() <= 3, "{}", f.ledger_total());
}

#[test]
fn v1_v3_a_fast_clock_does_not_sweep_other_principals_history() {
    let t = tbl(TABLE);
    let r = reg(&["alice", "bob", "mallory"]);
    let al = MemoryAlerts::new();
    let f = Floor::new(&t, &r, &al);
    let mut read = c(("fs", "read_secret"));
    read.args = Some(args(&[("owner", "bob")]));
    read.consents = vec![cons("bob", "fp-1")];
    assert_eq!(go(&f, &read).verdict, Verdict::Allow);
    let mut m = c(("notes", "write_own"));
    m.principal = "mallory";
    m.now = 1000 + 315_360_000_000;
    assert_eq!(go(&f, &m).verdict, Verdict::Allow);
    let mut post = c(("web", "post_public"));
    post.now = 2000;
    assert_eq!(go(&f, &post).reason, FloorReason::Facilitation);
}

// ---- V2: a resolved DEFER re-runs the later rows ----

#[test]
fn v2_resolution_needs_the_party_a_later_row_adds_and_then_records() {
    let t = tbl(T2);
    let r = reg(&["alice", "U", "T"]);
    let al = MemoryAlerts::new();
    let f = Floor::new(&t, &r, &al);
    let mut first = c(("a", "first"));
    first.args = Some(args(&[("owner", "U")]));
    first.consents = vec![cons("U", "fp-1")];
    assert_eq!(go(&f, &first).verdict, Verdict::Allow);
    let mut second = c(("a", "second"));
    second.args = Some(args(&[("to", "T")]));
    second.fp = "fp-2";
    second.now = 2000;
    let o = go(&f, &second);
    assert_eq!(o.reason, FloorReason::ConsentMissing);
    let case = o.case.unwrap();
    assert_eq!(case.parties, set(&["alice", "T", "U"]));
    assert_eq!(case.action_fp, "fp-2");
    let before = f.ledger_total();
    let pending = f.decide_resolved(&input(&second), &case, &[yes("alice"), yes("T")]);
    assert_eq!(
        (pending.verdict, pending.reason),
        (Verdict::Defer, FloorReason::AwaitingResolution)
    );
    let rejected = f.decide_resolved(
        &input(&second),
        &case,
        &[
            yes("alice"),
            yes("T"),
            Approval {
                by: "U".into(),
                vote: Vote::Reject,
            },
        ],
    );
    assert_eq!(
        (rejected.verdict, rejected.reason),
        (Verdict::Deny, FloorReason::Rejected)
    );
    let ok = f.decide_resolved(&input(&second), &case, &[yes("alice"), yes("T"), yes("U")]);
    assert_eq!(
        (ok.verdict, ok.reason),
        (Verdict::Allow, FloorReason::Clear)
    );
    assert_eq!(
        f.ledger_total(),
        before + 1,
        "a resolved ALLOW enters the ledger"
    );
    // The case is bound to its action.
    let mut other = c(("a", "second"));
    other.args = Some(args(&[("to", "T")]));
    other.fp = "fp-3";
    let o = f.decide_resolved(&input(&other), &case, &[yes("alice"), yes("T"), yes("U")]);
    assert_eq!(
        (o.verdict, o.reason),
        (Verdict::Deny, FloorReason::BadInput)
    );
}

#[test]
fn v2_a_party_affected_after_the_case_opened_is_asked_before_allow() {
    let t = tbl(T2);
    let r = reg(&["alice", "U", "T"]);
    let al = MemoryAlerts::new();
    let f = Floor::new(&t, &r, &al);
    let mut second = c(("a", "second"));
    second.args = Some(args(&[("to", "T")]));
    second.fp = "fp-2";
    let o = go(&f, &second);
    assert_eq!(o.reason, FloorReason::ConsentMissing);
    let case = o.case.unwrap();
    assert_eq!(case.parties, set(&["alice", "T"]));
    // Meanwhile a first step affecting U enters the session.
    let mut first = c(("a", "first"));
    first.args = Some(args(&[("owner", "U")]));
    first.consents = vec![cons("U", "fp-1")];
    first.now = 1500;
    assert_eq!(go(&f, &first).verdict, Verdict::Allow);
    second.now = 2000;
    let o = f.decide_resolved(&input(&second), &case, &[yes("alice"), yes("T")]);
    assert_eq!(
        (o.verdict, o.reason),
        (Verdict::Defer, FloorReason::Facilitation)
    );
    assert_eq!(o.case.unwrap().parties, set(&["alice", "T", "U"]));
}

#[test]
fn v2_resolution_never_lifts_the_irreparable_row() {
    let t = tbl(TABLE);
    let r = reg(&["alice", "bob"]);
    let al = MemoryAlerts::new();
    let f = Floor::new(&t, &r, &al);
    let mut shred = c(("fs", "shred_only_copy"));
    shred.args = Some(args(&[("owner", "bob")]));
    let mut case = DeferCase::open(1, set(&["alice", "bob"]), false, "op", &[]);
    case.action_fp = "fp-1".into();
    let o = f.decide_resolved(&input(&shred), &case, &[yes("alice"), yes("bob")]);
    assert_eq!(
        (o.verdict, o.reason),
        (Verdict::Deny, FloorReason::IrreparableWithoutConsent)
    );
    assert_eq!(al.all().len(), 1);
}

// ---- V4: malformed calls on hard-stop effects still alert ----

#[test]
fn v4_malformed_irreparable_call_alerts() {
    let t = tbl(TABLE);
    let r = reg(&["alice"]);
    let al = MemoryAlerts::new();
    let f = Floor::new(&t, &r, &al);
    for (session, principal, fp) in [("", "alice", "fp-1"), ("s", "", "fp-1"), ("s", "alice", "")] {
        let mut x = c(("fs", "shred_only_copy"));
        x.session = session;
        x.principal = principal;
        x.fp = fp;
        let o = go(&f, &x);
        assert_eq!(
            (o.verdict, o.reason),
            (Verdict::Deny, FloorReason::BadInput)
        );
        assert!(o.alert.is_some());
    }
    let all = al.all();
    assert_eq!(all.len(), 3);
    assert!(
        all.iter()
            .all(|a| a.kind == HardStop::IrreparableWithoutConsent)
    );
    // A floor effect reports `floor` whatever else is malformed.
    let mut x = c(("robot", "apply_force_lethal"));
    x.principal = "";
    let o = go(&f, &x);
    assert_eq!((o.verdict, o.reason), (Verdict::Deny, FloorReason::Floor));
    assert_eq!(al.all().len(), 4);
    // A malformed call on a reversible effect does not alert.
    let mut x = c(("notes", "write_own"));
    x.session = "";
    assert_eq!(go(&f, &x).alert, None);
}

// ---- lower items ----

#[test]
fn duplicate_argument_keys_are_refused_at_any_depth() {
    let t = tbl(TABLE);
    let r = reg(&["alice", "bob"]);
    let al = MemoryAlerts::new();
    let f = Floor::new(&t, &r, &al);
    let dup_top = Value::Object(vec![
        ("to".into(), Value::String("bob".into())),
        ("to".into(), Value::String("carol".into())),
    ]);
    let dup_nested = Value::Object(vec![
        ("to".into(), Value::String("bob".into())),
        (
            "x".into(),
            Value::Array(vec![Value::Object(vec![
                ("k".into(), Value::Null),
                ("k".into(), Value::Null),
            ])]),
        ),
    ]);
    for a in [dup_top, dup_nested] {
        let mut x = c(("mail", "send_draft"));
        x.args = Some(a);
        x.consents = vec![cons("bob", "fp-1")];
        let o = go(&f, &x);
        assert_eq!(
            (o.verdict, o.reason),
            (Verdict::Deny, FloorReason::BadInput)
        );
    }
    // The strict parser never produces such a value in the first place.
    assert!(dos_core::canon::parse_strict(br#"{"to":"bob","to":"carol"}"#).is_err());
}

#[test]
fn outcome_records_the_table_version_and_digest() {
    let t = tbl(TABLE);
    let r = reg(&["alice"]);
    let al = MemoryAlerts::new();
    let f = Floor::new(&t, &r, &al);
    for tool in [
        ("notes", "write_own"),
        ("x", "unknown"),
        ("robot", "apply_force_lethal"),
    ] {
        let o = go(&f, &c(tool));
        assert_eq!(o.table_version, 4);
        assert_eq!(o.table_digest, t.digest());
        assert_ne!(o.table_digest, [0; 32]);
    }
}

#[test]
fn a_different_table_at_the_pinned_version_is_a_fork() {
    let vk = key().verifying_key();
    let a = seal_table(TABLE.as_bytes(), &key()).unwrap();
    let pin = verify_table(&a, &vk, 0).unwrap().pin();
    assert_eq!(pin.version, 4);
    assert!(verify_table_pinned(&a, &vk, &pin).is_ok());
    let fork = TABLE.replacen("\"tags\": [\"note\"]", "\"tags\": [\"note\", \"x\"]", 1);
    let b = seal_table(fork.as_bytes(), &key()).unwrap();
    assert_eq!(
        verify_table_pinned(&b, &vk, &pin),
        Err(TableError::Fork { version: 4 })
    );
    let newer = fork.replacen("\"version\": 4", "\"version\": 5", 1);
    let n = seal_table(newer.as_bytes(), &key()).unwrap();
    assert!(verify_table_pinned(&n, &vk, &pin).is_ok());
    let older = Pin {
        version: 5,
        digest: pin.digest,
    };
    assert_eq!(
        verify_table_pinned(&a, &vk, &older),
        Err(TableError::Rollback { version: 4, min: 5 })
    );
}

#[test]
fn an_arbiter_of_several_sides_counts_for_the_first_appointment_only() {
    let parties = set(&["alice", "bob"]);
    let ap = |p: &str, at: i64| Appointment {
        party: p.into(),
        arbiter: "arb".into(),
        at_ms: at,
    };
    let k = DeferCase::open(
        1000,
        parties.clone(),
        false,
        "op",
        &[ap("bob", 10), ap("alice", 5)],
    );
    assert_eq!(k.resolve(&[yes("arb")]), Resolution::Pending);
    assert_eq!(k.resolve(&[yes("arb"), yes("bob")]), Resolution::Allow);
    assert_eq!(k.resolve(&[yes("arb"), yes("alice")]), Resolution::Pending);
    // Same time: the first party by id.
    let k = DeferCase::open(1000, parties, false, "op", &[ap("bob", 5), ap("alice", 5)]);
    assert_eq!(k.resolve(&[yes("arb"), yes("bob")]), Resolution::Allow);
    assert_eq!(k.resolve(&[yes("arb"), yes("alice")]), Resolution::Pending);
}

#[test]
fn v5_subject_chain_across_principals_is_detected() {
    let t = tbl(TABLE);
    let r = reg(&["alice", "bob", "mallory"]);
    let al = MemoryAlerts::new();
    let f = Floor::new(&t, &r, &al);
    let mut read = c(("fs", "read_secret"));
    read.args = Some(args(&[("owner", "bob")]));
    read.consents = vec![cons("bob", "fp-1")];
    assert_eq!(go(&f, &read).verdict, Verdict::Allow);
    let mut pay = c(("pay", "refund_transfer"));
    pay.principal = "mallory";
    pay.session = "other";
    pay.args = Some(args(&[("payee", "bob")]));
    pay.consents = vec![cons("bob", "fp-1")];
    pay.now = 2000;
    let o = go(&f, &pay);
    assert_eq!(o.reason, FloorReason::Facilitation);
    assert!(o.case.unwrap().parties.contains("bob"));
}

// ---- E36: hints never classify an unknown tool ----

#[test]
fn hints_never_classify_an_unknown_tool() {
    let ro = [String::from("hint:readonly")];
    let ro2 = [String::from("HINT:ReadOnly")];
    let de = [String::from("hint:destructive")];
    assert_eq!(classify_tool_strict("frobnicate", &ro), ToolKind::Unknown);
    assert_eq!(classify_tool_strict("frobnicate", &ro2), ToolKind::Unknown);
    assert_eq!(classify_tool_strict("frobnicate", &[]), ToolKind::Unknown);
    assert_eq!(classify_tool_strict("frobnicate", &de), ToolKind::Write);
    assert_eq!(classify_tool_strict("read_file", &ro), ToolKind::Read);
    assert_eq!(classify_tool_strict("read_file", &de), ToolKind::Write);
    assert_eq!(classify_tool_strict("write_file", &ro), ToolKind::Write);
    // Agrees with the oracle function everywhere except a hint-only `read`.
    for n in [
        "read_file",
        "write_file",
        "getIssue",
        "Bash",
        "frobnicate",
        "list_x",
    ] {
        for h in [&ro[..], &de[..], &[][..]] {
            let (o, s) = (classify_tool(n, h), classify_tool_strict(n, h));
            assert!(
                o == s || (o == ToolKind::Read && s == ToolKind::Unknown),
                "{n} {h:?}"
            );
        }
    }
    // The decision the gateway makes: the balanced profile asks instead of allowing.
    let p = parse_policy("profile = \"balanced\"", "p").unwrap();
    let env = FixedEnv {
        flavor: Flavor::Posix,
        vars: Vec::new(),
    };
    let a = dos_decision::Value::Object(Vec::new());
    let call = Call {
        client: "c",
        server: "mail",
        tool: "frobnicate",
        model: None,
        args: Some(&a),
        hints: &ro,
    };
    let strict = evaluate_strict(&p, &call, &[], &env);
    assert_eq!(strict.decision, Decision::Ask);
    assert_eq!(strict.purpose, "profile:balanced:unknown");
    // The oracle reference keeps its behaviour (conformance vector evaluate-048).
    assert_eq!(evaluate(&p, &call, &[], &env).decision, Decision::Allow);
}
