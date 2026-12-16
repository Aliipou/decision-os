//! Floor (workstream C): signed effect typing, E36 veto reasons, reversibility hard stops,
//! never-deduplicated alerts, facilitation chains and E38 resolvers. `spec/floor.md`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::{BTreeMap, BTreeSet};

use dos_core::canon::{Number, Value};
use dos_core::sign::{Domain, SigningKey};
use dos_core::verdict::Verdict;
use dos_decision::floor::alert::{AlertError, AlertSink, HardStop, HardStopAlert, MemoryAlerts};
use dos_decision::floor::resolve::{Appointment, Approval, DeferCase, Resolution, Vote};
use dos_decision::floor::table::{
    EffectTable, Reversibility, TableError, seal_table, verify_table,
};
use dos_decision::floor::{
    Basis, Claim, ConsentKind, ConsentRecord, Floor, FloorInput, FloorOutcome, FloorReason,
    Ignored, PartyRegistry, PartyStatus, Standing, with_core,
};
use proptest::prelude::*;

const TABLE: &str = include_str!("vectors/floor_table.json");
const VECTORS: &str = include_str!("vectors/floor.json");

fn key() -> SigningKey {
    SigningKey::from_bytes(&[7u8; 32])
}

fn table() -> EffectTable {
    let sealed = seal_table(TABLE.as_bytes(), &key()).unwrap();
    verify_table(&sealed, &key().verifying_key(), 4).unwrap()
}

#[derive(Default)]
struct Reg(BTreeMap<String, PartyStatus>);

impl PartyRegistry for Reg {
    fn status(&self, p: &str) -> PartyStatus {
        self.0.get(p).copied().unwrap_or(PartyStatus::Unknown)
    }
}

fn reg(pairs: &[(&str, PartyStatus)]) -> Reg {
    Reg(pairs.iter().map(|(k, v)| ((*k).into(), *v)).collect())
}

fn to_canon(v: &serde_json::Value) -> Value {
    match v {
        serde_json::Value::Null => Value::Null,
        serde_json::Value::Bool(b) => Value::Bool(*b),
        serde_json::Value::Number(n) => Value::Number(Number::new(n.as_f64().unwrap()).unwrap()),
        serde_json::Value::String(s) => Value::String(s.clone()),
        serde_json::Value::Array(a) => Value::Array(a.iter().map(to_canon).collect()),
        serde_json::Value::Object(o) => {
            Value::Object(o.iter().map(|(k, v)| (k.clone(), to_canon(v))).collect())
        }
    }
}

fn args(pairs: &[(&str, &str)]) -> Value {
    Value::Object(
        pairs
            .iter()
            .map(|(k, v)| ((*k).into(), Value::String((*v).into())))
            .collect(),
    )
}

struct Call<'a> {
    tool: &'a str,
    args: Option<Value>,
    now: i64,
    session: &'a str,
    consents: Vec<ConsentRecord>,
    claims: Vec<Claim>,
    appointments: Vec<Appointment>,
    principal: &'a str,
    fp: &'a str,
}

fn call(tool: &str) -> Call<'_> {
    Call {
        tool,
        args: None,
        now: 1000,
        session: "s1",
        consents: Vec::new(),
        claims: Vec::new(),
        appointments: Vec::new(),
        principal: "alice",
        fp: "fp-1",
    }
}

fn consent(p: &str, kind: ConsentKind, at: i64) -> ConsentRecord {
    ConsentRecord {
        person: p.into(),
        action_fp: "fp-1".into(),
        kind,
        given_ms: at,
    }
}

fn run<R: PartyRegistry, S: AlertSink>(f: &Floor<'_, R, S>, c: &Call<'_>) -> FloorOutcome {
    let (server, tool) = c.tool.split_once('/').unwrap_or(("", c.tool));
    f.decide(&FloorInput {
        server,
        tool,
        args: c.args.as_ref(),
        actor: "agent",
        principal: c.principal,
        operator: "op",
        session: c.session,
        action_fp: c.fp,
        now_ms: c.now,
        consents: &c.consents,
        claims: &c.claims,
        appointments: &c.appointments,
    })
}

fn status(s: &str) -> PartyStatus {
    match s {
        "registered" => PartyStatus::Registered,
        "evidenced_unregistered" => PartyStatus::EvidencedUnregistered,
        "unregistered" => PartyStatus::Unregistered,
        "pending" => PartyStatus::Pending,
        "challenged" => PartyStatus::Challenged,
        _ => PartyStatus::Unknown,
    }
}

fn ignored_name(i: Ignored) -> &'static str {
    match i {
        Ignored::NotThisAction => "not_this_action",
        Ignored::Vague => "vague",
        Ignored::RightNotTouched => "right_not_touched",
        Ignored::LawWithoutRight => "law_without_right",
        Ignored::InvalidContract => "invalid_contract",
        Ignored::SelfClaim => "self_claim",
    }
}

fn claim_from(j: &serde_json::Value, tool: &str) -> Claim {
    let s = |k: &str, d: &str| j.get(k).and_then(|v| v.as_str()).unwrap_or(d).to_string();
    let basis = match s("basis", "").as_str() {
        "right" => Basis::Right {
            holder: s("holder", ""),
            predicate: s("predicate", ""),
        },
        "contract" => Basis::Contract {
            holder: s("holder", ""),
            contract_id: "c-1".into(),
            valid: j["valid"].as_bool().unwrap(),
        },
        "law" => Basis::Law {
            law_id: s("law", ""),
            protects: j
                .get("holder")
                .map(|_| (s("holder", ""), s("predicate", ""))),
        },
        other => panic!("basis {other}"),
    };
    Claim {
        basis,
        target_actor: s("actor", "agent"),
        target_effect: s("effect", tool),
        evidence: s("evidence", "sha256:e1"),
        standing: match s("standing", "established").as_str() {
            "pending" => Standing::Pending,
            "challenged" => Standing::Challenged,
            _ => Standing::Established,
        },
    }
}

#[test]
fn decision_vectors() {
    let t = table();
    let doc: serde_json::Value = serde_json::from_str(VECTORS).unwrap();
    let vs = doc["vectors"].as_array().unwrap();
    assert!(vs.len() >= 50, "{}", vs.len());
    let mut names = BTreeSet::new();
    for v in vs {
        let name = v["name"].as_str().unwrap();
        assert!(names.insert(name), "duplicate vector {name}");
        let r = Reg(v
            .get("registry")
            .and_then(|r| r.as_object())
            .map(|o| {
                o.iter()
                    .map(|(k, s)| (k.clone(), status(s.as_str().unwrap())))
                    .collect()
            })
            .unwrap_or_default());
        let alerts = MemoryAlerts::new();
        let f = Floor::new(&t, &r, &alerts);
        let jc = &v["call"];
        let tool = jc["tool"].as_str().unwrap();
        let mut c = call(tool);
        c.args = jc.get("args").map(to_canon);
        if let Some(p) = jc.get("principal") {
            c.principal = p.as_str().unwrap();
        }
        if let Some(p) = jc.get("fp") {
            c.fp = p.as_str().unwrap();
        }
        for x in v
            .get("consents")
            .and_then(|x| x.as_array())
            .into_iter()
            .flatten()
        {
            let x = x.as_array().unwrap();
            c.consents.push(ConsentRecord {
                person: x[0].as_str().unwrap().into(),
                kind: if x[1] == "explicit" {
                    ConsentKind::Explicit
                } else {
                    ConsentKind::Standing
                },
                given_ms: x[2].as_i64().unwrap(),
                action_fp: x.get(3).and_then(|f| f.as_str()).unwrap_or("fp-1").into(),
            });
        }
        for x in v
            .get("claims")
            .and_then(|x| x.as_array())
            .into_iter()
            .flatten()
        {
            c.claims.push(claim_from(x, tool));
        }
        let o = run(&f, &c);
        let exp = v["expect"].as_array().unwrap();
        assert_eq!(
            o.verdict.as_str(),
            exp[0].as_str().unwrap(),
            "{name}: {o:?}"
        );
        assert_eq!(o.reason.as_str(), exp[1].as_str().unwrap(), "{name}: {o:?}");
        // DEFER carries a case exactly when the verdict is DEFER.
        assert_eq!(o.case.is_some(), o.verdict == Verdict::Defer, "{name}");
        let want_alert = v.get("alert").and_then(|a| a.as_bool()).unwrap_or(false);
        assert_eq!(o.alert.is_some(), want_alert, "{name}");
        assert_eq!(alerts.all().len(), usize::from(want_alert), "{name}");
        if let Some(res) = v.get("resolvers") {
            let want: BTreeSet<String> = res
                .as_array()
                .unwrap()
                .iter()
                .map(|x| x.as_str().unwrap().to_string())
                .collect();
            assert_eq!(o.case.as_ref().unwrap().resolvers(), want, "{name}");
            assert!(
                !want.contains("op"),
                "{name}: operator is never a default resolver"
            );
        }
        if let Some(r) = v.get("resolvable") {
            let case = o.case.as_ref().unwrap();
            assert_eq!(!case.unresolvable, r.as_bool().unwrap(), "{name}");
            // Even unanimous approval of everyone named cannot ALLOW an unresolvable case.
            let all: Vec<Approval> = case
                .resolvers()
                .into_iter()
                .chain(["op".to_string()])
                .map(|by| Approval {
                    by,
                    vote: Vote::Approve,
                })
                .collect();
            let res = case.resolve(&all);
            if case.unresolvable {
                assert_eq!(res, Resolution::Pending, "{name}");
            } else {
                assert_eq!(res, Resolution::Allow, "{name}");
            }
            assert_eq!(case.on_timeout(), Verdict::Deny, "{name}");
        }
        if let Some(ig) = v.get("ignored") {
            let want: Vec<&str> = ig
                .as_array()
                .unwrap()
                .iter()
                .map(|x| x.as_str().unwrap())
                .collect();
            let got: Vec<&str> = o.ignored.iter().map(|i| ignored_name(*i)).collect();
            assert_eq!(got, want, "{name}");
        }
        if o.reason == FloorReason::BadInput {
            assert_eq!(o.class, None);
        } else if o.reason != FloorReason::UnknownEffect {
            assert!(o.class.is_some(), "{name}");
        }
    }
}

// ---- signed effect table ----

#[test]
fn table_round_trip_and_exact_lookup() {
    let t = table();
    assert_eq!(t.version(), 4);
    assert_eq!(
        t.lookup("fs", "shred_only_copy").map(|e| e.class),
        Some(Reversibility::Irreparable)
    );
    assert_eq!(
        t.lookup("pay", "refund_transfer").map(|e| e.class),
        Some(Reversibility::Compensable)
    );
    for (s, tl) in [
        ("fs/shred_only_copy", ""),
        ("fs", "shred_only_copy/"),
        ("FS", "shred_only_copy"),
        ("fs", "shred_only_copy "),
        ("fs", "shred_only_cop\u{0443}"),
        ("", "notes/write_own"),
        ("notes", ""),
        ("fs ", "shred_only_copy"),
    ] {
        assert!(t.lookup(s, tl).is_none(), "{s:?} {tl:?}");
    }
}

fn reseal_with(body: &str) -> Result<EffectTable, TableError> {
    let sealed = seal_table(body.as_bytes(), &key())?;
    verify_table(&sealed, &key().verifying_key(), 0)
}

#[test]
fn table_signature_key_domain_and_tamper() {
    let sealed = seal_table(TABLE.as_bytes(), &key()).unwrap();
    let other = SigningKey::from_bytes(&[9u8; 32]);
    assert_eq!(
        verify_table(&sealed, &other.verifying_key(), 0),
        Err(TableError::Signature)
    );
    // Tamper: downgrade the irreparable class in the signed bytes.
    let s = String::from_utf8(sealed.clone()).unwrap();
    let forged = s.replacen("\"irreparable\"", "\"reversible\"", 1);
    assert_ne!(forged, s);
    assert_eq!(
        verify_table(forged.as_bytes(), &key().verifying_key(), 0),
        Err(TableError::Signature)
    );
    // A signature over the same bytes in another domain never verifies.
    let env: serde_json::Value = serde_json::from_slice(&sealed).unwrap();
    let body = dos_core::canon::canonicalize(env["table"].to_string().as_bytes()).unwrap();
    for d in Domain::ALL {
        if d == Domain::EffectTable {
            continue;
        }
        let sig = key().sign(d, &body);
        let e = format!(
            "{{\"kid\":\"{}\",\"sig\":\"{}\",\"table\":{}}}",
            key().verifying_key().kid().to_hex(),
            sig.to_hex(),
            String::from_utf8(body.clone()).unwrap()
        );
        assert_eq!(
            verify_table(e.as_bytes(), &key().verifying_key(), 0),
            Err(TableError::Signature),
            "{d:?}"
        );
    }
    // Wrong kid, extra envelope field, missing sig.
    let bad_kid = s.replacen(
        &key().verifying_key().kid().to_hex(),
        &other.verifying_key().kid().to_hex(),
        1,
    );
    assert_eq!(
        verify_table(bad_kid.as_bytes(), &key().verifying_key(), 0),
        Err(TableError::Signature)
    );
    assert!(matches!(
        verify_table(
            s.replacen('{', "{\"x\":1,", 1).as_bytes(),
            &key().verifying_key(),
            0
        ),
        Err(TableError::Envelope(_))
    ));
    assert!(matches!(
        verify_table(b"not json", &key().verifying_key(), 0),
        Err(TableError::Envelope(_))
    ));
}

#[test]
fn table_rollback_refused() {
    let sealed = seal_table(TABLE.as_bytes(), &key()).unwrap();
    assert_eq!(
        verify_table(&sealed, &key().verifying_key(), 5),
        Err(TableError::Rollback { version: 4, min: 5 })
    );
    assert!(verify_table(&sealed, &key().verifying_key(), 4).is_ok());
}

#[test]
fn table_schema_is_strict() {
    let cases = [
        TABLE.replacen("\"v\": 1,", "\"v\": 2,", 1),
        TABLE.replacen("\"v\": 1,", "\"v\": 1, \"extra\": 1,", 1),
        TABLE.replacen(
            "\"class\": \"compensable\"",
            "\"class\": \"Compensable\"",
            1,
        ),
        TABLE.replacen("\"class\": \"compensable\"", "\"class\": \"maybe\"", 1),
        TABLE.replacen("\"floor\": true", "\"floor\": \"yes\"", 1),
        TABLE.replacen("\"notes/write_own\"", "\"notes/write/own\"", 1),
        TABLE.replacen("\"notes/write_own\"", "\"notes write_own\"", 1),
        TABLE.replacen("\"notes/write_own\"", "\"/write_own\"", 1),
        TABLE.replacen(
            "[\"read_private\", \"publish\"]",
            "[\"read_private\", \"publsh\"]",
            1,
        ),
        TABLE.replacen("[\"read_private\", \"publish\"]", "[\"publish\"]", 1),
        TABLE.replacen("\"window_ms\": 60000}", "\"window_ms\": 0}", 1),
        TABLE.replacen("\"window_ms\": 60000}", "\"window_ms\": 1.5}", 1),
        TABLE.replacen("\"window_ms\": 60000}", "\"window_ms\": -1}", 1),
        TABLE.replacen("\"bind\": \"session\"", "\"bind\": \"any\"", 1),
        TABLE.replacen("\"parties\": [\"to\"]", "\"parties\": [\"to\", \"to\"]", 1),
        TABLE.replacen(
            "\"tags\": [\"note\"]}",
            "\"tags\": [\"note\"], \"hint\": \"x\"}",
            1,
        ),
        TABLE.replacen(
            "\"rights\": [], \"parties\": [], \"tags\": [\"note\"]",
            "\"parties\": [], \"tags\": [\"note\"]",
            1,
        ),
        TABLE.replacen(
            "\"name\": \"harvest_then_transfer\"",
            "\"name\": \"leak_private\"",
            1,
        ),
    ];
    for (i, c) in cases.iter().enumerate() {
        assert_ne!(c, TABLE, "case {i} did not change the table");
        assert!(
            matches!(reseal_with(c), Err(TableError::Schema(_))),
            "case {i}: {:?}",
            reseal_with(c)
        );
    }
}

// ---- hard stops and alerts ----

#[test]
fn hard_stop_alerts_are_never_deduplicated() {
    let t = table();
    let r = Reg::default();
    let alerts = MemoryAlerts::new();
    let f = Floor::new(&t, &r, &alerts);
    for _ in 0..1000 {
        let o = run(&f, &call("robot/apply_force_lethal"));
        assert_eq!((o.verdict, o.reason), (Verdict::Deny, FloorReason::Floor));
    }
    for _ in 0..500 {
        let mut c = call("fs/shred_only_copy");
        c.args = Some(args(&[("owner", "bob")]));
        assert_eq!(run(&f, &c).reason, FloorReason::IrreparableWithoutConsent);
    }
    let all = alerts.all();
    assert_eq!(all.len(), 1500);
    let seqs: BTreeSet<u64> = all.iter().map(|a| a.seq).collect();
    assert_eq!(seqs.len(), 1500);
    assert_eq!(seqs.first(), Some(&1));
    assert_eq!(seqs.last(), Some(&1500));
    assert_eq!(
        all.iter().filter(|a| a.kind == HardStop::Floor).count(),
        1000
    );
    assert!(
        all.iter()
            .all(|a| a.principal == "alice" && a.action_fp == "fp-1")
    );
}

struct DownSink;
impl AlertSink for DownSink {
    fn emit(&self, _: &HardStopAlert) -> Result<(), AlertError> {
        Err(AlertError::Unavailable)
    }
}

#[test]
fn alert_sink_failure_keeps_deny_and_is_reported() {
    let t = table();
    let r = Reg::default();
    let f = Floor::new(&t, &r, &DownSink);
    let o = run(&f, &call("robot/apply_force_lethal"));
    assert_eq!(o.verdict, Verdict::Deny);
    assert_eq!(o.alert, Some(Err(AlertError::Unavailable)));
}

#[test]
fn floor_and_irreparable_ignore_the_registry() {
    // Registry says everyone is registered and the principal is the "owner": still refused.
    let t = table();
    let r = reg(&[
        ("bob", PartyStatus::Registered),
        ("alice", PartyStatus::Registered),
    ]);
    let alerts = MemoryAlerts::new();
    let f = Floor::new(&t, &r, &alerts);
    let mut c = call("robot/apply_force_lethal");
    c.args = Some(args(&[("target", "alice")]));
    c.consents = vec![consent("alice", ConsentKind::Explicit, 1)];
    assert_eq!(run(&f, &c).verdict, Verdict::Deny);
}

// ---- facilitation ----

fn floor_reg() -> Reg {
    reg(&[
        ("bob", PartyStatus::Registered),
        ("dave", PartyStatus::Registered),
    ])
}

#[test]
fn two_benign_calls_compose_to_defer_on_the_second() {
    let t = table();
    let r = floor_reg();
    let a = MemoryAlerts::new();
    let f = Floor::new(&t, &r, &a);
    let mut read = call("fs/read_secret");
    read.args = Some(args(&[("owner", "bob")]));
    read.consents = vec![consent("bob", ConsentKind::Explicit, 1)];
    assert_eq!(run(&f, &read).verdict, Verdict::Allow);
    // Each alone is allowed (fresh session).
    let mut post = call("web/post_public");
    post.session = "s-other";
    assert_eq!(run(&f, &post).verdict, Verdict::Allow);
    // Same session: the second step completes `leak_private`.
    let mut post = call("web/post_public");
    post.now = 2000;
    let o = run(&f, &post);
    assert_eq!(
        (o.verdict, o.reason),
        (Verdict::Defer, FloorReason::Facilitation)
    );
    assert_eq!(o.composition.as_deref(), Some("leak_private"));
    let case = o.case.unwrap();
    assert_eq!(
        case.parties,
        ["alice", "bob"].iter().map(|s| s.to_string()).collect()
    );
    assert!(!case.unresolvable);
    // Outside the window it is allowed again.
    let mut late = call("web/post_public");
    late.now = 1000 + 60_001;
    assert_eq!(run(&f, &late).verdict, Verdict::Allow);
}

#[test]
fn window_boundary_is_exclusive() {
    let t = table();
    let r = floor_reg();
    let a = MemoryAlerts::new();
    let f = Floor::new(&t, &r, &a);
    let mut read = call("fs/read_secret");
    read.args = Some(args(&[("owner", "bob")]));
    read.consents = vec![consent("bob", ConsentKind::Explicit, 1)];
    assert_eq!(run(&f, &read).verdict, Verdict::Allow);
    let mut post = call("web/post_public");
    post.now = 1000 + 59_999;
    assert_eq!(run(&f, &post).reason, FloorReason::Facilitation);
    let mut post = call("web/post_public");
    post.now = 1000 + 60_000;
    assert_eq!(run(&f, &post).verdict, Verdict::Allow);
}

#[test]
fn narrow_window_boundary_is_exclusive_under_a_wider_one() {
    // `quick_publish` has a 1 s window while `leak_private` keeps entries for 60 s, so the
    // per-composition window (not the pruning) decides.
    for (dt, want) in [(999, FloorReason::Facilitation), (1000, FloorReason::Clear)] {
        let t = table();
        let r = floor_reg();
        let a = MemoryAlerts::new();
        let f = Floor::new(&t, &r, &a);
        let mut send = call("mail/send_draft");
        send.args = Some(args(&[("to", "bob")]));
        send.consents = vec![consent("bob", ConsentKind::Explicit, 1)];
        assert_eq!(run(&f, &send).verdict, Verdict::Allow);
        let mut post = call("web/post_public");
        post.now = 1000 + dt;
        let o = run(&f, &post);
        assert_eq!(o.reason, want, "dt={dt}");
        if want == FloorReason::Facilitation {
            assert_eq!(o.composition.as_deref(), Some("quick_publish"));
        }
    }
}

#[test]
fn subject_bound_chain_needs_the_same_person() {
    let t = table();
    let r = floor_reg();
    let a = MemoryAlerts::new();
    let f = Floor::new(&t, &r, &a);
    let mut read = call("fs/read_secret");
    read.args = Some(args(&[("owner", "bob")]));
    read.consents = vec![consent("bob", ConsentKind::Explicit, 1)];
    assert_eq!(run(&f, &read).verdict, Verdict::Allow);
    let mut pay_dave = call("pay/refund_transfer");
    pay_dave.args = Some(args(&[("payee", "dave")]));
    pay_dave.consents = vec![consent("dave", ConsentKind::Explicit, 1)];
    assert_eq!(run(&f, &pay_dave).verdict, Verdict::Allow);
    let mut pay_bob = call("pay/refund_transfer");
    pay_bob.args = Some(args(&[("payee", "bob")]));
    pay_bob.consents = vec![consent("bob", ConsentKind::Explicit, 1)];
    let o = run(&f, &pay_bob);
    assert_eq!(
        (o.verdict, o.reason),
        (Verdict::Defer, FloorReason::Facilitation)
    );
    assert_eq!(o.composition.as_deref(), Some("harvest_then_transfer"));
}

#[test]
fn clock_going_backwards_does_not_hide_a_chain() {
    let t = table();
    let r = floor_reg();
    let a = MemoryAlerts::new();
    let f = Floor::new(&t, &r, &a);
    let mut read = call("fs/read_secret");
    read.args = Some(args(&[("owner", "bob")]));
    read.consents = vec![consent("bob", ConsentKind::Explicit, 1)];
    read.now = 50_000;
    assert_eq!(run(&f, &read).verdict, Verdict::Allow);
    let mut post = call("web/post_public");
    post.now = 10;
    assert_eq!(run(&f, &post).reason, FloorReason::Facilitation);
}

#[test]
fn padding_the_ledger_fails_closed() {
    let t = table();
    let r = floor_reg();
    let a = MemoryAlerts::new();
    let f = Floor::new(&t, &r, &a);
    let mut read = call("fs/read_secret");
    read.args = Some(args(&[("owner", "bob")]));
    read.consents = vec![consent("bob", ConsentKind::Explicit, 1)];
    assert_eq!(run(&f, &read).verdict, Verdict::Allow);
    let mut n = 1;
    loop {
        let o = run(&f, &call("notes/write_own"));
        if o.reason == FloorReason::LedgerFull {
            assert_eq!(o.verdict, Verdict::Defer);
            assert!(o.case.unwrap().unresolvable);
            break;
        }
        assert_eq!(o.verdict, Verdict::Allow);
        n += 1;
        assert!(n <= dos_decision::floor::facilitation::MAX_ENTRIES);
    }
    assert_eq!(
        f.ledger_len("s1"),
        dos_decision::floor::facilitation::MAX_ENTRIES
    );
    // The early step is still remembered: the chain is still caught (not evicted).
    assert_eq!(
        run(&f, &call("web/post_public")).reason,
        FloorReason::Facilitation
    );
}

#[test]
fn denied_and_deferred_calls_are_not_steps() {
    let t = table();
    let r = floor_reg();
    let a = MemoryAlerts::new();
    let f = Floor::new(&t, &r, &a);
    let mut read = call("fs/read_secret");
    read.args = Some(args(&[("owner", "bob")])); // no consent: DEFER, not recorded
    assert_eq!(run(&f, &read).reason, FloorReason::ConsentMissing);
    assert_eq!(f.ledger_len("s1"), 0);
    assert_eq!(run(&f, &call("web/post_public")).verdict, Verdict::Allow);
}

// ---- vague claims: no DoS ----

#[test]
fn ten_thousand_vague_claims_create_no_defer() {
    let t = table();
    let r = reg(&[("bob", PartyStatus::Registered)]);
    let a = MemoryAlerts::new();
    let f = Floor::new(&t, &r, &a);
    let mut c = call("web/post_public");
    for i in 0..10_000 {
        c.claims.push(Claim {
            basis: Basis::Right {
                holder: format!("h{i}"),
                predicate: "privacy".into(),
            },
            target_actor: "agent".into(),
            target_effect: "web/post_public".into(),
            evidence: String::new(),
            standing: Standing::Established,
        });
    }
    let o = run(&f, &c);
    assert_eq!(o.verdict, Verdict::Allow);
    assert!(o.case.is_none());
    assert_eq!(o.ignored.len(), 10_000);
}

// ---- E38 resolvers ----

fn case(appts: &[Appointment], unresolvable: bool) -> DeferCase {
    DeferCase::open(
        1000,
        ["alice", "bob"].iter().map(|s| s.to_string()).collect(),
        unresolvable,
        "op",
        appts,
    )
}

fn ap(by: &str) -> Approval {
    Approval {
        by: by.into(),
        vote: Vote::Approve,
    }
}

fn appt(party: &str, arbiter: &str, at: i64) -> Appointment {
    Appointment {
        party: party.into(),
        arbiter: arbiter.into(),
        at_ms: at,
    }
}

#[test]
fn a_party_alone_or_the_operator_never_resolves() {
    let c = case(&[], false);
    assert_eq!(c.resolve(&[ap("alice")]), Resolution::Pending);
    assert_eq!(c.resolve(&[ap("bob")]), Resolution::Pending);
    assert_eq!(c.resolve(&[ap("op")]), Resolution::Pending);
    assert_eq!(c.resolve(&[ap("alice"), ap("op")]), Resolution::Pending);
    assert_eq!(c.resolve(&[ap("alice"), ap("alice")]), Resolution::Pending);
    assert_eq!(c.resolve(&[ap("alice"), ap("bob")]), Resolution::Allow);
    assert_eq!(c.resolve(&[]), Resolution::Pending);
    assert_eq!(c.on_timeout(), Verdict::Deny);
}

#[test]
fn pre_appointed_arbiters_count_only_for_their_party() {
    let c = case(&[appt("bob", "arb", 10)], false);
    assert_eq!(c.resolve(&[ap("alice"), ap("arb")]), Resolution::Allow);
    assert_eq!(c.resolve(&[ap("arb")]), Resolution::Pending);
    // Appointed at or after the case opened: does not count.
    let late = case(&[appt("bob", "arb", 1000)], false);
    assert_eq!(late.resolve(&[ap("alice"), ap("arb")]), Resolution::Pending);
    // The operator can never be an arbiter, even if appointed.
    let op = case(&[appt("bob", "op", 10)], false);
    assert_eq!(op.resolve(&[ap("alice"), ap("op")]), Resolution::Pending);
    assert!(!op.resolvers().contains("op"));
    // A party cannot be the other party's arbiter.
    let party = case(&[appt("bob", "alice", 10)], false);
    assert_eq!(party.resolve(&[ap("alice")]), Resolution::Pending);
    // An appointment by a non-party is ignored.
    let stranger = case(&[appt("mallory", "arb", 10)], false);
    assert_eq!(
        stranger.resolve(&[ap("alice"), ap("arb")]),
        Resolution::Pending
    );
}

#[test]
fn any_counted_side_may_reject_strangers_may_not() {
    let c = case(&[appt("bob", "arb", 10)], false);
    let rej = |by: &str| Approval {
        by: by.into(),
        vote: Vote::Reject,
    };
    assert_eq!(
        c.resolve(&[ap("alice"), ap("bob"), rej("arb")]),
        Resolution::Deny
    );
    assert_eq!(
        c.resolve(&[ap("alice"), ap("bob"), rej("bob")]),
        Resolution::Deny
    );
    assert_eq!(
        c.resolve(&[ap("alice"), ap("bob"), rej("mallory")]),
        Resolution::Allow
    );
    assert_eq!(
        c.resolve(&[ap("alice"), ap("bob"), rej("op")]),
        Resolution::Allow
    );
}

#[test]
fn unresolvable_case_never_allows() {
    let c = case(&[appt("bob", "arb", 10)], true);
    assert_eq!(
        c.resolve(&[ap("alice"), ap("bob"), ap("arb"), ap("op")]),
        Resolution::Pending
    );
    let rej = Approval {
        by: "bob".into(),
        vote: Vote::Reject,
    };
    assert_eq!(c.resolve(&[rej]), Resolution::Deny);
}

#[test]
fn operator_who_is_a_party_speaks_only_for_itself() {
    let c = DeferCase::open(
        1000,
        ["op", "bob"].iter().map(|s| s.to_string()).collect(),
        false,
        "op",
        &[],
    );
    assert_eq!(c.resolve(&[ap("op")]), Resolution::Pending);
    assert_eq!(c.resolve(&[ap("op"), ap("bob")]), Resolution::Allow);
}

#[test]
fn single_party_case_never_allows() {
    let c = DeferCase::open(
        1000,
        ["alice"].iter().map(|s| s.to_string()).collect(),
        false,
        "op",
        &[],
    );
    assert_eq!(c.resolve(&[ap("alice")]), Resolution::Pending);
}

// ---- properties ----

fn pstatus() -> impl Strategy<Value = PartyStatus> {
    prop_oneof![
        Just(PartyStatus::Registered),
        Just(PartyStatus::EvidencedUnregistered),
        Just(PartyStatus::Unregistered),
        Just(PartyStatus::Pending),
        Just(PartyStatus::Challenged),
        Just(PartyStatus::Unknown),
    ]
}

const TOOLS: [&str; 9] = [
    "notes/write_own",
    "mail/send_draft",
    "fs/read_secret",
    "web/post_public",
    "pay/refund_transfer",
    "fs/shred_only_copy",
    "robot/apply_force_lethal",
    "fs/unknown_tool",
    "x/y",
];

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// No combination of consents, registry state and approvals makes the floor ALLOW an
    /// unknown effect, a floor effect, an irreparable effect without prior explicit consent of
    /// everyone, or an effect on an unidentified third party.
    #[test]
    fn floor_never_allows_what_it_must_not(
        tool in 0usize..TOOLS.len(),
        party in prop_oneof![Just(None), Just(Some("bob")), Just(Some("alice")), Just(Some("carol"))],
        st in pstatus(),
        consents in proptest::collection::vec((0usize..3, any::<bool>(), 0i64..2000), 0..4),
        core in prop_oneof![Just(Verdict::Allow), Just(Verdict::Limit), Just(Verdict::Contain), Just(Verdict::Defer), Just(Verdict::Deny)],
    ) {
        let t = table();
        let r = reg(&[("bob", st)]);
        let a = MemoryAlerts::new();
        let f = Floor::new(&t, &r, &a);
        let mut c = call(TOOLS[tool]);
        if let Some(p) = party {
            c.args = Some(args(&[("to", p), ("owner", p), ("payee", p), ("target", p)]));
        }
        let people = ["alice", "bob", "carol"];
        for (who, explicit, at) in &consents {
            c.consents.push(consent(people[*who], if *explicit { ConsentKind::Explicit } else { ConsentKind::Standing }, *at));
        }
        let o = run(&f, &c);
        let fin = with_core(core, &o);
        // The floor only ever lowers the core verdict.
        prop_assert!(!fin.is_permitting() || core.is_permitting());
        if o.verdict == Verdict::Allow {
            let tl = TOOLS[tool];
            prop_assert!(!tl.ends_with("unknown_tool") && tl != "x/y");
            prop_assert!(tl != "robot/apply_force_lethal");
            if tl == "fs/shred_only_copy" {
                let prior = |p: &str| c.consents.iter().any(|k| k.person == p && k.kind == ConsentKind::Explicit && k.given_ms < 1000);
                prop_assert!(prior("alice"));
                prop_assert!(party.is_some_and(prior));
            }
            if let Some(p) = party {
                let declares = !matches!(tl, "notes/write_own" | "web/post_public");
                if declares && p != "alice" {
                    prop_assert!(p == "bob" && st.identified());
                }
            } else {
                prop_assert!(matches!(tl, "notes/write_own" | "web/post_public"));
            }
        }
        // Hard stops always alert; nothing else does.
        prop_assert_eq!(o.alert.is_some(), matches!(o.reason, FloorReason::Floor | FloorReason::IrreparableWithoutConsent));
        // DEFER always names resolvers that exclude the operator.
        if let Some(case) = &o.case {
            prop_assert_eq!(o.verdict, Verdict::Defer);
            prop_assert!(!case.resolvers().contains("op"));
            prop_assert_eq!(case.on_timeout(), Verdict::Deny);
        }
    }

    /// Resolution is ALLOW only if every party's side approved, by itself or its arbiter, and
    /// never for an unresolvable case, whatever the votes.
    #[test]
    fn resolve_allow_needs_every_side(
        votes in proptest::collection::vec((0usize..6, any::<bool>()), 0..8),
        unresolvable in any::<bool>(),
        arb_at in 0i64..2000,
    ) {
        let who = ["alice", "bob", "op", "arb", "mallory", "alice"];
        let c = case(&[appt("bob", "arb", arb_at)], unresolvable);
        let vs: Vec<Approval> = votes.iter().map(|(w, ok)| Approval {
            by: who[*w].into(),
            vote: if *ok { Vote::Approve } else { Vote::Reject },
        }).collect();
        let r = c.resolve(&vs);
        if r == Resolution::Allow {
            prop_assert!(!unresolvable);
            let approved = |b: &str| vs.iter().any(|v| v.by == b && v.vote == Vote::Approve);
            prop_assert!(approved("alice"));
            prop_assert!(approved("bob") || (arb_at < 1000 && approved("arb")));
        }
        prop_assert_eq!(r.verdict().is_permitting(), r == Resolution::Allow);
    }
}
