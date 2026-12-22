//! Review test: every fingerprinted field and every consent term must reach the screen.
//! Mutants that drop one line from `render` (purpose, labels, reference, actor, capability,
//! uses, until, settlement, requester, risk bound, payee, obligation end, cost due date, ...)
//! survive the shipped test suite on 7e6501f; this file kills them.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use dos_consent::*;
use dos_core::canon::{Number, Value};

fn s(x: &str) -> Value {
    Value::String(x.into())
}

fn action(f: impl Fn(&mut Vec<(String, Value)>)) -> Value {
    let mut o = vec![
        ("actor".to_string(), s("agent-1")),
        ("capability".to_string(), s("tool:bank/transfer")),
        ("action_purpose".to_string(), s("pay-invoice")),
        (
            "data_labels".to_string(),
            Value::Array(vec![s("pii"), s("finance")]),
        ),
        ("action_ref".to_string(), s("ref-1")),
        (
            "payload".to_string(),
            Value::Object(vec![
                ("to".to_string(), s("acct-9")),
                (
                    "amount".to_string(),
                    Value::Number(Number::new(100.0).unwrap()),
                ),
            ]),
        ),
    ];
    f(&mut o);
    Value::Object(o)
}

fn set(o: &mut [(String, Value)], k: &str, v: Value) {
    for e in o.iter_mut() {
        if e.0 == k {
            e.1 = v.clone();
        }
    }
}

fn terms() -> Terms<'static> {
    Terms {
        person: "p2",
        standing: false,
        right_class: "waivable",
        since_ms: 1_000_000,
        until_ms: 2_000_000,
        max_uses: 1,
        at_will: true,
        settlement: "none",
        manifest_digest: "ab",
    }
}

fn manifest() -> Disclosure {
    Disclosure {
        requester: "p1".into(),
        subject: "x".into(),
        risks: vec![Risk {
            code: RiskCode::FinancialLoss,
            max_loss_minor: Some(500),
            currency: Some("EUR".into()),
        }],
        costs: vec![Cost {
            amount_minor: 700,
            currency: "EUR".into(),
            due_ms: 3_000_000,
            payee: "bob".into(),
        }],
        obligations: vec![Obligation {
            code: ObligationCode::Subscription,
            counterparty: "bob".into(),
            until_ms: Some(4_000_000),
        }],
        complete: true,
    }
}

fn text(a: &Value, t: &Terms<'_>, m: &Disclosure) -> String {
    let req = Canonical::from_action(a).unwrap();
    render(&req, t, m).unwrap().text
}

#[test]
fn every_fingerprinted_field_changes_the_screen() {
    let t = terms();
    let m = manifest();
    let base = text(&action(|_| {}), &t, &m);
    let variants: Vec<(&str, Value)> = vec![
        ("actor", action(|o| set(o, "actor", s("agent-2")))),
        (
            "capability",
            action(|o| set(o, "capability", s("tool:bank/refund"))),
        ),
        ("purpose", action(|o| set(o, "action_purpose", s("gift")))),
        (
            "labels",
            action(|o| set(o, "data_labels", Value::Array(vec![s("pii")]))),
        ),
        ("reference", action(|o| set(o, "action_ref", s("ref-2")))),
        (
            "payload",
            action(|o| {
                set(
                    o,
                    "payload",
                    Value::Object(vec![("to".to_string(), s("acct-8"))]),
                )
            }),
        ),
    ];
    for (name, a) in variants {
        assert_ne!(
            text(&a, &t, &m),
            base,
            "changing the {name} does not change what the person sees"
        );
    }
}

#[test]
fn every_term_changes_the_screen() {
    let a = action(|_| {});
    let m = manifest();
    let base = text(&a, &terms(), &m);
    let variants: Vec<(&str, Terms<'static>)> = vec![
        (
            "person",
            Terms {
                person: "p3",
                ..terms()
            },
        ),
        (
            "standing",
            Terms {
                standing: true,
                ..terms()
            },
        ),
        (
            "right_class",
            Terms {
                right_class: "inalienable",
                ..terms()
            },
        ),
        (
            "since",
            Terms {
                since_ms: 1_000_001,
                ..terms()
            },
        ),
        (
            "until",
            Terms {
                until_ms: 2_000_001,
                ..terms()
            },
        ),
        (
            "max_uses",
            Terms {
                max_uses: 2,
                ..terms()
            },
        ),
        (
            "at_will",
            Terms {
                at_will: false,
                ..terms()
            },
        ),
        (
            "settlement",
            Terms {
                settlement: "pro_rata",
                ..terms()
            },
        ),
        (
            "manifest_digest",
            Terms {
                manifest_digest: "cd",
                ..terms()
            },
        ),
    ];
    for (name, t) in variants {
        assert_ne!(text(&a, &t, &m), base, "term {name} is not shown");
    }
}

#[test]
fn every_disclosure_member_changes_the_screen() {
    let a = action(|_| {});
    let t = terms();
    let base = text(&a, &t, &manifest());
    let mut variants: Vec<(&str, Disclosure)> = Vec::new();
    let mut m = manifest();
    m.requester = "p9".into();
    variants.push(("requester", m));
    let mut m = manifest();
    m.complete = false;
    variants.push(("complete", m));
    let mut m = manifest();
    m.risks[0].code = RiskCode::DataDisclosure;
    variants.push(("risk code", m));
    let mut m = manifest();
    m.risks[0].max_loss_minor = Some(501);
    variants.push(("risk bound", m));
    let mut m = manifest();
    m.risks[0].currency = Some("USD".into());
    variants.push(("risk currency", m));
    let mut m = manifest();
    m.costs[0].amount_minor = 701;
    variants.push(("cost amount", m));
    let mut m = manifest();
    m.costs[0].currency = "USD".into();
    variants.push(("cost currency", m));
    let mut m = manifest();
    m.costs[0].due_ms = 3_000_001;
    variants.push(("cost due", m));
    let mut m = manifest();
    m.costs[0].payee = "eve".into();
    variants.push(("payee", m));
    let mut m = manifest();
    m.obligations[0].code = ObligationCode::AutoRenewal;
    variants.push(("obligation code", m));
    let mut m = manifest();
    m.obligations[0].counterparty = "eve".into();
    variants.push(("counterparty", m));
    let mut m = manifest();
    m.obligations[0].until_ms = Some(4_000_001);
    variants.push(("obligation end", m));
    let mut m = manifest();
    m.obligations[0].until_ms = None;
    variants.push(("obligation no end", m));
    for (name, m) in variants {
        assert_ne!(
            text(&a, &t, &m),
            base,
            "disclosure member {name} is not shown"
        );
    }
}
