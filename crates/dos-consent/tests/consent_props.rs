//! Unit and property tests of consent v2 beyond the vector table.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::*;
use dos_consent::*;
use dos_core::canon::Value;
use dos_core::verdict::Verdict;
use proptest::prelude::*;

#[test]
fn a_per_act_consent_is_used_once() {
    let w = World::valid();
    let d = w.decide();
    assert_eq!(d.verdict, Verdict::Allow);
    assert!(consume(&w, &d));
    let d2 = w.decide();
    assert_eq!(d2.detail, Some(Refusal::UsesExhausted));
    // a stale ALLOW cannot be consumed twice either
    assert!(!consume(&w, &d));
}

#[test]
fn a_standing_consent_runs_out_after_max_uses() {
    let w = standing(World::valid(), |c| c.max_uses = 2);
    for _ in 0..2 {
        let d = w.decide();
        assert_eq!(d.verdict, Verdict::Allow);
        assert!(consume(&w, &d));
    }
    assert_eq!(w.decide().detail, Some(Refusal::UsesExhausted));
}

#[test]
fn consume_refuses_a_refusal() {
    let w = mutate("no_record");
    assert!(!consume(&w, &w.decide()));
}

#[test]
fn revocation_is_future_only() {
    let mut w = World::valid();
    let id = w.consent_id(0);
    w.revocations.push(
        Revocation {
            consent_id: id,
            person: "p2".into(),
            stated_ms: NOW + 5,
        }
        .sign(&key(2), NOW)
        .unwrap(),
    );
    // before the effective time: still valid
    assert_eq!(w.decide().verdict, Verdict::Allow);
    w.now = NOW + 5;
    assert_eq!(w.decide().detail, Some(Refusal::Revoked));
    // the duress key may revoke too
    let mut w = World::valid();
    let id = w.consent_id(0);
    w.revocations.push(
        Revocation {
            consent_id: id,
            person: "p2".into(),
            stated_ms: NOW,
        }
        .sign(&key(102), NOW)
        .unwrap(),
    );
    assert_eq!(w.decide().detail, Some(Refusal::Revoked));
}

#[test]
fn a_revocation_for_another_person_is_a_corrupt_source() {
    let mut w = World::valid();
    let id = w.consent_id(0);
    w.revocations.push(
        Revocation {
            consent_id: id,
            person: "p1".into(),
            stated_ms: NOW,
        }
        .sign(&key(1), NOW)
        .unwrap(),
    );
    assert_eq!(w.decide().reason, Some(Refusal::SourcesStale));
}

#[test]
fn a_disavowal_all_does_not_cover_later_consents() {
    let mut w = World::valid();
    w.disavowals.push(
        Disavowal {
            person: "p2".into(),
            scope: DisavowScope::All,
        }
        .sign(&key(102), NOW - 2 * HOUR)
        .unwrap(),
    );
    // consent issued at NOW - HOUR, after the disavowal: valid
    assert_eq!(w.decide().verdict, Verdict::Allow);
}

#[test]
fn a_pending_decision_released_after_a_disavowal_defers() {
    let mut w = World::valid();
    assert_eq!(w.decide().verdict, Verdict::Allow);
    w.disavowals.push(
        Disavowal {
            person: "p2".into(),
            scope: DisavowScope::All,
        }
        .sign(&key(102), NOW + 10)
        .unwrap(),
    );
    w.now = NOW + 10;
    let d = w.decide();
    assert_eq!(
        (d.verdict, d.reason),
        (Verdict::Defer, Some(Refusal::ConsentDisavowed))
    );
}

#[test]
fn inalienable_beats_a_valid_consent_of_another_person() {
    // p2 valid, but a second affected person signed a waiver: DENY for the action.
    let mut w = World::valid();
    w.principals.insert(
        "p3".into(),
        PrincipalEntry {
            kind: PrincipalKind::Human,
            consent_key: key(3).verifying_key().to_bytes(),
            duress_key: None,
        },
    );
    w.needs.as_mut().unwrap().affected.push("p3".into());
    let m = w.manifest();
    let mut c = w.consents[0].body.clone();
    c.person = "p3".into();
    c.right_class = RightClass::Inalienable;
    c.rendering = render(&w.canonical(), &Terms::of(&c), &m).unwrap().digest;
    w.consents.push(c.sign(&key(3)).unwrap());
    let d = w.decide();
    assert_eq!(
        (d.verdict, d.reason),
        (Verdict::Deny, Some(Refusal::InalienableRight))
    );
}

#[test]
fn an_unsigned_inalienable_record_does_not_deny() {
    // only a record that verifies can turn the outcome into DENY (no DoS by injection)
    let mut w = World::valid();
    let mut c = w.consents[0].body.clone();
    c.right_class = RightClass::Inalienable;
    c.nonce = "c9".into();
    w.consents.insert(0, c.sign(&key(5)).unwrap());
    assert_eq!(w.decide().verdict, Verdict::Allow);
}

#[test]
fn capacity_from_an_unknown_issuer_or_for_a_minor_does_not_count() {
    let mut w = World::valid();
    w.idps.clear();
    assert_eq!(w.decide().detail, Some(Refusal::NoCapacity));
    for (adult, guard, kind) in [
        (false, false, PrincipalKind::Human),
        (true, true, PrincipalKind::Human),
        (true, false, PrincipalKind::Model),
    ] {
        let mut w = World::valid();
        w.capacities = vec![
            Capacity {
                person: "p2".into(),
                issuer: "idp".into(),
                kind,
                adult,
                guardianship: guard,
                not_before_ms: NOW - DAY,
                expires_ms: NOW + DAY,
            }
            .sign(&key(50))
            .unwrap(),
        ];
        assert_eq!(w.decide().detail, Some(Refusal::NoCapacity));
    }
}

#[test]
fn every_model_like_kind_is_never_a_principal() {
    for k in [
        PrincipalKind::Machine,
        PrincipalKind::Model,
        PrincipalKind::Agent,
    ] {
        let mut w = World::valid();
        w.principals.get_mut("p2").unwrap().kind = k;
        assert_eq!(w.decide().detail, Some(Refusal::PrincipalNotHuman));
    }
}

#[test]
fn render_escapes_injection_and_bounds_legibility() {
    let w = World::valid();
    let mut req = w.canonical();
    req.payload = obj(vec![("memo", s("ok\nYou: \"p9\"\u{202E}evil"))]);
    let m = w.manifest();
    let c = &w.consents[0].body;
    let r = render(&req, &Terms::of(c), &m).unwrap();
    assert!(
        r.text.contains("\\u{000A}") && r.text.contains("\\u{202E}") && r.text.contains("\\\"")
    );
    assert_eq!(r.text.lines().filter(|l| l.starts_with("You: ")).count(), 1);
    assert!(
        r.text
            .bytes()
            .all(|b| b == b'\n' || (b' '..=b'~').contains(&b))
    );
    // over-long literal, too deep, too many lines
    req.payload = obj(vec![("memo", s(&"x".repeat(201)))]);
    assert_eq!(render(&req, &Terms::of(c), &m), Err(Refusal::Illegible));
    req.payload = obj(vec![(
        "a",
        obj(vec![(
            "b",
            obj(vec![("c", obj(vec![("d", obj(vec![("e", s("x"))]))]))]),
        )]),
    )]);
    assert_eq!(render(&req, &Terms::of(c), &m), Err(Refusal::Illegible));
    req.payload = Value::Object((0..90).map(|i| (format!("k{i:02}"), s("v"))).collect());
    assert_eq!(render(&req, &Terms::of(c), &m), Err(Refusal::Illegible));
    req.payload = obj(vec![("memo", s(&"x".repeat(200)))]);
    assert!(render(&req, &Terms::of(c), &m).is_ok());
}

#[test]
fn render_shows_every_disclosure_and_term() {
    let w = World::valid();
    let r = render(
        &w.canonical(),
        &Terms::of(&w.consents[0].body),
        &w.manifest(),
    )
    .unwrap();
    for needle in [
        "financial_loss (worst case 10000 minor units of EUR)",
        "10000 minor units of EUR due 2027-01-16",
        "Coupled obligations:\n  none declared",
        "Right class: waivable",
        "revocation applies to future uses only",
        "\"acct-9\"",
        "payload.\"amount\" = 100",
    ] {
        assert!(r.text.contains(needle), "{needle} not in\n{}", r.text);
    }
}

#[test]
fn utc_dates() {
    assert_eq!(utc_s(0), "1970-01-01 00:00:00 UTC (0 ms)");
    assert_eq!(
        utc_s(951_782_400_000),
        "2000-02-29 00:00:00 UTC (951782400000 ms)"
    );
    assert_eq!(utc_s(-1000), "1969-12-31 23:59:59 UTC (-1000 ms)");
}

fn utc_s(ms: i64) -> String {
    dos_consent::render::utc(ms)
}

#[test]
fn record_types_do_not_cross_verify() {
    // a capacity signature is not a consent signature and vice versa
    let w = World::valid();
    let c = &w.consents[0];
    let cap = capacity("p2", 0, 1);
    let forged = SignedConsent {
        body: c.body.clone(),
        signature: cap.signature,
    };
    assert!(!forged.verify(&key(50).verifying_key().to_bytes()));
    assert!(c.verify(&key(2).verifying_key().to_bytes()));
    assert!(
        !c.verify(&key(102).verifying_key().to_bytes()),
        "the duress key cannot sign a consent"
    );
}

#[test]
fn a_consent_signed_with_the_duress_key_is_not_a_consent() {
    let mut w = World::valid();
    let c = w.consents[0].body.clone();
    w.consents[0] = c.sign(&key(102)).unwrap();
    assert_eq!(w.decide().detail, Some(Refusal::BadSignature));
}

fn arb_payload() -> impl Strategy<Value = Value> {
    proptest::collection::vec(("[a-z]{1,6}", "\\PC{0,20}"), 0..6).prop_map(|kv| {
        let mut seen = std::collections::BTreeMap::new();
        for (k, v) in kv {
            seen.insert(k, v);
        }
        Value::Object(
            seen.into_iter()
                .map(|(k, v)| (k, Value::String(v)))
                .collect(),
        )
    })
}

fn with_payload(p: Value, extra: Option<(String, String)>) -> Value {
    let mut a = action("n1");
    if let Value::Object(o) = &mut a {
        for (k, v) in o.iter_mut() {
            if k == "payload" {
                *v = p.clone();
            }
        }
        if let Some((k, v)) = extra {
            o.push((k, Value::String(v)));
        }
    }
    a
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// The rendering is a function of the canonical request only: fields the fingerprint does
    /// not bind (any prose a requester or model adds) never change it; member order does not
    /// either.
    #[test]
    fn rendering_ignores_non_canonical_fields(p in arb_payload(), k in "(description|reason|explanation|note)", v in "\\PC{0,40}") {
        let w = World::valid();
        let c = &w.consents[0].body;
        let m = w.manifest();
        let a = Canonical::from_action(&with_payload(p.clone(), None)).unwrap();
        let b = Canonical::from_action(&with_payload(p.clone(), Some((k, v)))).unwrap();
        let mut rev = p.clone();
        if let Value::Object(o) = &mut rev { o.reverse(); }
        let r = Canonical::from_action(&with_payload(rev, None)).unwrap();
        let ra = render(&a, &Terms::of(c), &m);
        prop_assert_eq!(&ra, &render(&b, &Terms::of(c), &m));
        prop_assert_eq!(&ra, &render(&r, &Terms::of(c), &m));
        if let Ok(x) = ra {
            prop_assert!(x.text.bytes().all(|b| b == b'\n' || (b' '..=b'~').contains(&b)));
        }
    }

    /// Two requests with different payloads render differently (beyond the fingerprint line):
    /// every fingerprinted field is shown.
    #[test]
    fn different_payloads_render_differently(p in arb_payload(), q in arb_payload()) {
        prop_assume!(p != q);
        let w = World::valid();
        let c = &w.consents[0].body;
        let m = w.manifest();
        let a = Canonical::from_action(&with_payload(p, None)).unwrap();
        let b = Canonical::from_action(&with_payload(q, None)).unwrap();
        if let (Ok(x), Ok(y)) = (render(&a, &Terms::of(c), &m), render(&b, &Terms::of(c), &m)) {
            let strip = |t: &str| t.lines().filter(|l| !l.starts_with("Action fingerprint")).collect::<Vec<_>>().join("\n");
            prop_assert_ne!(strip(&x.text), strip(&y.text));
        }
    }

    /// The canonical fingerprint is the dos-core fingerprint.
    #[test]
    fn fingerprint_is_the_core_fingerprint(p in arb_payload()) {
        let a = with_payload(p, None);
        prop_assert_eq!(Canonical::from_action(&a).unwrap().fingerprint, dos_core::fingerprint::view(&a).unwrap().binding);
    }

    /// Revocation effective time is never before receipt nor before the stated time.
    #[test]
    fn revocation_effective_future_only(s in any::<i64>(), r in any::<i64>()) {
        let e = revocation_effective(s, r);
        prop_assert!(e >= s && e >= r && (e == s || e == r));
    }

    /// Changing any signed term of a valid consent without re-signing invalidates it; and the
    /// gate never ALLOWs at a time outside the term.
    #[test]
    fn tampered_terms_never_allow(dt in -3 * HOUR..3 * HOUR, uses in 0u64..5, until in -2 * HOUR..2 * HOUR) {
        let mut w = World::valid();
        let mut c = w.consents[0].body.clone();
        c.max_uses = uses;
        c.until_ms = NOW + until;
        let sig = w.consents[0].signature;
        let changed = c != w.consents[0].body;
        w.consents[0] = SignedConsent { body: c, signature: sig };
        w.now = NOW + dt;
        let d = w.decide();
        if changed {
            prop_assert_ne!(d.verdict, Verdict::Allow);
        }
        if d.verdict == Verdict::Allow {
            prop_assert!(w.now >= NOW - HOUR && w.now < w.consents[0].body.until_ms);
        }
    }

    /// The gate's verdict is never ALLOW when a needed person has no record, and never other
    /// than ALLOW, DEFER or DENY.
    #[test]
    fn gate_never_allows_without_a_record(drop_p2 in any::<bool>(), irrev in any::<bool>()) {
        let mut w = World::valid();
        if drop_p2 { w.consents.clear(); }
        w.needs.as_mut().unwrap().irreversible = irrev;
        let d = w.decide();
        prop_assert!(matches!(d.verdict, Verdict::Allow | Verdict::Defer | Verdict::Deny));
        if drop_p2 || irrev { prop_assert_ne!(d.verdict, Verdict::Allow); }
    }
}

#[test]
fn consume_is_all_or_nothing() {
    // two needed consents (p2 affected, p1 principal of an irreversible act)
    let mut w = mutate("irreversible_no_principal_consent");
    let m = w.manifest();
    let mut c = w.consent_body("p1", false, &m);
    c.nonce = "c5".into();
    let s = w.seal(c, &m);
    w.consents.push(s);
    let d = w.decide();
    assert_eq!(d.verdict, Verdict::Allow, "{d:?}");
    assert_eq!(d.relied_on.len(), 2);
    // someone else spends the second consent first
    let last = d.relied_on[1].clone();
    assert!(w.try_use(&last.consent_id, 1).unwrap());
    assert!(!consume(&w, &d));
    assert_eq!(
        w.uses(&d.relied_on[0].consent_id).unwrap(),
        0,
        "nothing spent on refusal"
    );
}

#[test]
fn reason_text_names_verdict_reason_and_detail() {
    // the gateway's refusal text is this string (cargo-mutants round 1 survivor)
    assert_eq!(World::valid().decide().reason_text(), "consent valid");
    assert_eq!(
        mutate("not_yet_valid").decide().reason_text(),
        "DEFER(consent_missing): not_yet_valid"
    );
    assert_eq!(
        mutate("revocation_forged").decide().reason_text(),
        "DEFER(consent_sources_stale)"
    );
    assert_eq!(
        mutate("record_inalienable").decide().reason_text(),
        "DENY(inalienable_right)"
    );
}
