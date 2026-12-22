//! Behaviour equivalence of the gate refactor (design/refine-pep.md): the shipped
//! `Pep::execute` (rows 15 to 25 in `gate::admit`) against the pre-refactor pipeline kept
//! verbatim in `gate_equiv/reference.rs`. Both run on generated scenarios, each with its
//! own fresh, identically configured stores; after every call the results, the refusal
//! codes, the audit entries (byte for byte), the spent set, the revocation queries and the
//! effect count must be identical.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;
#[path = "gate_equiv/reference.rs"]
mod reference;

use common::{ACTION, Case, Dec, EXPIRES, Env, ISSUED, NOW};
use dos_core::canon::to_jcs;
use dos_core::verdict::Verdict;
use dos_pep::{Code, Request};
use std::collections::BTreeMap;
use std::sync::atomic::Ordering;

/// xorshift64*: deterministic, no dependency.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn pick<'a, T>(&mut self, xs: &'a [T]) -> &'a T {
        &xs[(self.next() % xs.len() as u64) as usize]
    }
    fn chance(&mut self, num: u64, den: u64) -> bool {
        self.next() % den < num
    }
}

const VERDICTS: [Verdict; 5] = [
    Verdict::Allow,
    Verdict::Limit,
    Verdict::Contain,
    Verdict::Defer,
    Verdict::Deny,
];

/// Store switches for one call (applied identically to both environments).
#[derive(Clone, Debug)]
struct Switches {
    keys_fail: bool,
    rev_fail: bool,
    epoch_fail: bool,
    min_epoch: u64,
    revoked: Vec<String>,
    spent_invalid: bool,
    spent_fail: bool,
    /// Fail the audit append with this 0-based index from now on (relative), or never.
    audit_fail_rel: Option<usize>,
}

fn gen_case(r: &mut Rng) -> (Case, Switches) {
    let mut d = Dec::allow();
    let field = |d: Dec, k: &str, choices: &[Option<&str>], r: &mut Rng| -> Dec {
        match r.pick(choices) {
            Some(v) => d.set(k, v),
            None => d.drop_field(k),
        }
    };
    d = field(
        d,
        "verdict",
        &[
            Some("\"ALLOW\""),
            Some("\"ALLOW\""),
            Some("\"LIMIT\""),
            Some("\"CONTAIN\""),
            Some("\"DEFER\""),
            Some("\"DENY\""),
            Some("\"allow\""),
            None,
        ],
        r,
    );
    if r.chance(1, 2) {
        d = d.set("verdict", "\"ALLOW\"");
    }
    if r.chance(1, 6) {
        d = field(
            d,
            "token_id",
            &[None, Some("\"\""), Some("\"tok-2\""), Some("7")],
            r,
        );
    }
    if r.chance(1, 6) {
        let late = (NOW + 1).to_string();
        let v = late.as_str();
        d = d.set("issued_at_ms", v);
    }
    if r.chance(1, 4) {
        let at_now = NOW.to_string();
        let past = (ISSUED + 1).to_string();
        let choices = [
            None,
            Some(at_now.as_str()),
            Some(past.as_str()),
            Some("\"x\""),
        ];
        d = field(d, "token_expires_at_ms", &choices, r);
    }
    if r.chance(1, 6) {
        d = field(
            d,
            "capability",
            &[None, Some("\"tool:other\""), Some("\"send\""), Some("3")],
            r,
        );
    }
    if r.chance(1, 3) {
        d = field(
            d,
            "containment",
            &[
                Some(r#"{"allowed_tools":["send"]}"#),
                Some(r#"{"allowed_tools":["x"]}"#),
                Some(r#"{"allowed_tools":"send"}"#),
                Some(r#"{"other":1}"#),
                Some("5"),
            ],
            r,
        );
    }
    if r.chance(1, 3) {
        d = field(
            d,
            "transformed_payload",
            &[Some(r#"{"amt":1}"#), Some(r#"{}"#), Some("\"p\"")],
            r,
        );
    }
    if r.chance(1, 4) {
        let epochs: &[Option<&str>] = if r.chance(1, 8) {
            &[Some("-1"), Some("\"e\"")]
        } else {
            &[Some("0"), Some("5"), None]
        };
        d = field(d, "epoch", epochs, r);
    }
    if r.chance(1, 5) {
        d = field(
            d,
            "capability_ids",
            &[
                Some(r#"["c1"]"#),
                Some(r#"["c1","c2"]"#),
                Some(r#"["c2"]"#),
                Some("[1]"),
            ],
            r,
        );
    }
    let mut c = Case::new().dec(d);
    // mostly permitting live inputs, so the later rows are reached
    let live = |r: &mut Rng| {
        if r.chance(3, 4) {
            *r.pick(&[
                Verdict::Allow,
                Verdict::Allow,
                Verdict::Limit,
                Verdict::Contain,
            ])
        } else {
            *r.pick(&VERDICTS)
        }
    };
    let n = (r.next() % 4) as usize;
    let evs: Vec<Verdict> = (0..n).map(|_| live(r)).collect();
    let a = live(r);
    c = c.auth(a, &evs);
    if r.chance(1, 8) {
        c = c.token("tok-2");
    }
    if r.chance(1, 8) {
        c = c.now(*r.pick(&[
            NOW - 4_000,
            NOW + 3_000,
            EXPIRES,
            9_007_199_254_740_992,
            i64::MIN,
        ]));
    }
    if r.chance(1, 25) {
        c = c.sig(&"0".repeat(128));
    }
    if r.chance(1, 40) {
        c = c.action(r#"{"actor":"alice","tool":"send"}"#);
    }
    let sw = Switches {
        keys_fail: r.chance(1, 40),
        rev_fail: r.chance(1, 15),
        epoch_fail: r.chance(1, 15),
        min_epoch: *r.pick(&[0, 0, 0, 3]),
        revoked: match r.next() % 12 {
            0 => vec!["tok-1".into()],
            1 => vec!["c2".into()],
            _ => vec![],
        },
        spent_invalid: r.chance(1, 15),
        spent_fail: r.chance(1, 12),
        audit_fail_rel: match r.next() % 12 {
            0 => Some(0),
            1 => Some(1),
            _ => None,
        },
    };
    (c, sw)
}

fn apply(env: &Env, sw: &Switches) {
    env.keys.fail.store(sw.keys_fail, Ordering::SeqCst);
    env.rev.fail.store(sw.rev_fail, Ordering::SeqCst);
    env.rev.fail_epoch.store(sw.epoch_fail, Ordering::SeqCst);
    env.rev.min_epoch.store(sw.min_epoch, Ordering::SeqCst);
    *env.rev.revoked.lock().unwrap() = sw.revoked.clone();
    env.spent.invalid.store(sw.spent_invalid, Ordering::SeqCst);
    env.spent.fail.store(sw.spent_fail, Ordering::SeqCst);
    let calls = env.audit.calls.load(Ordering::SeqCst) as i64;
    let at = sw.audit_fail_rel.map_or(-1, |k| calls + k as i64);
    env.audit.fail_at.store(at, Ordering::SeqCst);
}

/// What one call produced, in a comparable form.
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Ran {
        result: Result<String, ()>,
        intent: (u64, String),
        outcome: Result<(u64, String), String>,
    },
    Refused {
        code: Code,
        audit: Result<(u64, String), String>,
    },
}

fn effect_text(tool: &str, payload: &dos_core::canon::Value) -> Result<String, ()> {
    let jcs = to_jcs(payload).map_err(|_| ())?;
    Ok(format!(
        "{}|{}",
        tool,
        String::from_utf8(jcs).map_err(|_| ())?
    ))
}

fn receipt(
    r: &Result<dos_core::store::AuditReceipt, dos_core::store::StoreError>,
) -> Result<(u64, String), String> {
    match r {
        Ok(x) => Ok((x.seq, x.entry_hash.clone())),
        Err(e) => Err(format!("{e:?}")),
    }
}

fn run_new(env: &Env, pep: &common::TestPep<'_>, c: &Case) -> Outcome {
    match c.run(env, pep) {
        Ok(x) => Outcome::Ran {
            result: x.result,
            intent: (x.intent.seq, x.intent.entry_hash.clone()),
            outcome: receipt(&x.outcome),
        },
        Err(e) => Outcome::Refused {
            code: e.code,
            audit: receipt(&e.audit),
        },
    }
}

type RefPep<'a> = reference::pep::Pep<'a, common::Keys, common::Rev, common::Spent, common::Audit>;

fn run_ref(env: &Env, pep: &RefPep<'_>, c: &Case) -> Outcome {
    let bytes = c
        .dec_bytes
        .clone()
        .unwrap_or_else(|| c.dec.json().into_bytes());
    let sig = c.sig.clone().unwrap_or_else(|| env.sign(&c.dec));
    let req = Request {
        decision: &bytes,
        signature: &sig,
        action: c.action.as_bytes(),
        token_id: &c.token,
        now_unix_ms: c.now,
        authority: c.authority,
        evaluators: &c.evaluators,
    };
    let r = pep.execute(&req, |permit| {
        env.effects.fetch_add(1, Ordering::SeqCst);
        effect_text(permit.tool(), permit.payload())
    });
    match r {
        Ok(x) => Outcome::Ran {
            result: x.result,
            intent: (x.intent.seq, x.intent.entry_hash.clone()),
            outcome: receipt(&x.outcome),
        },
        Err(e) => Outcome::Refused {
            code: e.code,
            audit: receipt(&e.audit),
        },
    }
}

fn state(env: &Env) -> (Vec<String>, Vec<String>, Vec<Vec<String>>, usize) {
    let mut spent: Vec<String> = env.spent.inner.lock().unwrap().iter().cloned().collect();
    spent.sort();
    (
        env.audit.texts(),
        spent,
        env.rev.seen.lock().unwrap().clone(),
        env.effect_count(),
    )
}

fn label(o: &Outcome) -> String {
    match o {
        Outcome::Ran { .. } => "ran".into(),
        Outcome::Refused { code, .. } => code.as_str().into(),
    }
}

#[test]
fn gate_refactor_is_behaviour_equivalent_to_the_reference() {
    let mut r = Rng(0x9E37_79B9_7F4A_7C15);
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    let scenarios = 1_500;
    let mut calls = 0usize;
    for s in 0..scenarios {
        let (env_new, env_ref) = (Env::new(), Env::new());
        let pep_new = env_new.pep();
        let pep_ref =
            reference::pep::Pep::new(&env_ref.keys, &env_ref.rev, &env_ref.spent, &env_ref.audit);
        let steps = 1 + (r.next() % 4) as usize;
        let mut prev: Option<(Case, Switches)> = None;
        for k in 0..steps {
            let (c, sw) = match prev.take() {
                Some(p) if r.chance(1, 2) => p,
                _ => gen_case(&mut r),
            };
            prev = Some((c.clone(), sw.clone()));
            // sign once; both pipelines get the same bytes
            let c = if c.sig.is_none() {
                let sig = env_new.sign(&c.dec);
                c.sig(&sig)
            } else {
                c
            };
            apply(&env_new, &sw);
            apply(&env_ref, &sw);
            let a = run_new(&env_new, &pep_new, &c);
            let b = run_ref(&env_ref, &pep_ref, &c);
            assert_eq!(
                a,
                b,
                "scenario {s} step {k}: results differ\ncase: dec={} token={} now={} auth={:?} evs={:?}\nswitches: {sw:?}",
                c.dec.json(),
                c.token,
                c.now,
                c.authority,
                c.evaluators
            );
            assert_eq!(
                state(&env_new),
                state(&env_ref),
                "scenario {s} step {k}: store state differs"
            );
            *seen.entry(label(&a)).or_default() += 1;
            calls += 1;
        }
    }
    println!("{calls} calls in {scenarios} scenarios; outcomes: {seen:?}");
    // Every row the gate decides (15 to 25) and a grant must occur, or the test proves little.
    for must in [
        "ran",
        "verdict_defer",
        "verdict_deny",
        "missing_token",
        "token_mismatch",
        "not_yet_valid",
        "expired",
        "capability_mismatch",
        "revocation_unavailable",
        "revoked",
        "stale_epoch",
        "contain_not_allowed",
        "limit_without_payload",
        "audit_unavailable",
        "spent_store_unavailable",
        "already_spent",
        "bad_token_id",
    ] {
        assert!(
            seen.get(must).copied().unwrap_or(0) > 0,
            "outcome {must} never generated: {seen:?}"
        );
    }
}

/// The gate's own `meet`/fold against `dos_core::verdict`, exhaustively for every evaluator
/// list of length up to 3 (the meet is associative and idempotent, so longer lists add no
/// new case to a five-element chain).
#[test]
fn gate_fold_matches_dos_core_compose_with_exhaustively() {
    // Reached through `Pep::execute` only (the gate is private): ALLOW decision, any
    // authority and evaluators; the verdict the effect sees is the gate's fold.
    let mut lists: Vec<Vec<Verdict>> = vec![vec![]];
    for len in 1..=3 {
        let mut next = Vec::new();
        for l in lists.iter().filter(|l| l.len() == len - 1) {
            for v in VERDICTS {
                let mut m = l.clone();
                m.push(v);
                next.push(m);
            }
        }
        lists.extend(next);
    }
    let mut checked = 0;
    for signed in ["ALLOW", "LIMIT", "CONTAIN", "DEFER", "DENY"] {
        for auth in VERDICTS {
            for evs in &lists {
                let env = Env::new();
                let pep = env.pep();
                let dec = Dec::allow()
                    .set("verdict", &format!("\"{signed}\""))
                    .set("transformed_payload", r#"{"amt":1}"#)
                    .set("containment", r#"{"allowed_tools":["send"]}"#);
                let want = dos_core::verdict::meet(
                    dos_core::verdict::parse(signed),
                    dos_core::verdict::compose_with(auth, evs.iter().copied()),
                );
                let got = Case::new().dec(dec).auth(auth, evs).run(&env, &pep);
                match (want.is_permitting(), &got) {
                    (true, Ok(x)) => assert!(x.result.is_ok(), "effect failed"),
                    (false, Err(e)) => assert_eq!(
                        e.code,
                        if want == Verdict::Defer {
                            Code::VerdictDefer
                        } else {
                            Code::VerdictDeny
                        }
                    ),
                    _ => panic!(
                        "signed {signed} auth {auth:?} evs {evs:?}: want {want:?}, got {}",
                        got.is_ok()
                    ),
                }
                if let Ok(x) = &got {
                    // the intent entry carries the effective verdict
                    let _ = x;
                    let texts = env.audit.texts();
                    assert!(
                        texts[0].contains(&format!("\"verdict\":\"{}\"", want.as_str())),
                        "{texts:?}"
                    );
                }
                checked += 1;
            }
        }
    }
    assert_eq!(checked, 5 * 5 * (1 + 5 + 25 + 125));
    let _ = ACTION;
}
