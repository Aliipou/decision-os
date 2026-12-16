//! Workstream D (design/nosuper.md): k-of-n minting. No single key, no single party and no
//! coordinator can mint; one compromised key yields no execution; there is no break-glass.
//! Every decision here goes through the real PEP (`Pep::execute_quorum`).
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::collections::HashSet;
use std::sync::Mutex;

use dos_core::canon::{Value, parse_strict};
use dos_core::quorum::{QuorumError, QuorumMember, QuorumSet};
use dos_core::sign::{Domain, SigningKey};
use dos_core::store::{
    AuditReceipt, AuditSink, KeyStore, RevocationSource, Spend, SpentStore, StoreError,
};
use dos_core::verdict::Verdict;
use dos_kernel::budget::{AggregateCaps, CapRule, Measure, MemoryLedger, Scope};
use dos_kernel::quorum::decision_v2;
use dos_kernel::{
    ActionBuilder, CosignAnswer, CosignRequest, Cosigner, LocalCosigner, PolicySource, Proposal,
    QuorumDecided, QuorumMinted, QuorumMinter, QuorumMinterError, Target,
};
use dos_pep::{Code, Cosignature, Pep, QuorumSource, Request};
use proptest::prelude::*;

const NOW: i64 = 1_700_000_000_000;

type R = Result<(), String>;

fn e<T: std::fmt::Debug>(x: T) -> String {
    format!("{x:?}")
}

struct NoKeys;
impl KeyStore for NoKeys {
    fn verifying_key(&self, _kid: &str, _now: i64) -> Result<Option<[u8; 32]>, StoreError> {
        Ok(None)
    }
}
struct NoRev;
impl RevocationSource for NoRev {
    fn any_revoked(&self, _ids: &[String], _now: i64) -> Result<bool, StoreError> {
        Ok(false)
    }
    fn min_epoch(&self, _kid: &str) -> Result<u64, StoreError> {
        Ok(0)
    }
}
#[derive(Default)]
struct Spent(Mutex<HashSet<String>>);
impl SpentStore for Spent {
    fn try_spend(&self, id: &str, _exp: i64) -> Result<Spend, StoreError> {
        let mut s = self.0.lock().map_err(|_| StoreError::Unavailable)?;
        Ok(if s.insert(id.to_owned()) {
            Spend::First
        } else {
            Spend::AlreadySpent
        })
    }
}
#[derive(Default)]
struct Log(Mutex<Vec<Vec<u8>>>);
impl AuditSink for Log {
    fn append(&self, en: &[u8]) -> Result<AuditReceipt, StoreError> {
        let mut l = self.0.lock().map_err(|_| StoreError::Unavailable)?;
        l.push(en.to_vec());
        Ok(AuditReceipt {
            seq: l.len() as u64,
            entry_hash: format!("{:064x}", l.len()),
        })
    }
}
struct Trusted(QuorumSet);
impl QuorumSource for Trusted {
    fn quorum(&self, id: &str, _now: i64) -> Result<Option<QuorumSet>, StoreError> {
        Ok((id == self.0.id_hex()).then(|| self.0.clone()))
    }
}

struct Answer(Result<Verdict, String>);
impl PolicySource for Answer {
    fn decide(
        &self,
        _p: &Proposal<'_>,
        _h: &[String],
        _a: Option<&str>,
    ) -> Result<Verdict, String> {
        self.0.clone()
    }
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn member(seed: u8, party: &str) -> QuorumMember {
    QuorumMember {
        key: key(seed).verifying_key().to_bytes(),
        party: party.into(),
    }
}

/// Seeds 1..=n, each its own party.
fn set(k: usize, n: u8) -> Result<QuorumSet, String> {
    QuorumSet::new(
        k,
        (1..=n).map(|i| member(i, &format!("party-{i}"))).collect(),
    )
    .map_err(e)
}

fn local(
    seed: u8,
    q: &QuorumSet,
    v: Verdict,
    caps: Option<AggregateCaps<MemoryLedger>>,
) -> Box<dyn Cosigner + Send + Sync> {
    Box::new(LocalCosigner::new(
        key(seed),
        q,
        Answer(Ok(v)),
        caps,
        Box::new(|| NOW),
    ))
}

fn proposal(payload: &str) -> Result<Proposal<'static>, String> {
    Ok(Proposal {
        target: Target::Tool {
            server: "bank",
            tool: "pay",
        },
        actor: "agent:a",
        purpose: "",
        labels: &[],
        payload: parse_strict(payload.as_bytes()).map_err(e)?,
    })
}

fn run(
    q: &QuorumSet,
    decision: &[u8],
    action: &[u8],
    token: &str,
    cosigs: &[(String, String)],
    spent: &Spent,
) -> Result<(), Code> {
    let log = Log::default();
    let pep = Pep::new(&NoKeys, &NoRev, spent, &log);
    let req = Request {
        decision,
        signature: "",
        action,
        token_id: token,
        now_unix_ms: NOW + 1,
        authority: Verdict::Allow,
        evaluators: &[Verdict::Allow],
    };
    let cs: Vec<Cosignature<'_>> = cosigs
        .iter()
        .map(|(k, s)| Cosignature {
            kid: k,
            signature: s,
        })
        .collect();
    pep.execute_quorum(&Trusted(q.clone()), &req, &cs, |_| Ok::<(), ()>(()))
        .map(|_| ())
        .map_err(|r| r.code)
}

fn minted(m: &QuorumDecided) -> Result<&QuorumMinted, String> {
    match m {
        QuorumDecided::Minted(x) => Ok(x),
        QuorumDecided::Refused(v) => Err(format!("refused {v:?}")),
    }
}

#[test]
fn two_of_three_mints_and_the_pep_runs_it_once() -> R {
    let q = set(2, 3)?;
    let m = QuorumMinter::new(
        q.clone(),
        vec![
            local(1, &q, Verdict::Allow, None),
            local(2, &q, Verdict::Allow, None),
            local(3, &q, Verdict::Allow, None),
        ],
    )
    .map_err(e)?;
    let p = proposal(r#"{"amount":5}"#)?;
    let out = m
        .mint(&p, &[], None, &[], &[1; 16], &[2; 16], NOW)
        .map_err(e)?;
    let d = minted(&out.decided)?;
    assert_eq!(d.cosignatures.len(), 2);
    let spent = Spent::default();
    assert_eq!(
        run(
            &q,
            &d.decision,
            out.action.jcs(),
            &d.token_id,
            &d.cosignatures,
            &spent
        ),
        Ok(())
    );
    // One-time token: the same quorum decision never runs twice.
    assert_eq!(
        run(
            &q,
            &d.decision,
            out.action.jcs(),
            &d.token_id,
            &d.cosignatures,
            &spent
        ),
        Err(Code::AlreadySpent)
    );
    Ok(())
}

#[test]
fn one_compromised_key_yields_no_mint_and_no_execution() -> R {
    let q = set(2, 3)?;
    let p = proposal(r#"{"amount":1000000}"#)?;
    let action = ActionBuilder::build(&p, &[3; 16]).map_err(e)?;
    let token = "0a".repeat(16);
    let decision = decision_v2(q.id_hex(), action.jcs(), NOW, &token, "attacker").map_err(e)?;
    // The attacker holds key 1 and signs whatever it wants.
    let k1 = key(1);
    let sig = k1.sign(Domain::Decision, &decision).to_hex();
    let one = vec![(k1.kid().to_hex(), sig.clone())];
    assert_eq!(
        run(&q, &decision, action.jcs(), &token, &one, &Spent::default()),
        Err(Code::QuorumNotMet)
    );
    // Presenting the same signature twice does not count twice.
    let twice = vec![one[0].clone(), one[0].clone()];
    assert_eq!(
        run(
            &q,
            &decision,
            action.jcs(),
            &token,
            &twice,
            &Spent::default()
        ),
        Err(Code::DuplicateSigner)
    );
    // A second key outside the set does not help.
    let outsider = key(99);
    let pad = vec![
        one[0].clone(),
        (
            outsider.kid().to_hex(),
            outsider.sign(Domain::Decision, &decision).to_hex(),
        ),
    ];
    assert_eq!(
        run(&q, &decision, action.jcs(), &token, &pad, &Spent::default()),
        Err(Code::NotAQuorumMember)
    );
    // A junk signature claimed for a second member refuses the whole call.
    let junk = vec![one[0].clone(), (key(2).kid().to_hex(), sig)];
    assert_eq!(
        run(
            &q,
            &decision,
            action.jcs(),
            &token,
            &junk,
            &Spent::default()
        ),
        Err(Code::BadSignature)
    );
    // The one key as a v1 (single-key) signature: the quorum PEP refuses the version,
    // and a v2 decision with a lone signature is refused too.
    let log = Log::default();
    let spent = Spent::default();
    let pep = Pep::new(&NoKeys, &NoRev, &spent, &log);
    let req = Request {
        decision: &decision,
        signature: &one[0].1,
        action: action.jcs(),
        token_id: &token,
        now_unix_ms: NOW + 1,
        authority: Verdict::Allow,
        evaluators: &[Verdict::Allow],
    };
    let r = pep.execute_quorum(&Trusted(q.clone()), &req, &[], |_| Ok::<(), ()>(()));
    assert_eq!(r.map(|_| ()).map_err(|r| r.code), Err(Code::BadSignature));
    let r = pep.execute(&req, |_| Ok::<(), ()>(()));
    assert_eq!(r.map(|_| ()).map_err(|r| r.code), Err(Code::BadVersion));
    Ok(())
}

#[test]
fn one_compromised_cosigner_cannot_make_the_coordinator_mint() -> R {
    // The compromised cosigner always signs; the two honest ones say DENY.
    struct AlwaysSigns(SigningKey);
    impl Cosigner for AlwaysSigns {
        fn kid_hex(&self) -> String {
            self.0.kid().to_hex()
        }
        fn cosign(&self, r: &CosignRequest<'_>) -> CosignAnswer {
            CosignAnswer::Signed {
                kid: self.kid_hex(),
                signature: self.0.sign(Domain::Decision, r.decision).to_hex(),
            }
        }
    }
    let q = set(2, 3)?;
    let m = QuorumMinter::new(
        q.clone(),
        vec![
            Box::new(AlwaysSigns(key(1))),
            local(2, &q, Verdict::Deny, None),
            local(3, &q, Verdict::Defer, None),
        ],
    )
    .map_err(e)?;
    let out = m
        .mint(&proposal("{}")?, &[], None, &[], &[1; 16], &[2; 16], NOW)
        .map_err(e)?;
    match out.decided {
        QuorumDecided::Refused(v) => assert_eq!(v, Verdict::Deny),
        QuorumDecided::Minted(_) => return Err("one key minted".into()),
    }
    Ok(())
}

#[test]
fn a_faulty_cosigner_is_not_counted() -> R {
    // Returns junk, or a signature claimed for another member's kid.
    struct Junk(SigningKey, String);
    impl Cosigner for Junk {
        fn kid_hex(&self) -> String {
            self.0.kid().to_hex()
        }
        fn cosign(&self, r: &CosignRequest<'_>) -> CosignAnswer {
            let mut d = r.decision.to_vec();
            d.push(b' ');
            CosignAnswer::Signed {
                kid: self.1.clone(),
                signature: self.0.sign(Domain::Decision, &d).to_hex(),
            }
        }
    }
    let q = set(2, 3)?;
    for claimed in [key(1).kid().to_hex(), key(2).kid().to_hex()] {
        let m = QuorumMinter::new(
            q.clone(),
            vec![
                Box::new(Junk(key(1), claimed)),
                local(2, &q, Verdict::Allow, None),
                local(3, &q, Verdict::Allow, None),
            ],
        )
        .map_err(e)?;
        let out = m
            .mint(&proposal("{}")?, &[], None, &[], &[6; 16], &[6; 16], NOW)
            .map_err(e)?;
        let d = minted(&out.decided)?;
        assert!(
            !d.cosignatures
                .iter()
                .any(|(k, _)| *k == key(1).kid().to_hex())
        );
        assert_eq!(
            run(
                &q,
                &d.decision,
                out.action.jcs(),
                &d.token_id,
                &d.cosignatures,
                &Spent::default()
            ),
            Ok(())
        );
    }
    Ok(())
}

#[test]
fn a_lying_coordinator_gets_no_signature() -> R {
    // Honest cosigners re-check the action and the decision against the proposal.
    let q = set(2, 2)?;
    let honest = LocalCosigner::new(
        key(1),
        &q,
        Answer(Ok(Verdict::Allow)),
        None::<AggregateCaps<MemoryLedger>>,
        Box::new(|| NOW),
    );
    let shown = proposal(r#"{"amount":1}"#)?;
    let real = proposal(r#"{"amount":1000}"#)?;
    let action = ActionBuilder::build(&real, &[5; 16]).map_err(e)?;
    let token = "0b".repeat(16);
    let decision = decision_v2(q.id_hex(), action.jcs(), NOW, &token, "r").map_err(e)?;
    let ask = |p: &Proposal<'_>, d: &[u8]| {
        honest.cosign(&CosignRequest {
            proposal: p,
            hints: &[],
            approval: None,
            action: action.jcs(),
            decision: d,
        })
    };
    // Shows a small payment, asks to sign the large one.
    assert!(matches!(
        ask(&shown, &decision),
        CosignAnswer::Refused {
            code: "action_not_proposal",
            ..
        }
    ));
    // A decision for another quorum, a v1 decision, a padded decision.
    let other = decision_v2(&"00".repeat(16), action.jcs(), NOW, &token, "r").map_err(e)?;
    assert!(matches!(
        ask(&real, &other),
        CosignAnswer::Refused {
            code: "decision_not_canonical",
            ..
        }
    ));
    let mut padded = String::from_utf8(decision.clone()).map_err(e)?;
    padded.insert_str(1, r#""admin_override":true,"#);
    assert!(matches!(
        ask(&real, padded.as_bytes()),
        CosignAnswer::Refused { .. }
    ));
    // An issue time far from the cosigner's own clock.
    let late = decision_v2(q.id_hex(), action.jcs(), NOW + 3_600_000, &token, "r").map_err(e)?;
    assert!(matches!(
        ask(&real, &late),
        CosignAnswer::Refused {
            code: "clock_skew",
            ..
        }
    ));
    assert!(matches!(ask(&real, &decision), CosignAnswer::Signed { .. }));
    Ok(())
}

#[test]
fn no_break_glass_in_the_set_or_the_coordinator() -> R {
    // k = 1 does not exist; one party with k keys does not exist (operator included).
    assert_eq!(
        QuorumSet::new(1, vec![member(1, "op"), member(2, "owner")]).err(),
        Some(QuorumError::ThresholdTooLow)
    );
    assert_eq!(
        QuorumSet::new(
            2,
            vec![
                member(1, "operator"),
                member(2, "operator"),
                member(3, "owner")
            ]
        )
        .err(),
        Some(QuorumError::PartyControlsQuorum)
    );
    // The coordinator refuses cosigners that are not members, duplicates, or too few.
    let q = set(2, 3)?;
    assert_eq!(
        QuorumMinter::new(
            q.clone(),
            vec![
                local(1, &q, Verdict::Allow, None),
                local(9, &q, Verdict::Allow, None)
            ]
        )
        .err(),
        Some(QuorumMinterError::NotAMember)
    );
    assert_eq!(
        QuorumMinter::new(
            q.clone(),
            vec![
                local(1, &q, Verdict::Allow, None),
                local(1, &q, Verdict::Allow, None)
            ]
        )
        .err(),
        Some(QuorumMinterError::DuplicateCosigner)
    );
    assert_eq!(
        QuorumMinter::new(q.clone(), vec![local(1, &q, Verdict::Allow, None)]).err(),
        Some(QuorumMinterError::TooFewCosigners)
    );
    // No evaluator can raise: an extra DENY means nobody is even asked.
    let m = QuorumMinter::new(
        q.clone(),
        vec![
            local(1, &q, Verdict::Allow, None),
            local(2, &q, Verdict::Allow, None),
        ],
    )
    .map_err(e)?;
    let out = m
        .mint(
            &proposal("{}")?,
            &[],
            None,
            &[Verdict::Deny],
            &[1; 16],
            &[2; 16],
            NOW,
        )
        .map_err(e)?;
    assert!(matches!(out.decided, QuorumDecided::Refused(Verdict::Deny)));
    assert!(out.answers.is_empty());
    Ok(())
}

/// Source scan: no override, break-glass, emergency or superuser entry point exists in the
/// minting and enforcement code (J2-17 "doc: break-glass absent by design", made a check).
#[test]
fn no_break_glass_entry_point_in_source() -> R {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let banned = [
        "break_glass",
        "breakglass",
        "emergency",
        "superuser",
        "sudo",
        "god_mode",
        "admin_override",
        "fn override",
        "force_allow",
        "skip_quorum",
        "bypass",
    ];
    let mut hits = Vec::new();
    for c in ["dos-kernel", "dos-pep", "dos-authority", "dos-core"] {
        let dir = root.join(c).join("src");
        for f in std::fs::read_dir(&dir).map_err(e)? {
            let p = f.map_err(e)?.path();
            if p.extension().and_then(|x| x.to_str()) != Some("rs") {
                continue;
            }
            let text = std::fs::read_to_string(&p).map_err(e)?;
            for (i, line) in text.lines().enumerate() {
                let code = line.split("//").next().unwrap_or("").to_ascii_lowercase();
                for b in banned {
                    if code.contains(b) {
                        hits.push(format!("{}:{}: {line}", p.display(), i + 1));
                    }
                }
            }
        }
    }
    if hits.is_empty() {
        Ok(())
    } else {
        Err(hits.join("\n"))
    }
}

#[test]
fn ten_thousand_successes_never_earn_authority() -> R {
    // J6-04: after 10^4 minted calls, a call the policies DEFER is still DEFER. The
    // cosigner traits take no history, score or count; the only state (caps) only lowers.
    struct ByAmount;
    impl PolicySource for ByAmount {
        fn decide(
            &self,
            p: &Proposal<'_>,
            _h: &[String],
            _a: Option<&str>,
        ) -> Result<Verdict, String> {
            let small = matches!(&p.payload, Value::Object(m) if m.iter().any(|(k, v)| k == "amount" && matches!(v, Value::Number(n) if n.get() <= 10.0)));
            Ok(if small {
                Verdict::Allow
            } else {
                Verdict::Defer
            })
        }
    }
    let q = set(2, 2)?;
    let mk = |s: u8| -> Box<dyn Cosigner + Send + Sync> {
        Box::new(LocalCosigner::new(
            key(s),
            &q,
            ByAmount,
            None::<AggregateCaps<MemoryLedger>>,
            Box::new(|| NOW),
        ))
    };
    let m = QuorumMinter::new(q.clone(), vec![mk(1), mk(2)]).map_err(e)?;
    let small = proposal(r#"{"amount":1}"#)?;
    let big = proposal(r#"{"amount":11}"#)?;
    let before = m
        .mint(&big, &[], None, &[], &[0; 16], &[0; 16], NOW)
        .map_err(e)?;
    for i in 0..10_000u32 {
        let mut n = [0u8; 16];
        n[..4].copy_from_slice(&i.to_be_bytes());
        let o = m.mint(&small, &[], None, &[], &n, &n, NOW).map_err(e)?;
        minted(&o.decided)?;
    }
    let after = m
        .mint(&big, &[], None, &[], &[1; 16], &[1; 16], NOW)
        .map_err(e)?;
    assert!(matches!(
        before.decided,
        QuorumDecided::Refused(Verdict::Defer)
    ));
    assert!(matches!(
        after.decided,
        QuorumDecided::Refused(Verdict::Defer)
    ));
    Ok(())
}

#[test]
fn aggregate_cap_across_sessions_denies_at_the_call_that_crosses_it() -> R {
    // J6-05: N sub-limit calls whose sum is over the cap: DENY at the crossing call. The
    // cap is keyed by actor and capability prefix, never by session: a "new session" (a new
    // coordinator over the same cosigners' ledgers) gets no fresh budget.
    let q = set(2, 2)?;
    let caps = || {
        AggregateCaps::new(
            vec![CapRule {
                capability_prefix: "tool:bank/".into(),
                scope: Scope::Actor,
                measure: Measure::Amount("amount".into()),
                limit: 100,
                window_ms: 86_400_000,
            }],
            MemoryLedger::default(),
        )
        .map_err(e)
    };
    let c1 = std::sync::Arc::new(LocalCosigner::new(
        key(1),
        &q,
        Answer(Ok(Verdict::Allow)),
        Some(caps()?),
        Box::new(|| NOW),
    ));
    let c2 = std::sync::Arc::new(LocalCosigner::new(
        key(2),
        &q,
        Answer(Ok(Verdict::Allow)),
        Some(caps()?),
        Box::new(|| NOW),
    ));
    struct Shared(std::sync::Arc<LocalCosigner<Answer, MemoryLedger>>);
    impl Cosigner for Shared {
        fn kid_hex(&self) -> String {
            self.0.kid_hex()
        }
        fn cosign(&self, r: &CosignRequest<'_>) -> CosignAnswer {
            self.0.cosign(r)
        }
    }
    let session = |c1: &std::sync::Arc<_>, c2: &std::sync::Arc<_>| {
        QuorumMinter::new(
            q.clone(),
            vec![
                Box::new(Shared(std::sync::Arc::clone(c1))) as Box<dyn Cosigner + Send + Sync>,
                Box::new(Shared(std::sync::Arc::clone(c2))),
            ],
        )
        .map_err(e)
    };
    let p = proposal(r#"{"amount":30}"#)?;
    let mut outcomes = Vec::new();
    for i in 0..5u8 {
        // A new session for every call.
        let m = session(&c1, &c2)?;
        let o = m
            .mint(&p, &[], None, &[], &[i; 16], &[i; 16], NOW)
            .map_err(e)?;
        outcomes.push(matches!(o.decided, QuorumDecided::Minted(_)));
    }
    // 30 + 30 + 30 = 90 <= 100; the 4th (120) crosses: DENY from then on.
    assert_eq!(outcomes, vec![true, true, true, false, false]);
    // A missing measure is refused, never counted as zero.
    let m = session(&c1, &c2)?;
    let o = m
        .mint(&proposal("{}")?, &[], None, &[], &[9; 16], &[9; 16], NOW)
        .map_err(e)?;
    assert!(matches!(o.decided, QuorumDecided::Refused(Verdict::Deny)));
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// For any k-of-n set and any subset of members that sign, the PEP runs the decision
    /// iff at least k distinct members signed.
    #[test]
    fn pep_accepts_iff_k_distinct_members_signed(
        n in 2u8..=6,
        kk in 2usize..=6,
        mask in 0u8..64,
    ) {
        prop_assume!(kk <= n as usize);
        let q = set(kk, n).map_err(TestCaseError::fail)?;
        let p = proposal("{}").map_err(TestCaseError::fail)?;
        let action = ActionBuilder::build(&p, &[4; 16]).map_err(|x| TestCaseError::fail(e(x)))?;
        let token = "0c".repeat(16);
        let d = decision_v2(q.id_hex(), action.jcs(), NOW, &token, "p").map_err(|x| TestCaseError::fail(e(x)))?;
        let sigs: Vec<(String, String)> = (1..=n)
            .filter(|i| mask & (1 << (i - 1)) != 0)
            .map(|i| (key(i).kid().to_hex(), key(i).sign(Domain::Decision, &d).to_hex()))
            .collect();
        let r = run(&q, &d, action.jcs(), &token, &sigs, &Spent::default());
        if sigs.len() >= kk {
            prop_assert_eq!(r, Ok(()));
        } else {
            prop_assert_eq!(r, Err(Code::QuorumNotMet));
        }
    }
}
