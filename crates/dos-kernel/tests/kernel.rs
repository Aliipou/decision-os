//! Kernel properties: never signs a non-permitting result; a minted decision passes the
//! real PEP; the fingerprint binds every action field; any changed decision byte refuses.
//! No unwrap, expect or panic here either: errors are test failures through `?`.

use std::collections::{BTreeMap, HashSet};
use std::sync::Mutex;

use dos_core::canon::{Number, Value, parse_strict};
use dos_core::fingerprint;
use dos_core::sign::SigningKey;
use dos_core::store::{
    AuditReceipt, AuditSink, KeyStore, RevocationSource, Spend, SpentStore, StoreError,
};
use dos_core::verdict::{Verdict, compose_with};
use dos_kernel::{
    ActionBuilder, ActionBytes, Decided, Kernel, KernelError, Minted, Proposal, TOKEN_LIFETIME_MS,
    Target,
};
use dos_pep::{Code, Pep, Refusal, Request};
use proptest::prelude::*;

type R = Result<(), TestCaseError>;

fn fail<E: std::fmt::Debug>(e: E) -> TestCaseError {
    TestCaseError::fail(format!("{e:?}"))
}

const NOW: i64 = 1_700_000_000_000;

struct OneKey(String, [u8; 32]);
impl KeyStore for OneKey {
    fn verifying_key(&self, kid: &str, _now: i64) -> Result<Option<[u8; 32]>, StoreError> {
        Ok((kid == self.0).then_some(self.1))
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
    fn append(&self, e: &[u8]) -> Result<AuditReceipt, StoreError> {
        let mut l = self.0.lock().map_err(|_| StoreError::Unavailable)?;
        l.push(e.to_vec());
        Ok(AuditReceipt {
            seq: l.len() as u64,
            entry_hash: format!("{:064x}", l.len()),
        })
    }
}

fn kernel() -> Kernel {
    Kernel::new(SigningKey::from_bytes(&[9u8; 32]))
}

fn num(i: i64) -> Result<Value, TestCaseError> {
    Number::new(i as f64).map(Value::Number).map_err(fail)
}

/// Runs a decision through the real PEP. `Ok(payload)` if the effect ran.
fn pep_run(
    k: &Kernel,
    m: &Minted,
    action: &[u8],
    authority: Verdict,
    evaluators: &[Verdict],
    spent: &Spent,
) -> Result<Value, Refusal> {
    let keys = OneKey(k.kid_hex(), k.verifying_key().to_bytes());
    let log = Log::default();
    let pep = Pep::new(&keys, &NoRev, spent, &log);
    let req = Request {
        decision: &m.decision,
        signature: &m.signature,
        action,
        token_id: &m.token_id,
        now_unix_ms: NOW + 1,
        authority,
        evaluators,
    };
    pep.execute(&req, |p| Ok::<Value, ()>(p.payload().clone()))
        .and_then(|e| {
            e.result.map_err(|()| Refusal {
                code: Code::EffectPanicked,
                audit: Err(StoreError::Unavailable),
            })
        })
}

fn verdict() -> impl Strategy<Value = Verdict> {
    prop::sample::select(Verdict::ALL.to_vec())
}

fn payload() -> impl Strategy<Value = BTreeMap<String, String>> {
    prop::collection::btree_map("[a-z]{1,6}", "[ -~]{0,12}", 0..5)
}

fn obj(m: &BTreeMap<String, String>) -> Value {
    Value::Object(
        m.iter()
            .map(|(k, v)| (k.clone(), Value::String(v.clone())))
            .collect(),
    )
}

#[derive(Clone, Debug)]
struct Call {
    server: String,
    tool: String,
    actor: String,
    purpose: String,
    labels: Vec<String>,
    payload: BTreeMap<String, String>,
    nonce: [u8; 16],
}

fn call() -> impl Strategy<Value = Call> {
    (
        "[a-z0-9_-]{1,8}",
        "[a-z_/.]{1,10}",
        "agent:[a-z]{1,6}",
        "[a-z]{0,6}",
        prop::collection::vec("[a-z]{1,4}", 0..3),
        payload(),
        any::<[u8; 16]>(),
    )
        .prop_map(
            |(server, tool, actor, purpose, labels, payload, nonce)| Call {
                server,
                tool,
                actor,
                purpose,
                labels,
                payload,
                nonce,
            },
        )
}

fn build(c: &Call) -> Result<ActionBytes, KernelError> {
    ActionBuilder::build(
        &Proposal {
            target: Target::Tool {
                server: &c.server,
                tool: &c.tool,
            },
            actor: &c.actor,
            purpose: &c.purpose,
            labels: &c.labels,
            payload: obj(&c.payload),
        },
        &c.nonce,
    )
}

fn mint(k: &Kernel, a: &ActionBytes, token: &[u8; 16]) -> Result<Minted, TestCaseError> {
    match k
        .decide(
            a,
            Verdict::Allow,
            &[Verdict::Allow],
            NOW,
            token,
            "policy allow",
        )
        .map_err(fail)?
    {
        Decided::Minted(m) => Ok(m),
        Decided::Refused(v) => Err(TestCaseError::fail(format!("refused {v:?}"))),
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// Only a composed ALLOW is signed; DENY, DEFER (and, with no obligation producer yet,
    /// LIMIT and CONTAIN) never are.
    #[test]
    fn never_signs_a_non_permitting_result(
        c in call(),
        authority in verdict(),
        evaluators in prop::collection::vec(verdict(), 0..5),
        token in any::<[u8; 16]>(),
    ) {
        let k = kernel();
        let a = build(&c).map_err(fail)?;
        let composed = compose_with(authority, evaluators.iter().copied());
        match k.decide(&a, authority, &evaluators, NOW, &token, "r").map_err(fail)? {
            Decided::Minted(m) => {
                prop_assert_eq!(composed, Verdict::Allow);
                prop_assert_eq!(m.verdict, Verdict::Allow);
                prop_assert_eq!(m.expires_at_ms, NOW + TOKEN_LIFETIME_MS);
                prop_assert_eq!(m.token_id.len(), 32);
            }
            Decided::Refused(v) => {
                prop_assert_ne!(composed, Verdict::Allow);
                prop_assert_eq!(v, composed);
            }
        }
    }

    /// A minted decision passes the real PEP once, the effect sees the exact payload, and
    /// the second presentation is a replay.
    #[test]
    fn minted_decision_verifies_with_the_pep(c in call(), token in any::<[u8; 16]>()) {
        let k = kernel();
        let a = build(&c).map_err(fail)?;
        let m = mint(&k, &a, &token)?;
        let spent = Spent::default();
        let got = pep_run(&k, &m, a.jcs(), Verdict::Allow, &[Verdict::Allow], &spent)
            .map_err(|r| fail(r.code))?;
        prop_assert_eq!(got, obj(&c.payload));
        let again = pep_run(&k, &m, a.jcs(), Verdict::Allow, &[Verdict::Allow], &spent);
        prop_assert_eq!(again.err().map(|r| r.code), Some(Code::AlreadySpent));
        // The live verdicts are met in again at the PEP: a later DENY stops it.
        let fresh = Spent::default();
        let denied = pep_run(&k, &m, a.jcs(), Verdict::Allow, &[Verdict::Deny], &fresh);
        prop_assert_eq!(denied.err().map(|r| r.code), Some(Code::VerdictDeny));
    }

    /// The builder's binding is `dos_core::fingerprint::view` of the bytes it produced.
    #[test]
    fn builder_binding_is_the_core_fingerprint(c in call()) {
        let a = build(&c).map_err(fail)?;
        let parsed = parse_strict(a.jcs()).map_err(fail)?;
        let view = fingerprint::view(&parsed).map_err(fail)?;
        prop_assert_eq!(view.binding.as_str(), a.binding());
        prop_assert_eq!(view.capability.as_str(), a.capability());
        prop_assert_eq!(view.action_ref, a.action_ref());
        prop_assert_eq!(a.capability(), format!("tool:{}/{}", c.server, c.tool));
    }

    /// Changing any one field of the action after the decision refuses the call.
    #[test]
    fn the_fingerprint_binds_every_field(
        c in call(),
        which in 0usize..8,
        token in any::<[u8; 16]>(),
    ) {
        let k = kernel();
        let a = build(&c).map_err(fail)?;
        let m = mint(&k, &a, &token)?;
        let mut d = c.clone();
        match which {
            0 => d.server.push('x'),
            1 => d.tool.push('x'),
            2 => d.actor.push('x'),
            3 => d.purpose.push('x'),
            4 => d.labels.push("zz".into()),
            5 => d.nonce[0] ^= 1,
            6 => { d.payload.insert("zzzzzzz".into(), "v".into()); }
            _ => match d.payload.iter().next().map(|(k, v)| (k.clone(), v.clone())) {
                Some((key, v)) => { d.payload.insert(key, format!("{v}!")); }
                None => { d.payload.insert("a".into(), String::new()); }
            },
        }
        let b = build(&d).map_err(fail)?;
        prop_assert_ne!(a.binding(), b.binding());
        let r = pep_run(&k, &m, b.jcs(), Verdict::Allow, &[Verdict::Allow], &Spent::default());
        prop_assert_eq!(r.err().map(|r| r.code), Some(Code::BindingMismatch));
    }

    /// Any byte of the signed decision changed: refused, never run.
    #[test]
    fn a_changed_decision_byte_refuses(c in call(), pos in any::<prop::sample::Index>(), bit in 0u8..8) {
        let k = kernel();
        let a = build(&c).map_err(fail)?;
        let mut m = mint(&k, &a, &[1u8; 16])?;
        let i = pos.index(m.decision.len());
        if let Some(b) = m.decision.get_mut(i) {
            *b ^= 1 << bit;
        }
        let r = pep_run(&k, &m, a.jcs(), Verdict::Allow, &[Verdict::Allow], &Spent::default());
        prop_assert!(r.is_err());
    }
}

#[test]
fn names_that_would_make_capabilities_ambiguous_are_refused() -> R {
    let labels: Vec<String> = vec![];
    for (server, tool) in [
        ("a/b", "c"),
        ("", "t"),
        ("s", ""),
        ("s:x", "t"),
        ("s", "t\n"),
    ] {
        let p = Proposal {
            target: Target::Tool { server, tool },
            actor: "agent:x",
            purpose: "",
            labels: &labels,
            payload: Value::Object(vec![]),
        };
        prop_assert_eq!(
            ActionBuilder::build(&p, &[0u8; 16]).err(),
            Some(KernelError::BadName),
            "{}/{}",
            server,
            tool
        );
    }
    Ok(())
}

#[test]
fn capability_names_follow_the_design() -> R {
    let labels: Vec<String> = vec![];
    let cases = [
        (
            Target::Tool {
                server: "fs",
                tool: "read",
            },
            "tool:fs/read",
        ),
        (
            Target::Resource {
                server: "fs",
                uri: "file:///x",
            },
            "resource:fs/file:///x",
        ),
        (Target::ModelTool { name: "shell" }, "tool:llm/shell"),
    ];
    for (target, want) in cases {
        let a = ActionBuilder::build(
            &Proposal {
                target,
                actor: "agent:x",
                purpose: "",
                labels: &labels,
                payload: Value::Object(vec![]),
            },
            &[3u8; 16],
        )
        .map_err(fail)?;
        prop_assert_eq!(a.capability(), want);
        prop_assert_eq!(a.action_ref(), "03030303030303030303030303030303");
    }
    Ok(())
}

#[test]
fn payload_must_be_an_object_and_time_must_be_in_range() -> R {
    let labels: Vec<String> = vec![];
    let p = Proposal {
        target: Target::ModelTool { name: "t" },
        actor: "agent:x",
        purpose: "",
        labels: &labels,
        payload: num(1)?,
    };
    prop_assert_eq!(
        ActionBuilder::build(&p, &[0u8; 16]).err(),
        Some(KernelError::Malformed)
    );
    let a = ActionBuilder::build(
        &Proposal {
            payload: Value::Object(vec![("n".into(), num(5)?)]),
            ..p
        },
        &[0u8; 16],
    )
    .map_err(fail)?;
    let k = kernel();
    for bad in [
        -1,
        i64::MAX,
        dos_kernel::MAX_SAFE_MS - TOKEN_LIFETIME_MS + 1,
    ] {
        prop_assert_eq!(
            k.decide(&a, Verdict::Allow, &[], bad, &[0u8; 16], "r")
                .err(),
            Some(KernelError::BadTime)
        );
    }
    Ok(())
}

#[test]
fn decision_wire_has_exactly_the_v1_fields() -> R {
    let k = kernel();
    let labels: Vec<String> = vec!["b".into(), "a".into()];
    let a = ActionBuilder::build(
        &Proposal {
            target: Target::Tool {
                server: "fs",
                tool: "read",
            },
            actor: "agent:x",
            purpose: "p",
            labels: &labels,
            payload: Value::Object(vec![]),
        },
        &[0xab; 16],
    )
    .map_err(fail)?;
    let m = mint(&k, &a, &[0xcd; 16])?;
    let Value::Object(fields) = parse_strict(&m.decision).map_err(fail)? else {
        return Err(TestCaseError::fail("decision is not an object"));
    };
    let mut names: Vec<&str> = fields.iter().map(|(n, _)| n.as_str()).collect();
    names.sort_unstable();
    prop_assert_eq!(
        names,
        vec![
            "action_binding",
            "action_ref",
            "capability",
            "issued_at_ms",
            "kid",
            "reason",
            "token_expires_at_ms",
            "token_id",
            "v",
            "verdict"
        ]
    );
    prop_assert_eq!(m.token_id.as_str(), "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd");
    Ok(())
}
