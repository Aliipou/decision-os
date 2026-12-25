//! S3-2(d): the decision binds the hints the policy was asked with (`context_digest`), and
//! the PEP refuses it for a call with other hints. A decision with no hints is byte-for-byte
//! what `Kernel::decide` signed before (no existing decision or vector changes).

use std::collections::HashSet;
use std::sync::Mutex;

use dos_core::canon::{Value, parse_strict};
use dos_core::sign::SigningKey;
use dos_core::store::{
    AuditReceipt, AuditSink, KeyStore, RevocationSource, Spend, SpentStore, StoreError,
};
use dos_core::verdict::Verdict;
use dos_kernel::{ActionBuilder, ActionBytes, Decided, Kernel, Minted, Proposal, Target};
use dos_pep::{Code, Pep, Request};
use proptest::prelude::*;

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

fn action(nonce: u8) -> Result<ActionBytes, String> {
    ActionBuilder::build(
        &Proposal {
            target: Target::Tool {
                server: "fs",
                tool: "read_file",
            },
            actor: "agent:t",
            purpose: "",
            labels: &[],
            payload: parse_strict(br#"{"path":"/x"}"#).map_err(|e| format!("{e:?}"))?,
        },
        &[nonce; 16],
    )
    .map_err(|e| format!("{e:?}"))
}

fn minted(d: Decided) -> Result<Minted, String> {
    match d {
        Decided::Minted(m) => Ok(m),
        Decided::Refused(v) => Err(format!("refused {v:?}")),
    }
}

fn mint_with(k: &Kernel, a: &ActionBytes, hints: &[String]) -> Result<Minted, String> {
    let d = k
        .decide_in_context(
            a,
            Verdict::Allow,
            &[Verdict::Allow],
            NOW,
            &[2; 16],
            "r",
            hints,
        )
        .map_err(|e| format!("{e:?}"))?;
    minted(d)
}

/// The PEP for a call made with `hints`: `Ok(())` if the effect ran, else the code.
fn run(k: &Kernel, m: &Minted, a: &ActionBytes, hints: &[String]) -> Result<(), Code> {
    let keys = OneKey(k.kid_hex(), k.verifying_key().to_bytes());
    let (spent, log) = (Spent::default(), Log::default());
    let pep = Pep::new(&keys, &NoRev, &spent, &log);
    let req = Request {
        decision: &m.decision,
        signature: &m.signature,
        action: a.jcs(),
        token_id: &m.token_id,
        now_unix_ms: NOW + 1,
        authority: Verdict::Allow,
        evaluators: &[Verdict::Allow],
    };
    pep.execute_in_context(&req, hints, |_| Ok::<(), ()>(()))
        .map(|_| ())
        .map_err(|r| r.code)
}

fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| (*x).to_owned()).collect()
}

#[test]
fn no_hints_signs_the_same_bytes_as_decide() -> Result<(), String> {
    let (k, a) = (kernel(), action(1)?);
    let plain = minted(
        k.decide(&a, Verdict::Allow, &[Verdict::Allow], NOW, &[2; 16], "r")
            .map_err(|e| format!("{e:?}"))?,
    )?;
    let ctx = mint_with(&k, &a, &[])?;
    assert_eq!(plain.decision, ctx.decision);
    assert_eq!(plain.signature, ctx.signature);
    let text = String::from_utf8(plain.decision).map_err(|e| e.to_string())?;
    assert!(!text.contains("context_digest"), "{text}");
    Ok(())
}

#[test]
fn a_changed_hint_is_refused_and_the_minted_hints_run() -> Result<(), String> {
    let (k, a) = (kernel(), action(1)?);
    let m = mint_with(&k, &a, &s(&["readOnlyHint"]))?;
    let d = parse_strict(&m.decision).map_err(|e| format!("{e:?}"))?;
    let Value::Object(fields) = d else {
        return Err("decision is not an object".into());
    };
    assert!(fields.iter().any(|(k, _)| k == "context_digest"));
    assert_eq!(
        run(&k, &m, &a, &s(&["destructiveHint"])),
        Err(Code::ContextMismatch)
    );
    assert_eq!(run(&k, &m, &a, &[]), Err(Code::ContextMismatch));
    assert_eq!(
        run(&k, &m, &a, &s(&["readOnlyHint", "x"])),
        Err(Code::ContextMismatch)
    );
    assert_eq!(run(&k, &m, &a, &s(&["readOnlyHint"])), Ok(()));
    // A decision minted without hints is refused for a call that has some.
    let plain = mint_with(&k, &a, &[])?;
    assert_eq!(
        run(&k, &plain, &a, &s(&["readOnlyHint"])),
        Err(Code::ContextMismatch)
    );
    assert_eq!(run(&k, &plain, &a, &[]), Ok(()));
    Ok(())
}

proptest! {
    /// Any two hint lists that differ as multisets give different verdicts at the PEP; the
    /// same multiset (any order) runs.
    #[test]
    fn the_pep_runs_exactly_the_minted_hint_multiset(
        minted_h in prop::collection::vec("[a-zA-Z]{1,6}", 0..4),
        call_h in prop::collection::vec("[a-zA-Z]{1,6}", 0..4),
    ) {
        let k = kernel();
        let a = action(3).map_err(TestCaseError::fail)?;
        let m = mint_with(&k, &a, &minted_h).map_err(TestCaseError::fail)?;
        let (mut x, mut y) = (minted_h.clone(), call_h.clone());
        x.sort();
        y.sort();
        let expected = if x == y { Ok(()) } else { Err(Code::ContextMismatch) };
        prop_assert_eq!(run(&k, &m, &a, &call_h), expected);
        let mut rev = minted_h.clone();
        rev.reverse();
        prop_assert_eq!(run(&k, &m, &a, &rev), Ok(()));
    }
}
