//! `Minter`: the only way the gateway gets a signed decision. The caller proposes (target,
//! actor, payload); the minter asks its own policy source and signs only when that policy
//! answer, met with the evaluators, is ALLOW. There is no parameter through which a caller
//! (or a model) can supply the authority verdict. No unwrap, expect or panic here.

use std::cell::RefCell;

use dos_core::canon::{Value, parse_strict};
use dos_core::sign::SigningKey;
use dos_core::verdict::Verdict;
use dos_kernel::{Decided, Kernel, MintError, Minter, PolicySource, Proposal, Target};

const NOW: i64 = 1_700_000_000_000;

/// One question the policy was asked: (payload JCS, hints, approval id).
type Asked = (String, Vec<String>, Option<String>);

/// A policy source that answers `answer` and records what it was asked.
struct Fixed {
    answer: Result<Verdict, String>,
    seen: RefCell<Vec<Asked>>,
}

impl Fixed {
    fn new(answer: Result<Verdict, String>) -> Fixed {
        Fixed {
            answer,
            seen: RefCell::new(Vec::new()),
        }
    }
}

impl PolicySource for Fixed {
    fn decide(
        &self,
        p: &Proposal<'_>,
        hints: &[String],
        approval: Option<&str>,
    ) -> Result<Verdict, String> {
        let payload = dos_core::canon::to_jcs(&p.payload).map_err(|e| format!("{e:?}"))?;
        self.seen.borrow_mut().push((
            String::from_utf8_lossy(&payload).into_owned(),
            hints.to_vec(),
            approval.map(str::to_owned),
        ));
        self.answer.clone()
    }
}

fn minter(answer: Result<Verdict, String>) -> Minter<Fixed> {
    Minter::new(
        Kernel::new(SigningKey::from_bytes(&[7u8; 32])),
        Fixed::new(answer),
    )
}

fn proposal(payload: &str) -> Result<Proposal<'static>, String> {
    Ok(Proposal {
        target: Target::Tool {
            server: "fs",
            tool: "write_file",
        },
        actor: "agent:test",
        purpose: "",
        labels: &[],
        payload: parse_strict(payload.as_bytes()).map_err(|e| format!("{e:?}"))?,
    })
}

#[test]
fn minter_refuses_without_a_valid_policy_decision() -> Result<(), String> {
    // The policy source cannot answer: no decision, nothing signed.
    let m = minter(Err("policy file unreadable".into()));
    let r = m.mint(
        &proposal(r#"{"path":"/x"}"#)?,
        &[],
        None,
        &[Verdict::Allow],
        &[1; 16],
        &[2; 16],
        NOW,
    );
    match r {
        Err(e @ MintError::NoPolicyDecision(_)) => assert_eq!(e.code(), "no_policy_decision"),
        other => return Err(format!("minted or wrong error: {other:?}")),
    }
    // The policy says DENY or ASK (DEFER): never signed, even with every evaluator ALLOW.
    for answer in [
        Verdict::Deny,
        Verdict::Defer,
        Verdict::Limit,
        Verdict::Contain,
    ] {
        let m = minter(Ok(answer));
        let r = m
            .mint(
                &proposal("{}")?,
                &[],
                None,
                &[Verdict::Allow],
                &[1; 16],
                &[2; 16],
                NOW,
            )
            .map_err(|e| format!("{e:?}"))?;
        assert_eq!(r.authority, answer);
        match r.decided {
            Decided::Refused(_) => {}
            Decided::Minted(_) => return Err(format!("signed a policy {answer:?}")),
        }
    }
    Ok(())
}

#[test]
fn an_evaluator_veto_beats_a_policy_allow() -> Result<(), String> {
    let m = minter(Ok(Verdict::Allow));
    for ev in [Verdict::Deny, Verdict::Defer] {
        let r = m
            .mint(&proposal("{}")?, &[], None, &[ev], &[1; 16], &[2; 16], NOW)
            .map_err(|e| format!("{e:?}"))?;
        assert!(matches!(r.decided, Decided::Refused(_)), "{ev:?}");
    }
    Ok(())
}

#[test]
fn a_policy_allow_mints_and_the_policy_judged_exactly_the_signed_payload() -> Result<(), String> {
    let m = minter(Ok(Verdict::Allow));
    let hints = vec!["hint:readonly".to_owned()];
    let r = m
        .mint(
            &proposal(r#"{"path":"/x","n":3}"#)?,
            &hints,
            Some("ask-1"),
            &[],
            &[1; 16],
            &[2; 16],
            NOW,
        )
        .map_err(|e| format!("{e:?}"))?;
    let Decided::Minted(d) = r.decided else {
        return Err("policy ALLOW was not minted".into());
    };
    assert_eq!(r.authority, Verdict::Allow);
    assert_eq!(r.evaluators, vec![Verdict::Allow]);
    assert_eq!(d.verdict, Verdict::Allow);
    // The action carries the same payload bytes the policy saw.
    let action = parse_strict(r.action.jcs()).map_err(|e| format!("{e:?}"))?;
    let Value::Object(fields) = action else {
        return Err("action is not an object".into());
    };
    let payload = fields
        .iter()
        .find(|(k, _)| k == "payload")
        .map(|(_, v)| v.clone())
        .ok_or("no payload")?;
    let signed = dos_core::canon::to_jcs(&payload).map_err(|e| format!("{e:?}"))?;
    let seen = m.policy().seen.borrow().clone();
    let [(payload_seen, hints_seen, approval_seen)] = seen.as_slice() else {
        return Err(format!("policy asked {} times", seen.len()));
    };
    assert_eq!(payload_seen.as_bytes(), signed.as_slice());
    assert_eq!(hints_seen, &hints);
    assert_eq!(approval_seen.as_deref(), Some("ask-1"));
    Ok(())
}

#[test]
fn a_bad_proposal_never_reaches_the_policy() -> Result<(), String> {
    let m = minter(Ok(Verdict::Allow));
    let mut p = proposal("{}")?;
    p.target = Target::Tool {
        server: "a/b",
        tool: "t",
    };
    match m.mint(&p, &[], None, &[], &[1; 16], &[2; 16], NOW) {
        Err(e @ MintError::Kernel(_)) => assert_eq!(e.code(), "bad_name"),
        other => return Err(format!("{other:?}")),
    }
    assert!(m.policy().seen.borrow().is_empty());
    Ok(())
}
