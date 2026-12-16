//! [`QuorumMinter`]: k-of-n minting, no single key can mint (workstream D,
//! `design/nosuper.md`, J1-05, J2-17, J5-20).
//!
//! The coordinator holds no signing key. It builds the action and an unsigned v2 decision
//! and asks independent [`Cosigner`]s. Each cosigner re-checks everything itself, from the
//! proposal: the action bytes are exactly the proposal's, the decision bytes are exactly
//! the v2 decision for that action under its own quorum id, the issue time is near its own
//! clock, its own policy says ALLOW, its own aggregate caps admit the call. Only then does
//! it sign. The decision is minted only with `k` valid signatures of distinct members
//! (`dos_core::quorum::QuorumSet`: `k >= 2`, no party holds `k` keys), and the PEP checks the
//! same (`dos_pep::Pep::execute_quorum`). There is no break-glass: no flag, mode, role or
//! key counts for more than one signature, and no path signs with fewer than `k`.
//!
//! A cosigner gets no history, score or reputation of the actor, and keeps none (its caps
//! ledger can only lower what it admits): authority is never earned by success (J6-04).

use dos_core::canon::{Value, parse_strict, to_jcs};
use dos_core::quorum::QuorumSet;
use dos_core::sign::{Domain, Signature, SigningKey, VerifyingKey, hex_decode_array, hex_encode};
use dos_core::verdict::{Verdict, compose_with, meet};

use crate::budget::{AggregateCaps, BudgetLedger};
use crate::{
    ActionBuilder, ActionBytes, KernelError, MintError, PolicySource, Proposal, TOKEN_LIFETIME_MS,
    int, string, view_of,
};

/// How far a cosigner's clock may be from the decision's `issued_at_ms`.
pub const MAX_CLOCK_SKEW_MS: i64 = 5_000;

/// What a cosigner is asked to sign. Everything it needs to decide on its own.
pub struct CosignRequest<'a> {
    pub proposal: &'a Proposal<'a>,
    pub hints: &'a [String],
    pub approval: Option<&'a str>,
    /// The canonical action (`ActionBytes::jcs`).
    pub action: &'a [u8],
    /// The v2 decision bytes to sign.
    pub decision: &'a [u8],
}

/// A cosigner's answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CosignAnswer {
    /// Signature (hex) over the decision bytes in domain `decision`, by key `kid` (hex).
    Signed { kid: String, signature: String },
    /// The cosigner refuses: its own verdict and a stable code.
    Refused {
        verdict: Verdict,
        code: &'static str,
    },
    /// The cosigner could not answer (counts as no signature).
    Unavailable { code: &'static str },
}

/// One independent signer. Remote signers (another host, an HSM, another organization)
/// implement this over their own transport; [`LocalCosigner`] is the in-process one.
pub trait Cosigner {
    /// The kid (hex) of the key it signs with.
    fn kid_hex(&self) -> String;
    fn cosign(&self, req: &CosignRequest<'_>) -> CosignAnswer;
}

/// The v2 decision for `action` under `quorum_id`. Shared by the coordinator (to build it)
/// and every cosigner (to rebuild it and compare bytes).
pub fn decision_v2(
    quorum_id: &str,
    action: &[u8],
    issued_at_ms: i64,
    token_id: &str,
    reason: &str,
) -> Result<Vec<u8>, KernelError> {
    let expires = issued_at_ms
        .checked_add(TOKEN_LIFETIME_MS)
        .ok_or(KernelError::BadTime)?;
    let (binding, action_ref, capability) = view_of(action)?;
    let d = Value::Object(vec![
        ("v".into(), int(2)?),
        ("quorum".into(), string(quorum_id)),
        ("verdict".into(), string(Verdict::Allow.as_str())),
        ("action_ref".into(), string(&action_ref)),
        ("action_binding".into(), string(&binding)),
        ("issued_at_ms".into(), int(issued_at_ms)?),
        ("capability".into(), string(&capability)),
        ("token_id".into(), string(token_id)),
        ("token_expires_at_ms".into(), int(expires)?),
        ("reason".into(), string(reason)),
    ]);
    to_jcs(&d).map_err(|_| KernelError::Malformed)
}

fn field<'a>(d: &'a [(String, Value)], k: &str) -> Option<&'a Value> {
    d.iter().find(|(n, _)| n == k).map(|(_, v)| v)
}

fn str_field<'a>(d: &'a [(String, Value)], k: &str) -> Option<&'a str> {
    match field(d, k) {
        Some(Value::String(s)) => Some(s),
        _ => None,
    }
}

fn int_field(d: &[(String, Value)], k: &str) -> Option<i64> {
    match field(d, k) {
        Some(Value::Number(n)) => {
            let f = n.get();
            (f.fract() == 0.0 && f.abs() <= crate::MAX_SAFE_MS as f64).then_some(f as i64)
        }
        _ => None,
    }
}

/// An in-process cosigner: its own key, its own policy, its own caps and its own clock.
pub struct LocalCosigner<P, L> {
    key: SigningKey,
    quorum_id: String,
    policy: P,
    caps: Option<AggregateCaps<L>>,
    clock: Box<dyn Fn() -> i64 + Send + Sync>,
}

impl<P: PolicySource, L: BudgetLedger> LocalCosigner<P, L> {
    pub fn new(
        key: SigningKey,
        quorum: &QuorumSet,
        policy: P,
        caps: Option<AggregateCaps<L>>,
        clock: Box<dyn Fn() -> i64 + Send + Sync>,
    ) -> LocalCosigner<P, L> {
        LocalCosigner {
            key,
            quorum_id: quorum.id_hex().to_owned(),
            policy,
            caps,
            clock,
        }
    }

    fn check(&self, req: &CosignRequest<'_>) -> Result<(), CosignAnswer> {
        let refuse = |code| CosignAnswer::Refused {
            verdict: Verdict::Deny,
            code,
        };
        // The action is exactly the proposal's (rebuilt here with the action's nonce).
        let (_, action_ref, capability) = view_of(req.action).map_err(|e| refuse(e.code()))?;
        let nonce: [u8; 16] =
            hex_decode_array(&action_ref).map_err(|_| refuse("malformed_action"))?;
        let rebuilt = ActionBuilder::build(req.proposal, &nonce).map_err(|e| refuse(e.code()))?;
        if rebuilt.jcs() != req.action {
            return Err(refuse("action_not_proposal"));
        }
        // The decision is exactly the v2 decision for that action under this quorum.
        let parsed = parse_strict(req.decision).map_err(|_| refuse("malformed_decision"))?;
        let Value::Object(d) = &parsed else {
            return Err(refuse("malformed_decision"));
        };
        let issued = int_field(d, "issued_at_ms").ok_or(refuse("malformed_decision"))?;
        let token = str_field(d, "token_id").ok_or(refuse("malformed_decision"))?;
        let reason = str_field(d, "reason").ok_or(refuse("malformed_decision"))?;
        let expected = decision_v2(&self.quorum_id, req.action, issued, token, reason)
            .map_err(|e| refuse(e.code()))?;
        if expected != req.decision {
            return Err(refuse("decision_not_canonical"));
        }
        // Its own clock, not the coordinator's.
        let now = (self.clock)();
        if issued.abs_diff(now) > MAX_CLOCK_SKEW_MS.unsigned_abs() {
            return Err(refuse("clock_skew"));
        }
        // Its own policy.
        match self.policy.decide(req.proposal, req.hints, req.approval) {
            Ok(Verdict::Allow) => {}
            Ok(v) => {
                // DEFER stays DEFER (a human may still approve); anything else that is not
                // a plain ALLOW (DENY, or LIMIT/CONTAIN with no obligation producer) is DENY.
                let verdict = if v == Verdict::Defer {
                    Verdict::Defer
                } else {
                    Verdict::Deny
                };
                return Err(CosignAnswer::Refused {
                    verdict,
                    code: "policy_did_not_allow",
                });
            }
            Err(_) => {
                return Err(CosignAnswer::Unavailable {
                    code: "no_policy_decision",
                });
            }
        }
        // Its own aggregate caps, last: only a call it would otherwise sign is charged.
        if let Some(caps) = &self.caps {
            caps.charge(req.proposal.actor, &capability, &req.proposal.payload, now)
                .map_err(|e| refuse(e.code()))?;
        }
        Ok(())
    }
}

impl<P: PolicySource, L: BudgetLedger> Cosigner for LocalCosigner<P, L> {
    fn kid_hex(&self) -> String {
        self.key.kid().to_hex()
    }

    fn cosign(&self, req: &CosignRequest<'_>) -> CosignAnswer {
        match self.check(req) {
            Err(a) => a,
            Ok(()) => CosignAnswer::Signed {
                kid: self.kid_hex(),
                signature: self.key.sign(Domain::Decision, req.decision).to_hex(),
            },
        }
    }
}

/// A minted quorum decision: what `dos_pep::Pep::execute_quorum` needs.
#[derive(Clone, Debug)]
pub struct QuorumMinted {
    pub decision: Vec<u8>,
    /// (kid hex, signature hex) of exactly `k` distinct members.
    pub cosignatures: Vec<(String, String)>,
    pub token_id: String,
    pub expires_at_ms: i64,
}

#[derive(Clone, Debug)]
pub enum QuorumDecided {
    Minted(QuorumMinted),
    /// Fewer than `k` members signed; the meet of their refusals (DENY if none refused).
    Refused(Verdict),
}

#[derive(Clone, Debug)]
pub struct QuorumMinting {
    pub action: ActionBytes,
    /// ALLOW when minted (the authority every signer gave), else the refusal.
    pub authority: Verdict,
    pub evaluators: Vec<Verdict>,
    pub decided: QuorumDecided,
    /// Every cosigner's answer code, in order asked (for the audit log).
    pub answers: Vec<(String, &'static str)>,
}

/// Why a coordinator could not be built.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuorumMinterError {
    /// A cosigner's key is not a member of the set.
    NotAMember,
    /// Two cosigners with the same key.
    DuplicateCosigner,
    /// Fewer cosigners than `k`: it could never mint.
    TooFewCosigners,
}

/// The coordinator. Holds the public signer set and the cosigners; no key of its own.
pub struct QuorumMinter {
    quorum: QuorumSet,
    cosigners: Vec<Box<dyn Cosigner + Send + Sync>>,
}

impl QuorumMinter {
    pub fn new(
        quorum: QuorumSet,
        cosigners: Vec<Box<dyn Cosigner + Send + Sync>>,
    ) -> Result<QuorumMinter, QuorumMinterError> {
        let mut seen: Vec<String> = Vec::new();
        for c in &cosigners {
            let kid = c.kid_hex();
            let k =
                dos_core::sign::Kid::from_hex(&kid).map_err(|_| QuorumMinterError::NotAMember)?;
            if quorum.member_by_kid(&k).is_none() {
                return Err(QuorumMinterError::NotAMember);
            }
            if seen.contains(&kid) {
                return Err(QuorumMinterError::DuplicateCosigner);
            }
            seen.push(kid);
        }
        if cosigners.len() < quorum.k() {
            return Err(QuorumMinterError::TooFewCosigners);
        }
        Ok(QuorumMinter { quorum, cosigners })
    }

    pub fn quorum(&self) -> &QuorumSet {
        &self.quorum
    }

    /// Checks a returned signature before counting it (a faulty cosigner cannot make the
    /// coordinator emit a decision the PEP would refuse, nor count twice).
    fn valid(&self, kid: &str, sig: &str, decision: &[u8]) -> bool {
        let Ok(k) = dos_core::sign::Kid::from_hex(kid) else {
            return false;
        };
        let Some(m) = self.quorum.member_by_kid(&k) else {
            return false;
        };
        let (Ok(vk), Ok(s)) = (VerifyingKey::from_bytes(&m.key), Signature::from_hex(sig)) else {
            return false;
        };
        vk.verify_with_kid(Domain::Decision, decision, &s, &k)
            .is_ok()
    }

    /// Builds the action and the v2 decision and asks cosigners, in order, until `k` have
    /// signed. `extra` evaluators can only restrict: unless they meet to ALLOW nobody is
    /// asked. `now_ms` is the coordinator's clock; each cosigner checks it against its own.
    #[allow(clippy::too_many_arguments)]
    pub fn mint(
        &self,
        proposal: &Proposal<'_>,
        hints: &[String],
        approval: Option<&str>,
        extra: &[Verdict],
        nonce: &[u8; 16],
        token: &[u8; 16],
        now_ms: i64,
    ) -> Result<QuorumMinting, MintError> {
        let action = ActionBuilder::build(proposal, nonce).map_err(MintError::Kernel)?;
        let gate = compose_with(Verdict::Allow, extra.iter().copied());
        let token_id = hex_encode(token);
        let decision = decision_v2(
            self.quorum.id_hex(),
            action.jcs(),
            now_ms,
            &token_id,
            "quorum allow",
        )
        .map_err(MintError::Kernel)?;
        let mut evaluators = vec![Verdict::Allow];
        evaluators.extend_from_slice(extra);
        if gate != Verdict::Allow {
            return Ok(QuorumMinting {
                action,
                authority: gate,
                evaluators,
                decided: QuorumDecided::Refused(gate),
                answers: Vec::new(),
            });
        }
        let req = CosignRequest {
            proposal,
            hints,
            approval,
            action: action.jcs(),
            decision: &decision,
        };
        let mut sigs: Vec<(String, String)> = Vec::new();
        let mut refusal: Option<Verdict> = None;
        let mut answers = Vec::new();
        for c in &self.cosigners {
            if sigs.len() >= self.quorum.k() {
                break;
            }
            let who = c.kid_hex();
            match c.cosign(&req) {
                CosignAnswer::Signed { kid, signature }
                    if kid == who
                        && !sigs.iter().any(|(k, _)| *k == kid)
                        && self.valid(&kid, &signature, &decision) =>
                {
                    answers.push((who, "signed"));
                    sigs.push((kid, signature));
                }
                CosignAnswer::Signed { .. } => answers.push((who, "invalid_signature")),
                CosignAnswer::Refused { verdict, code } => {
                    answers.push((who, code));
                    refusal = Some(refusal.map_or(verdict, |r| meet(r, verdict)));
                }
                CosignAnswer::Unavailable { code } => answers.push((who, code)),
            }
        }
        let decided = if sigs.len() >= self.quorum.k() {
            QuorumDecided::Minted(QuorumMinted {
                decision,
                cosignatures: sigs,
                token_id,
                expires_at_ms: now_ms.saturating_add(TOKEN_LIFETIME_MS),
            })
        } else {
            QuorumDecided::Refused(refusal.unwrap_or(Verdict::Deny))
        };
        let authority = match &decided {
            QuorumDecided::Minted(_) => Verdict::Allow,
            QuorumDecided::Refused(v) => *v,
        };
        Ok(QuorumMinting {
            action,
            authority,
            evaluators,
            decided,
            answers,
        })
    }
}
