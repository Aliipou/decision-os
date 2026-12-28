//! [`Minter`]: the only path from a proposal to a signed decision.
//!
//! The model (or any caller) may *propose* an action: a target, an actor, a payload. It
//! never supplies the authority verdict. The minter asks its own [`PolicySource`] about
//! exactly the payload that will be signed, meets that answer with the evaluator verdicts,
//! and signs only an ALLOW. No policy answer (an error) means no decision.

use dos_authority::pdp::Request as AuthRequest;
use dos_authority::{
    BuiltinPdp, Right, RightSet, SignedCapability, TrustAnchors, chain_principals,
};
use dos_core::store::RevocationSource;
use dos_core::verdict::Verdict;
use std::sync::atomic::{AtomicI64, Ordering};

use crate::{ActionBuilder, ActionBytes, AuthorityBinding, Decided, Kernel, KernelError, Proposal};

/// The policy the minter trusts. It must report the *enforced* answer for the proposal:
/// ALLOW, DENY, or DEFER for "a human must approve" (an observe or dry-run mode must not
/// turn DENY or DEFER into ALLOW here). `approval` is the id of a human approval the call
/// was released with, if any. `Err` means the policy could not answer: the minter refuses.
pub trait PolicySource {
    fn decide(
        &self,
        proposal: &Proposal<'_>,
        hints: &[String],
        approval: Option<&str>,
    ) -> Result<Verdict, String>;
}

/// Why nothing was minted, before the composed verdict was known.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MintError {
    /// The proposal could not be bound, or the time was out of range.
    Kernel(KernelError),
    /// The policy source gave no answer (the reason is for the audit, not the model).
    NoPolicyDecision(String),
    /// The capability chain did not grant (revoked, disqualified, expired, unknown root,
    /// revocation state unavailable or stale, ...): the `dos_authority` reason code.
    Authority(&'static str),
}

impl MintError {
    /// Stable code for audit entries.
    pub fn code(&self) -> &'static str {
        match self {
            MintError::Kernel(e) => e.code(),
            MintError::NoPolicyDecision(_) => "no_policy_decision",
            MintError::Authority(code) => code,
        }
    }
}

/// The result of one mint: the action, the verdicts it was decided under (the PEP must be
/// given the same ones), and either the signed decision or the refusing verdict.
#[derive(Clone, Debug)]
pub struct Minting {
    pub action: ActionBytes,
    /// The policy's answer, used as the authority input (until owner provisioning).
    pub authority: Verdict,
    /// The policy's answer followed by the extra evaluator verdicts.
    pub evaluators: Vec<Verdict>,
    pub decided: Decided,
}

/// Owns the kernel (and so the decision signing key) and the policy it consults.
pub struct Minter<P> {
    kernel: Kernel,
    policy: P,
    /// Highest `now` seen: time never goes backwards for this minter (a rolled-back
    /// clock cannot re-open an expired or revoked window), as in the PEP.
    high_water: AtomicI64,
}

impl<P: PolicySource> Minter<P> {
    pub fn new(kernel: Kernel, policy: P) -> Minter<P> {
        Minter {
            kernel,
            policy,
            high_water: AtomicI64::new(i64::MIN),
        }
    }

    /// `now` raised to the highest time this minter has seen.
    fn clock(&self, now: i64) -> i64 {
        if !(0..=crate::MAX_SAFE_MS).contains(&now) {
            return now; // refused as bad_time; must not poison the high-water mark
        }
        self.high_water.fetch_max(now, Ordering::SeqCst).max(now)
    }

    pub fn kid_hex(&self) -> String {
        self.kernel.kid_hex()
    }

    pub fn verifying_key(&self) -> dos_core::sign::VerifyingKey {
        self.kernel.verifying_key()
    }

    pub fn policy(&self) -> &P {
        &self.policy
    }

    /// For the owner to configure its policy source (never reachable by a proposer).
    pub fn policy_mut(&mut self) -> &mut P {
        &mut self.policy
    }

    /// Builds the action for `proposal`, asks the policy about it, and signs a decision
    /// only when `compose_with(policy, [policy, extra...])` is ALLOW. `extra` can only
    /// restrict (the meet never rises above the policy's answer).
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
    ) -> Result<Minting, MintError> {
        let now_ms = self.clock(now_ms);
        let action = ActionBuilder::build(proposal, nonce).map_err(MintError::Kernel)?;
        let authority = self
            .policy
            .decide(proposal, hints, approval)
            .map_err(MintError::NoPolicyDecision)?;
        let mut evaluators = Vec::with_capacity(extra.len() + 1);
        evaluators.push(authority);
        evaluators.extend_from_slice(extra);
        let reason = match authority {
            Verdict::Allow => "policy allow; authority: local policy until owner provisioning",
            _ => "policy did not allow",
        };
        let decided = self
            .kernel
            .decide_in_context(
                &action,
                authority,
                &evaluators,
                now_ms,
                token,
                reason,
                hints,
            )
            .map_err(MintError::Kernel)?;
        Ok(Minting {
            action,
            authority,
            evaluators,
            decided,
        })
    }

    /// The capability path: the authority input is the builtin PDP over `chain`
    /// (`decide_live`: owned root, attenuation, expiry, epoch, no revoked link, no
    /// disqualified principal, all from `revocations` at `now_ms`), never a caller's
    /// claim. Revocation is checked here, before anything is signed, and the decision
    /// signs the chain's ids and principals so the PEP checks them again at use. A
    /// refusal by the authority signs nothing (`MintError::Authority`); the policy is then
    /// met in as with [`Minter::mint`].
    #[allow(clippy::too_many_arguments)]
    pub fn mint_with_chain<A, R>(
        &self,
        proposal: &Proposal<'_>,
        hints: &[String],
        approval: Option<&str>,
        extra: &[Verdict],
        nonce: &[u8; 16],
        token: &[u8; 16],
        now_ms: i64,
        chain: &[SignedCapability],
        pdp: &BuiltinPdp,
        anchors: &A,
        revocations: &R,
    ) -> Result<Minting, MintError>
    where
        A: TrustAnchors + ?Sized,
        R: RevocationSource + ?Sized,
    {
        let now_ms = self.clock(now_ms);
        let action = ActionBuilder::build(proposal, nonce).map_err(MintError::Kernel)?;
        let labels: Vec<&str> = proposal.labels.iter().map(String::as_str).collect();
        let request = AuthRequest {
            actor: proposal.actor,
            resource: action.capability(),
            rights: RightSet::of(&[Right::Execute]),
            tool: None,
            purpose: (!proposal.purpose.is_empty()).then_some(proposal.purpose),
            data_labels: &labels,
        };
        let decision = pdp.decide_live(chain, &request, anchors, revocations, now_ms);
        if decision.verdict != Verdict::Allow {
            return Err(MintError::Authority(decision.reason));
        }
        let bound = AuthorityBinding {
            capability_ids: chain.iter().map(|l| l.id().to_hex()).collect(),
            principals: chain_principals(chain),
        };
        let policy = self
            .policy
            .decide(proposal, hints, approval)
            .map_err(MintError::NoPolicyDecision)?;
        let mut evaluators = Vec::with_capacity(extra.len() + 1);
        evaluators.push(policy);
        evaluators.extend_from_slice(extra);
        let reason = match policy {
            Verdict::Allow => "capability granted; policy allow",
            _ => "policy did not allow",
        };
        let decided = self
            .kernel
            .decide_full(
                &action,
                Verdict::Allow,
                &evaluators,
                now_ms,
                token,
                reason,
                hints,
                Some(&bound),
            )
            .map_err(MintError::Kernel)?;
        Ok(Minting {
            action,
            authority: Verdict::Allow,
            evaluators,
            decided,
        })
    }
}
