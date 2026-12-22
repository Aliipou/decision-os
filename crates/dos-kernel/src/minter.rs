//! [`Minter`]: the only path from a proposal to a signed decision.
//!
//! The model (or any caller) may *propose* an action: a target, an actor, a payload. It
//! never supplies the authority verdict. The minter asks its own [`PolicySource`] about
//! exactly the payload that will be signed, meets that answer with the evaluator verdicts,
//! and signs only an ALLOW. No policy answer (an error) means no decision.

use dos_core::verdict::Verdict;

use crate::{ActionBuilder, ActionBytes, Decided, Kernel, KernelError, Proposal};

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
}

impl MintError {
    /// Stable code for audit entries.
    pub fn code(&self) -> &'static str {
        match self {
            MintError::Kernel(e) => e.code(),
            MintError::NoPolicyDecision(_) => "no_policy_decision",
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
}

impl<P: PolicySource> Minter<P> {
    pub fn new(kernel: Kernel, policy: P) -> Minter<P> {
        Minter { kernel, policy }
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
}
