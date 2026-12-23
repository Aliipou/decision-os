//! The set of connectors a gateway holds, and what it may do with a call (CEE B7).
//!
//! There is no "forward" disposition. A tool that no connector manifest describes has an
//! unknown effect: uncertain state, so no new privileged effect. [`Connectors::execute`]
//! DEFERs it through the PEP's deny-only evaluator seam (`Request.evaluators`, which can
//! only lower the signed verdict), so the refusal is audited by the PEP, the one-time token
//! is not spent and nothing runs.

use dos_core::canon::{Value, parse_strict};
use dos_core::store::{AuditSink, KeyStore, RevocationSource, SpentStore};
use dos_core::verdict::Verdict;
use dos_pep::{Executed, Pep, Permit, Refusal, Request};

use crate::pure::{self, Disposition};
use crate::{Broker, BrokerError, Output};

/// The effect name (and broker error code) of a call no connector manifest describes.
pub const UNKNOWN_EFFECT: &str = "unknown_effect";

/// Where a call goes. A tool is either run by the one broker whose manifest describes it, or
/// deferred; it is never forwarded.
pub enum Route<'b> {
    Broker(&'b Broker),
    Defer { reason: &'static str },
}

/// The connectors of one gateway. Each tool name is described by at most one manifest.
pub struct Connectors {
    brokers: Vec<Broker>,
}

impl Connectors {
    /// Refuses (`manifest`) a tool described by more than one manifest: the effect of such a
    /// call would depend on which one is picked. Refuses (`control_plane`) a filesystem
    /// broker opened without the control-plane guard.
    pub fn new(brokers: Vec<Broker>) -> Result<Connectors, BrokerError> {
        for b in &brokers {
            for t in b.manifest().tools.keys() {
                if matches!(pure::route(&hits(&brokers, t)), Disposition::Refuse) {
                    return Err(BrokerError::new(
                        "manifest",
                        format!("tool {t:?} is described by more than one connector manifest"),
                    ));
                }
            }
        }
        // A gateway's set never holds a filesystem broker that bypassed the control-plane
        // guard (CEE N2): use `Broker::open_guarded` or `Connectors::open`.
        if brokers.iter().any(|b| !b.is_guarded()) {
            return Err(BrokerError::new(
                "control_plane",
                "a filesystem broker not opened with Broker::open_guarded is refused",
            ));
        }
        Ok(Connectors { brokers })
    }

    /// The gateway's constructor: every manifest opened with [`Broker::open_guarded`], so no
    /// connector in the set can reach the control plane.
    pub fn open(
        manifests: Vec<crate::Manifest>,
        cp: &crate::ControlPlane,
    ) -> Result<Connectors, BrokerError> {
        let brokers = manifests
            .into_iter()
            .map(|m| Broker::open_guarded(m, cp))
            .collect::<Result<Vec<_>, _>>()?;
        Connectors::new(brokers)
    }

    /// The decision is [`pure::route`] over the connectors that declare `tool`. Its only
    /// running outcome is `Run`; DEFER, refuse (unreachable: `new` refuses duplicates) and the
    /// never-produced `Forward` all map to DEFER, so nothing but a declared tool runs.
    pub fn route(&self, tool: &str) -> Route<'_> {
        match pure::route(&hits(&self.brokers, tool)) {
            Disposition::Run(i) => match self.brokers.get(i) {
                Some(b) => Route::Broker(b),
                None => Route::Defer {
                    reason: UNKNOWN_EFFECT,
                },
            },
            Disposition::Defer | Disposition::Refuse | Disposition::Forward => Route::Defer {
                reason: UNKNOWN_EFFECT,
            },
        }
    }

    fn perform(&self, permit: Permit<'_>) -> Result<Output, BrokerError> {
        match self.route(permit.tool()) {
            Route::Broker(b) => b.perform(permit),
            Route::Defer { reason } => Err(BrokerError::new(
                reason,
                "no connector manifest describes this tool",
            )),
        }
    }

    /// Runs the call through the PEP. A call whose tool no manifest describes (or whose
    /// action names no tool) is met with a live DEFER, so the PEP refuses it with
    /// `verdict_defer` and audits the refusal before any token is spent.
    pub fn execute<K, R, S, A>(
        &self,
        pep: &Pep<'_, K, R, S, A>,
        req: &Request<'_>,
    ) -> Result<Executed<Output, BrokerError>, Refusal>
    where
        K: KeyStore,
        R: RevocationSource,
        S: SpentStore,
        A: AuditSink,
    {
        let known =
            action_tool(req.action).is_some_and(|t| matches!(self.route(&t), Route::Broker(_)));
        if known {
            return pep.execute(req, |permit| self.perform(permit));
        }
        let mut evaluators = req.evaluators.to_vec();
        evaluators.push(Verdict::Defer);
        let deferred = Request {
            decision: req.decision,
            signature: req.signature,
            action: req.action,
            token_id: req.token_id,
            now_unix_ms: req.now_unix_ms,
            authority: req.authority,
            evaluators: &evaluators,
        };
        // DEFER is not permitting: the PEP refuses before the token and the closure. The
        // closure still refuses an unknown tool, should it ever be reached.
        pep.execute(&deferred, |permit| self.perform(permit))
    }
}

/// The indices of the connectors whose signed manifest declares `tool`: the I/O half of
/// routing (name matching only); the decision is [`pure::route`].
fn hits(brokers: &[Broker], tool: &str) -> Vec<usize> {
    brokers
        .iter()
        .enumerate()
        .filter(|(_, b)| b.manifest().tools.contains_key(tool))
        .map(|(i, _)| i)
        .collect()
}

/// The `tool` member of the proposed action. The PEP binds the action to the signed decision,
/// so a call that passes the PEP has this tool.
fn action_tool(action: &[u8]) -> Option<String> {
    match parse_strict(action).ok()? {
        Value::Object(o) => o.into_iter().find_map(|(k, v)| match v {
            Value::String(s) if k == "tool" => Some(s),
            _ => None,
        }),
        _ => None,
    }
}
