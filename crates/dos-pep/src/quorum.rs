//! Quorum (v2) decisions: no single key can mint (workstream D, `design/nosuper.md`).
//!
//! A v2 decision has no `kid`. It names a trusted k-of-n signer set by its id (`quorum`)
//! and is valid only with signatures, over the same JCS bytes in domain `decision`, of at
//! least `k` distinct members of that set. The set comes from the trusted
//! [`QuorumSource`], never from the request, and is re-validated here
//! (`dos_core::quorum::QuorumSet`: `k >= 2`, no party holds `k` keys). Every cosignature
//! presented must verify: one bad or foreign signature refuses the call rather than being
//! skipped, so a caller cannot pad a request with junk. There is no path that accepts fewer
//! than `k` signatures, and no member, key or flag that counts for more than one.
//!
//! Rows 1 to 3 and 10 to 23 are the v1 rows (`check::run_with`); this module replaces only
//! rows 4 to 9.

use dos_core::canon::{Value, to_jcs};
use dos_core::quorum::QuorumSet;
use dos_core::sign::{Domain, Kid, SignError, Signature, VerifyingKey};
use dos_core::store::{AuditSink, KeyStore, RevocationSource, SpentStore, StoreError};

use crate::check::{self, Signers};
use crate::code::Code;
use crate::value::{as_str, get};
use crate::{Executed, Pep, Permit, Refusal, Request};

/// Most cosignatures accepted in one request (`dos_core::quorum::MAX_QUORUM_MEMBERS`).
pub const MAX_COSIGNATURES: usize = dos_core::quorum::MAX_QUORUM_MEMBERS;

/// One member's signature over the decision bytes: its kid and the signature, both hex.
#[derive(Clone, Copy, Debug)]
pub struct Cosignature<'a> {
    pub kid: &'a str,
    pub signature: &'a str,
}

/// Trusted signer sets by id. Unknown id means not trusted; an error refuses.
pub trait QuorumSource {
    fn quorum(&self, quorum_id: &str, now_unix_ms: i64) -> Result<Option<QuorumSet>, StoreError>;
}

/// Trusts no quorum (every v2 decision is refused as `unknown_quorum`).
pub struct NoQuorums;

impl QuorumSource for NoQuorums {
    fn quorum(&self, _id: &str, _now: i64) -> Result<Option<QuorumSet>, StoreError> {
        Ok(None)
    }
}

fn authenticate<Q: QuorumSource>(
    quorums: &Q,
    plain_signature: &str,
    cosigs: &[Cosignature<'_>],
    d: &[(String, Value)],
    dvalue: &Value,
    now: i64,
) -> Result<Signers, Code> {
    // A v2 decision names no single key: a `kid` member or a lone signature is refused,
    // so a v1-shaped signature can never stand in for the quorum.
    if get(d, "kid").is_some() {
        return Err(Code::MalformedDecision);
    }
    if !plain_signature.is_empty() {
        return Err(Code::BadSignature);
    }
    let qid = get(d, "quorum").and_then(as_str).ok_or(Code::BadKid)?;
    if Kid::from_hex(qid).is_err() {
        return Err(Code::BadKid);
    }
    if cosigs.len() > MAX_COSIGNATURES {
        return Err(Code::InputTooLarge);
    }
    let set = quorums
        .quorum(qid, now)
        .map_err(|_| Code::KeyStoreUnavailable)?
        .ok_or(Code::UnknownQuorum)?;
    // The store must hand back the set it was asked for.
    if set.id_hex() != qid {
        return Err(Code::UntrustedKey);
    }
    let jcs = to_jcs(dvalue).map_err(|_| Code::MalformedDecision)?;
    let mut counted: Vec<String> = Vec::with_capacity(cosigs.len());
    for c in cosigs {
        if c.signature.len() > check::MAX_SIGNATURE_CHARS {
            return Err(Code::InputTooLarge);
        }
        let kid = Kid::from_hex(c.kid).map_err(|_| Code::BadKid)?;
        let sig = Signature::from_hex(c.signature).map_err(|_| Code::BadSignature)?;
        let member = set.member_by_kid(&kid).ok_or(Code::NotAQuorumMember)?;
        let kid_hex = kid.to_hex();
        if counted.contains(&kid_hex) {
            return Err(Code::DuplicateSigner);
        }
        let key = VerifyingKey::from_bytes(&member.key).map_err(|_| Code::UntrustedKey)?;
        key.verify_with_kid(Domain::Decision, &jcs, &sig, &kid)
            .map_err(|e| match e {
                SignError::KidMismatch => Code::KidMismatch,
                _ => Code::BadSignature,
            })?;
        counted.push(kid_hex);
    }
    if counted.len() < set.k() {
        return Err(Code::QuorumNotMet);
    }
    Ok(Signers {
        label: qid.to_owned(),
        cosigners: counted,
    })
}

impl<K: KeyStore, R: RevocationSource, S: SpentStore, A: AuditSink> Pep<'_, K, R, S, A> {
    /// As [`Pep::execute`] for a v2 decision: `req.signature` must be empty and `cosigs`
    /// must carry valid signatures of at least `k` distinct members of the set the
    /// decision names, as `quorums` (trusted) knows it. Every refusal is audited.
    pub fn execute_quorum<Q: QuorumSource, T, E, F>(
        &self,
        quorums: &Q,
        req: &Request<'_>,
        cosigs: &[Cosignature<'_>],
        effect: F,
    ) -> Result<Executed<T, E>, Refusal>
    where
        F: FnOnce(Permit<'_>) -> Result<T, E>,
    {
        self.execute_checked(
            req,
            |now| {
                check::run_with(self.revocations, req, now, 2, |d, dvalue| {
                    authenticate(quorums, req.signature, cosigs, d, dvalue, now)
                })
            },
            effect,
        )
    }
}
