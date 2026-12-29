//! Decision OS kernel: the action for a gateway call, and the signed decision.
//!
//! [`ActionBuilder`] turns a proposal (a tool call, a resource read, a tool call found in a
//! model response) into the spec Action and its fingerprint, with a caller-supplied 128-bit
//! nonce. [`Kernel::decide`] meets the authority verdict with every evaluator verdict
//! (`dos_core::verdict::compose_with`) and signs a decision v1 in `Domain::Decision` only
//! when the result is ALLOW. The PEP (`dos-pep`) verifies it, binds it to the action,
//! spends its one-time token and runs the effect.
//!
//! No I/O, no clock, no randomness: `now` and the random bytes are parameters, so the
//! function is pure and total. Spec: `design/trusted-path.md` 2.1, `design/pep.md`.
#![forbid(unsafe_code)]
#![forbid(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use dos_core::canon::{Number, Value, parse_strict, to_jcs};
use dos_core::fingerprint::{self, FingerprintError};
use dos_core::sign::{Domain, SigningKey, VerifyingKey, hex_encode};
use dos_core::verdict::{Verdict, compose_with};

mod minter;
mod revocation;
pub use minter::{MintError, Minter, Minting, PolicySource};
pub use revocation::{RegistryError, RevocationRegistry};

/// Lifetime of a decision token. Decision and execution are adjacent (E27).
pub const TOKEN_LIFETIME_MS: i64 = 30_000;

/// Largest integer a JSON number carries exactly (2^53 - 1).
pub const MAX_SAFE_MS: i64 = 9_007_199_254_740_991;

/// Why no action or no decision was produced. Each one means: refuse.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KernelError {
    /// An empty name, a server with `/` or `:`, or a control character in a name.
    BadName,
    /// The payload is not an object, or the action cannot be canonicalized.
    Malformed,
    /// `dos_core::fingerprint` found the action ambiguous.
    Ambiguous,
    /// `now` is negative or too large to add the token lifetime exactly.
    BadTime,
}

impl KernelError {
    /// Stable code for audit entries.
    pub fn code(self) -> &'static str {
        match self {
            KernelError::BadName => "bad_name",
            KernelError::Malformed => "malformed_action",
            KernelError::Ambiguous => "ambiguous_action",
            KernelError::BadTime => "bad_time",
        }
    }
}

/// What is being acted on. Capability names (design 2.1): `tool:<server>/<tool>`,
/// `resource:<server>/<uri>`, `tool:llm/<name>`.
pub enum Target<'a> {
    Tool { server: &'a str, tool: &'a str },
    Resource { server: &'a str, uri: &'a str },
    ModelTool { name: &'a str },
}

/// A proposed action, before it has a nonce and a fingerprint.
pub struct Proposal<'a> {
    pub target: Target<'a>,
    pub actor: &'a str,
    pub purpose: &'a str,
    pub labels: &'a [String],
    /// Must be an object: the arguments as they will be forwarded.
    pub payload: Value,
}

/// The canonical action and its fingerprint. Built only by [`ActionBuilder`].
#[derive(Clone, Debug)]
pub struct ActionBytes {
    jcs: Vec<u8>,
    binding: String,
    action_ref: String,
    capability: String,
}

impl ActionBytes {
    /// The JCS bytes the PEP receives as `Request::action`.
    pub fn jcs(&self) -> &[u8] {
        &self.jcs
    }
    /// The fingerprint (`dos_core::fingerprint::view(..).binding`).
    pub fn binding(&self) -> &str {
        &self.binding
    }
    /// The nonce as 32 lowercase hex digits.
    pub fn action_ref(&self) -> &str {
        &self.action_ref
    }
    pub fn capability(&self) -> &str {
        &self.capability
    }
}

fn clean(s: &str) -> bool {
    !s.is_empty() && !s.chars().any(char::is_control)
}

fn server_ok(s: &str) -> bool {
    clean(s) && !s.contains(['/', ':'])
}

fn capability(t: &Target<'_>) -> Result<String, KernelError> {
    match *t {
        Target::Tool { server, tool } if server_ok(server) && clean(tool) => {
            Ok(format!("tool:{server}/{tool}"))
        }
        Target::Resource { server, uri } if server_ok(server) && clean(uri) => {
            Ok(format!("resource:{server}/{uri}"))
        }
        Target::ModelTool { name } if clean(name) => Ok(format!("tool:llm/{name}")),
        _ => Err(KernelError::BadName),
    }
}

fn string(s: &str) -> Value {
    Value::String(s.to_owned())
}

fn int(i: i64) -> Result<Value, KernelError> {
    if !(0..=MAX_SAFE_MS).contains(&i) {
        return Err(KernelError::BadTime);
    }
    Number::new(i as f64)
        .map(Value::Number)
        .map_err(|_| KernelError::BadTime)
}

/// Parses `jcs` and recomputes the fingerprint (never trusts a cached one).
fn view_of(jcs: &[u8]) -> Result<(String, String, String), KernelError> {
    let parsed = parse_strict(jcs).map_err(|_| KernelError::Malformed)?;
    let v = fingerprint::view(&parsed).map_err(|e| match e {
        FingerprintError::Malformed => KernelError::Malformed,
        FingerprintError::Ambiguous => KernelError::Ambiguous,
    })?;
    Ok((v.binding, v.action_ref.to_owned(), v.capability))
}

pub struct ActionBuilder;

impl ActionBuilder {
    /// The spec Action for `p` with `nonce` as its `action_ref`. There is no `tool`
    /// member, so `capability` alone names the target (no fingerprint ambiguity).
    pub fn build(p: &Proposal<'_>, nonce: &[u8; 16]) -> Result<ActionBytes, KernelError> {
        let cap = capability(&p.target)?;
        if !clean(p.actor) || p.purpose.chars().any(char::is_control) {
            return Err(KernelError::BadName);
        }
        if !matches!(p.payload, Value::Object(_)) {
            return Err(KernelError::Malformed);
        }
        let action = Value::Object(vec![
            ("actor".into(), string(p.actor)),
            ("capability".into(), string(&cap)),
            ("action_purpose".into(), string(p.purpose)),
            (
                "data_labels".into(),
                Value::Array(p.labels.iter().map(|l| string(l)).collect()),
            ),
            ("nonce".into(), string(&hex_encode(nonce))),
            ("payload".into(), p.payload.clone()),
        ]);
        let jcs = to_jcs(&action).map_err(|_| KernelError::Malformed)?;
        let (binding, action_ref, capability) = view_of(&jcs)?;
        Ok(ActionBytes {
            jcs,
            binding,
            action_ref,
            capability,
        })
    }
}

/// The capability chain a decision was granted under: every link id (root first) and
/// every principal kid (`dos_authority::chain_principals`). Both non-empty.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorityBinding {
    pub capability_ids: Vec<String>,
    pub principals: Vec<String>,
}

/// A signed decision, ready for `dos_pep::Request`.
#[derive(Clone, Debug)]
pub struct Minted {
    /// The JCS bytes of the decision (what was signed, after the domain prefix).
    pub decision: Vec<u8>,
    /// Ed25519 signature, hex.
    pub signature: String,
    /// The one-time token id, 32 hex digits.
    pub token_id: String,
    pub verdict: Verdict,
    pub expires_at_ms: i64,
}

#[derive(Clone, Debug)]
pub enum Decided {
    Minted(Minted),
    /// Nothing was signed; the composed verdict.
    Refused(Verdict),
}

/// The only holder of the decision signing key.
pub struct Kernel {
    key: SigningKey,
}

impl Kernel {
    pub fn new(key: SigningKey) -> Kernel {
        Kernel { key }
    }

    pub fn kid_hex(&self) -> String {
        self.key.kid().to_hex()
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.key.verifying_key()
    }

    /// Meets `authority` with `evaluators` and signs only an ALLOW. LIMIT and CONTAIN are
    /// permitting but have no producer of their obligations yet (no `transformed_payload`,
    /// no `containment`), so they are refused rather than signed without them.
    pub fn decide(
        &self,
        action: &ActionBytes,
        authority: Verdict,
        evaluators: &[Verdict],
        now_ms: i64,
        token: &[u8; 16],
        reason: &str,
    ) -> Result<Decided, KernelError> {
        self.decide_full::<&str>(
            action,
            authority,
            evaluators,
            now_ms,
            token,
            reason,
            &[],
            None,
        )
    }

    /// As [`Kernel::decide`], also signing `context_digest` over the policy context the
    /// verdict was reached under (`hints`; see `dos_core::fingerprint::context_digest`). The
    /// PEP refuses the decision for a call with other hints (`context_mismatch`). With no
    /// hints the member is absent and the bytes equal those of [`Kernel::decide`].
    #[allow(clippy::too_many_arguments)]
    pub fn decide_in_context<S: AsRef<str>>(
        &self,
        action: &ActionBytes,
        authority: Verdict,
        evaluators: &[Verdict],
        now_ms: i64,
        token: &[u8; 16],
        reason: &str,
        hints: &[S],
    ) -> Result<Decided, KernelError> {
        self.decide_full(
            action, authority, evaluators, now_ms, token, reason, hints, None,
        )
    }

    /// As [`Kernel::decide`]; with `bound`, the decision also signs the capability ids and
    /// principal kids it was granted under, so the PEP re-checks revocation and
    /// disqualification of exactly those at use (a minted but unspent decision dies with
    /// its capability). No policy context is signed (see [`Kernel::decide_full`]).
    #[allow(clippy::too_many_arguments)]
    pub fn decide_bound(
        &self,
        action: &ActionBytes,
        authority: Verdict,
        evaluators: &[Verdict],
        now_ms: i64,
        token: &[u8; 16],
        reason: &str,
        bound: Option<&AuthorityBinding>,
    ) -> Result<Decided, KernelError> {
        self.decide_full::<&str>(
            action,
            authority,
            evaluators,
            now_ms,
            token,
            reason,
            &[],
            bound,
        )
    }

    /// The one signing path: signs `context_digest` over `hints` (absent for no hints, as
    /// [`Kernel::decide_in_context`]) and, with `bound`, the capability ids and principals
    /// (as [`Kernel::decide_bound`]). Every other `decide*` forwards here.
    #[allow(clippy::too_many_arguments)]
    pub fn decide_full<S: AsRef<str>>(
        &self,
        action: &ActionBytes,
        authority: Verdict,
        evaluators: &[Verdict],
        now_ms: i64,
        token: &[u8; 16],
        reason: &str,
        hints: &[S],
        bound: Option<&AuthorityBinding>,
    ) -> Result<Decided, KernelError> {
        let context = fingerprint::context_digest(hints).map_err(|_| KernelError::Malformed)?;
        let expires = now_ms
            .checked_add(TOKEN_LIFETIME_MS)
            .ok_or(KernelError::BadTime)?;
        let (issued_v, expires_v) = (int(now_ms)?, int(expires)?);
        let verdict = compose_with(authority, evaluators.iter().copied());
        if verdict != Verdict::Allow {
            return Ok(Decided::Refused(verdict));
        }
        let (binding, action_ref, capability) = view_of(&action.jcs)?;
        let token_id = hex_encode(token);
        let mut decision = vec![
            ("v".into(), int(1)?),
            ("kid".into(), string(&self.kid_hex())),
            ("verdict".into(), string(verdict.as_str())),
            ("action_ref".into(), string(&action_ref)),
            ("action_binding".into(), string(&binding)),
            ("issued_at_ms".into(), issued_v),
            ("capability".into(), string(&capability)),
            ("token_id".into(), string(&token_id)),
            ("token_expires_at_ms".into(), expires_v),
            ("reason".into(), string(reason)),
        ];
        if let Some(b) = bound {
            if b.capability_ids.is_empty() || b.principals.is_empty() {
                return Err(KernelError::Malformed);
            }
            let list = |xs: &[String]| Value::Array(xs.iter().map(|x| string(x)).collect());
            decision.push(("capability_ids".into(), list(&b.capability_ids)));
            decision.push(("principals".into(), list(&b.principals)));
        }
        if let Some(c) = context {
            decision.push(("context_digest".into(), string(&c)));
        }
        let decision = to_jcs(&Value::Object(decision)).map_err(|_| KernelError::Malformed)?;
        let signature = self.key.sign(Domain::Decision, &decision).to_hex();
        Ok(Decided::Minted(Minted {
            decision,
            signature,
            token_id,
            verdict,
            expires_at_ms: expires,
        }))
    }
}
