//! A minimal model of Decision OS authority semantics on top of `biscuit-auth` 6.0.0.
//!
//! Spike code: it exists to show what fits and what does not. It is not production code
//! and it is not part of the workspace (see `Cargo.toml`).
//!
//! Mapping (see REPORT.md for the full table):
//! - Root capability = Biscuit authority block, signed by the owner root key.
//!   Facts: `owner(name)`, `grant(prefix, right)`, `epoch(n)`.
//!   Checks: validity interval, depth bound, allowed actors.
//! - Attenuation = appended block with only checks (its facts are never trusted by the
//!   authorizer, so a block cannot widen anything).
//! - OWNER-DOMAIN = verifier-side facts `anchor_kind`, `anchor_domains` (from our trust
//!   store, never from the token) plus a `reject if` and the allow policy.
//! - Consent = third-party block signed by the human owner's key holding
//!   `consent(fingerprint)`, matched by a rule `trusting ed25519/<owner key>`.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::time::Duration;

use biscuit_auth::builder::{AuthorizerBuilder, BlockBuilder, Term};
use biscuit_auth::format::schema;
use biscuit_auth::{AuthorizerLimits, Biscuit, KeyPair, PrivateKey, PublicKey};

/// Owner kind of a trust anchor (OWNER-DOMAIN).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnerKind {
    Human,
    Machine,
}

/// A trust anchor as our verifier holds it: key, owner domain, owner kind.
pub struct Anchor {
    pub key: PublicKey,
    /// Resource prefix patterns (our `p*` is modelled as the prefix `p`).
    pub domain: Vec<String>,
    pub kind: OwnerKind,
}

/// What a root (owner) token grants. Times are unix seconds (Biscuit `date` precision).
pub struct RootGrant<'a> {
    pub owner: &'a str,
    pub grants: &'a [(&'a str, &'a str)],
    pub not_before: u64,
    pub expires: u64,
    /// Remaining delegation depth: number of attenuation blocks allowed after the root.
    pub remaining: u32,
    pub epoch: i64,
    pub actors: &'a [&'a str],
}

/// One attenuation step. Every field is optional; each present field adds a check.
#[derive(Default)]
pub struct Narrow<'a> {
    pub prefix: Option<&'a str>,
    pub rights: Option<&'a [&'a str]>,
    pub not_before: Option<u64>,
    pub expires: Option<u64>,
    /// Remaining depth after this block (counter: child must state less than parent).
    pub remaining: Option<u32>,
    pub actors: Option<&'a [&'a str]>,
}

/// A request, as the gate sees it (never taken from the token).
pub struct Request<'a> {
    pub actor: &'a str,
    pub resource: &'a str,
    pub right: &'a str,
    pub now: u64,
    /// Hex fingerprint of the exact action (in DOS: SHA-256 of the JCS action).
    pub fingerprint: &'a str,
}

/// Consent requirement: `k` distinct owners out of `owners` must have signed a
/// third-party block with `consent(fingerprint)`.
pub struct ConsentRule<'a> {
    pub owners: &'a [PublicKey],
    pub k: usize,
}

/// Trusted state from our stores, never from the request or the token.
#[derive(Default)]
pub struct Trusted {
    pub revoked: HashSet<Vec<u8>>,
    pub min_epoch: i64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    Revoked,
    NotEd25519,
    Format(String),
    Denied(String),
}

fn safe(s: &str) -> &str {
    // Spike: we splice strings into Datalog source. Refuse anything that could escape a
    // string literal. Production code would use parameters only.
    assert!(!s.contains('"') && !s.contains('\\'), "unsafe datalog string");
    s
}

fn str_set(items: &[&str]) -> String {
    let inner: Vec<String> = items.iter().map(|s| format!("\"{}\"", safe(s))).collect();
    format!("[{}]", inner.join(", "))
}

fn date_params(pairs: &[(&str, u64)]) -> HashMap<String, Term> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), Term::Date(*v)))
        .collect()
}

/// Mint an owner root token.
pub fn issue_root(root: &KeyPair, g: &RootGrant) -> Result<Biscuit, biscuit_auth::error::Token> {
    let mut src = format!("owner(\"{}\");\nepoch({});\n", safe(g.owner), g.epoch);
    for (prefix, right) in g.grants {
        src.push_str(&format!("grant(\"{}\", \"{}\");\n", safe(prefix), safe(right)));
    }
    src.push_str("check if time($t), $t >= {nb}, $t < {exp};\n");
    // Depth: the verifier injects delegation_depth(n) = number of non-third-party blocks
    // after the authority block. Absent fact => the check fails (fail closed).
    src.push_str(&format!("check if delegation_depth($d), $d <= {};\n", g.remaining));
    src.push_str(&format!("check if actor($a), {}.contains($a);\n", str_set(g.actors)));
    Biscuit::builder()
        .code_with_params(
            src,
            date_params(&[("nb", g.not_before), ("exp", g.expires)]),
            HashMap::new(),
        )?
        .build(root)
}

/// The block for one attenuation step (checks only).
pub fn narrow_block(
    current_depth: u32,
    n: &Narrow,
) -> Result<BlockBuilder, biscuit_auth::error::Token> {
    let mut src = String::new();
    let mut params = HashMap::new();
    if let Some(p) = n.prefix {
        src.push_str(&format!(
            "check if resource($r), $r.starts_with(\"{}\");\n",
            safe(p)
        ));
    }
    if let Some(r) = n.rights {
        src.push_str(&format!("check if operation($op), {}.contains($op);\n", str_set(r)));
    }
    if let Some(nb) = n.not_before {
        src.push_str("check if time($t), $t >= {nb};\n");
        params.insert("nb".to_string(), Term::Date(nb));
    }
    if let Some(exp) = n.expires {
        src.push_str("check if time($t), $t < {exp};\n");
        params.insert("exp".to_string(), Term::Date(exp));
    }
    if let Some(rem) = n.remaining {
        // Counter as an absolute bound: this block sits at depth `current_depth`, so
        // at most `current_depth + rem` blocks may exist. Checks conjoin, so a later
        // block can only lower the bound, never raise it.
        src.push_str(&format!(
            "check if delegation_depth($d), $d <= {};\n",
            current_depth + rem
        ));
    }
    if let Some(a) = n.actors {
        src.push_str(&format!("check if actor($a), {}.contains($a);\n", str_set(a)));
    }
    BlockBuilder::new().code_with_params(src, params, HashMap::new())
}

/// Append one attenuation block.
pub fn attenuate(token: &Biscuit, n: &Narrow) -> Result<Biscuit, biscuit_auth::error::Token> {
    let depth = delegation_depth(token) + 1;
    token.append(narrow_block(depth, n)?)
}

/// The human owner signs a consent block bound to the action fingerprint and to this
/// token (the external signature covers the previous block's signature).
pub fn owner_consent(
    token: &Biscuit,
    owner: &PrivateKey,
    fingerprint: &str,
    valid_until: u64,
) -> Result<Biscuit, biscuit_auth::error::Token> {
    let req = token.third_party_request()?;
    let block = BlockBuilder::new().code_with_params(
        format!(
            "consent(\"{}\");\ncheck if time($t), $t < {{until}};\n",
            safe(fingerprint)
        ),
        date_params(&[("until", valid_until)]),
        HashMap::new(),
    )?;
    let tpb = req.create_block(owner, block)?;
    token.append_third_party(owner.public(), tpb)
}

/// Number of attenuation (non third-party) blocks after the authority block.
pub fn delegation_depth(token: &Biscuit) -> u32 {
    let mut n = 0;
    for i in 1..token.block_count() {
        if matches!(token.block_external_key(i), Ok(None)) {
            n += 1;
        }
    }
    n
}

pub fn limits() -> AuthorizerLimits {
    AuthorizerLimits {
        max_facts: 1000,
        max_iterations: 100,
        // Default is 1 ms, too tight for a debug build on Windows.
        max_time: Duration::from_millis(200),
    }
}

fn key_scope(k: &PublicKey) -> String {
    format!("ed25519/{}", k.to_bytes_hex())
}

/// Facts, checks and policies of our verifier, without consent.
fn base_authorizer(
    token: &Biscuit,
    anchor: &Anchor,
    req: &Request,
    trusted: &Trusted,
) -> Result<AuthorizerBuilder, biscuit_auth::error::Token> {
    let kind = match anchor.kind {
        OwnerKind::Human => "human",
        OwnerKind::Machine => "machine",
    };
    let domains: BTreeSet<Term> = anchor
        .domain
        .iter()
        .map(|d| Term::Str(d.clone()))
        .collect();
    let mut params = date_params(&[("now", req.now)]);
    params.insert("domains".to_string(), Term::Set(domains));
    let src = format!(
        r#"
        time({{now}});
        actor("{actor}");
        resource("{res}");
        operation("{op}");
        action_fingerprint("{fp}");
        delegation_depth({depth});
        min_epoch({min_epoch});
        anchor_kind("{kind}");
        anchor_domains({{domains}});

        // OWNER-DOMAIN 1: the root's anchor must be a human owner.
        check if anchor_kind("human");
        // OWNER-DOMAIN 2: empty domain refuses (fail closed).
        check if anchor_domains($ds), $ds.length() > 0;
        // OWNER-DOMAIN 3: every root grant must lie inside the owner domain.
        reject if grant($p, $x), anchor_domains($ds), !$ds.any($d -> $p.starts_with($d));
        // Epoch from a trusted source.
        check if epoch($e), min_epoch($m), $e >= $m;
        "#,
        actor = safe(req.actor),
        res = safe(req.resource),
        op = safe(req.right),
        fp = safe(req.fingerprint),
        depth = delegation_depth(token),
        min_epoch = trusted.min_epoch,
    );
    let _ = trusted;
    AuthorizerBuilder::new()
        .set_limits(limits())
        .code_with_params(src, params, HashMap::new())
}

const ALLOW: &str = r#"
    allow if resource($r), operation($op), grant($p, $op), $r.starts_with($p),
             anchor_domains($ds), $ds.any($d -> $r.starts_with($d));
"#;

/// Host-side checks that Biscuit does not do for us: revocation set and algorithm
/// profile (Ed25519 only for every key in the token).
fn precheck(token: &Biscuit, trusted: &Trusted) -> Result<(), Refusal> {
    if token
        .revocation_identifiers()
        .iter()
        .any(|id| trusted.revoked.contains(id))
    {
        return Err(Refusal::Revoked);
    }
    // Re-read the wire form: every next key and external key must be Ed25519.
    let raw = token.to_vec().map_err(|e| Refusal::Format(e.to_string()))?;
    let c = <schema::Biscuit as prost::Message>::decode(raw.as_slice())
        .map_err(|e| Refusal::Format(e.to_string()))?;
    let ed = schema::public_key::Algorithm::Ed25519 as i32;
    let mut keys = vec![c.authority.next_key.algorithm];
    for b in &c.blocks {
        keys.push(b.next_key.algorithm);
        if let Some(ext) = &b.external_signature {
            keys.push(ext.public_key.algorithm);
        }
    }
    if keys.iter().any(|a| *a != ed) {
        return Err(Refusal::NotEd25519);
    }
    Ok(())
}

/// Verify bytes against the anchor and decide. No consent required.
pub fn decide(
    bytes: &[u8],
    anchor: &Anchor,
    req: &Request,
    trusted: &Trusted,
) -> Result<usize, Refusal> {
    decide_with(bytes, anchor, req, trusted, None)
}

/// Verify bytes against the anchor and decide, optionally requiring k-of-n consent.
///
/// k-of-n is counted on the host: one query per owner key, each trusting only that key.
/// See `naive_quorum_check` for why a single Datalog check is not safe.
pub fn decide_with(
    bytes: &[u8],
    anchor: &Anchor,
    req: &Request,
    trusted: &Trusted,
    consent: Option<&ConsentRule>,
) -> Result<usize, Refusal> {
    let token = Biscuit::from(bytes, anchor.key).map_err(|e| Refusal::Format(e.to_string()))?;
    precheck(&token, trusted)?;
    let mut b = base_authorizer(&token, anchor, req, trusted)
        .map_err(|e| Refusal::Format(e.to_string()))?;
    if let Some(rule) = consent {
        let mut approvals = 0usize;
        for owner in rule.owners {
            let probe = base_authorizer(&token, anchor, req, trusted)
                .map_err(|e| Refusal::Format(e.to_string()))?;
            let mut a = probe
                .build(&token)
                .map_err(|e| Refusal::Format(e.to_string()))?;
            let q = format!(
                "ok($f) <- consent($f), action_fingerprint($f) trusting {}",
                key_scope(owner)
            );
            let found: Vec<(String,)> = a
                .query_all(q.as_str())
                .map_err(|e| Refusal::Format(e.to_string()))?;
            if !found.is_empty() {
                approvals += 1;
            }
        }
        if approvals >= rule.k && rule.k > 0 {
            b = b
                .code("consent_quorum(true);")
                .map_err(|e| Refusal::Format(e.to_string()))?;
        }
        b = b
            .code("check if consent_quorum(true);")
            .map_err(|e| Refusal::Format(e.to_string()))?;
    }
    let mut a = b
        .code(ALLOW)
        .map_err(|e| Refusal::Format(e.to_string()))?
        .build(&token)
        .map_err(|e| Refusal::Format(e.to_string()))?;
    a.authorize().map_err(|e| Refusal::Denied(format!("{e:?}")))
}

/// The tempting pure-Datalog quorum check. It is UNSAFE: the check has to trust every
/// owner key to see the derived facts, so one owner's block can assert
/// `approved_by("<other owner>", fp)` directly. Kept to demonstrate the pitfall.
pub fn naive_quorum_check(
    bytes: &[u8],
    anchor: &Anchor,
    req: &Request,
    trusted: &Trusted,
    owners: &[(&str, PublicKey)],
) -> Result<usize, Refusal> {
    let token = Biscuit::from(bytes, anchor.key).map_err(|e| Refusal::Format(e.to_string()))?;
    let mut src = String::new();
    let mut all = Vec::new();
    for (name, k) in owners {
        src.push_str(&format!(
            "approved_by(\"{}\", $f) <- consent($f) trusting {};\n",
            safe(name),
            key_scope(k)
        ));
        all.push(key_scope(k));
    }
    src.push_str(&format!(
        "check if action_fingerprint($f), approved_by($a, $f), approved_by($b, $f), $a != $b trusting {};\n",
        all.join(", ")
    ));
    let mut a = base_authorizer(&token, anchor, req, trusted)
        .and_then(|b| b.code(src))
        .and_then(|b| b.code(ALLOW))
        .and_then(|b| b.build(&token))
        .map_err(|e| Refusal::Format(e.to_string()))?;
    a.authorize().map_err(|e| Refusal::Denied(format!("{e:?}")))
}

