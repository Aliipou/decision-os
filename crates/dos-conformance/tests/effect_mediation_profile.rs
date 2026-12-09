//! Executable checks for the narrow effect-mediation profile against the APIs that
//! already exist (`dos-pep`, `dos-core` verdict lattice, `dos-authority` external
//! PDP canonicalization, `dos-gateway` policy engine).
//!
//! These are tests of those APIs. They are not a proof, not a second implementation,
//! and not a claim that the MCP gateway enforces the profile. The `gap_` test pins
//! the current gateway behavior: `PolicyEngine` does not call `Pep::execute`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use dos_authority::pdp::canonicalize_external;
use dos_core::canon::{Value, canonicalize};
use dos_core::fingerprint;
use dos_core::sign::{Domain, SigningKey};
use dos_core::store::{
    AuditReceipt, AuditSink, KeyStore, RevocationSource, Spend, SpentStore, StoreError,
};
use dos_core::verdict::{self, Verdict, compose_with, meet};
use dos_exec::{CallRequest, DecisionEngine};
use dos_gateway::PolicyEngine;
use dos_pep::{Code, Executed, Pep, Refusal, Request};

const ISSUED: i64 = 1_000;
const EXPIRES: i64 = 10_000;
const NOW: i64 = 5_000;
const TOKEN: &str = "tok-1";
const ACTION: &str = r#"{"actor":"alice","tool":"send","capability":"tool:send","action_purpose":"support","data_labels":["b","a"],"nonce":"n1","payload":{"amt":5,"to":"x"}}"#;

struct Keys {
    kid: String,
    vk: [u8; 32],
}

impl KeyStore for Keys {
    fn verifying_key(&self, kid: &str, _now: i64) -> Result<Option<[u8; 32]>, StoreError> {
        if kid == self.kid {
            Ok(Some(self.vk))
        } else {
            Ok(None)
        }
    }
}

struct Rev;

impl RevocationSource for Rev {
    fn any_revoked(&self, _ids: &[String], _now: i64) -> Result<bool, StoreError> {
        Ok(false)
    }

    fn min_epoch(&self, _root: &str) -> Result<u64, StoreError> {
        Ok(0)
    }
}

struct Spent {
    fail: AtomicBool,
    seen: std::sync::Mutex<Vec<String>>,
}

impl SpentStore for Spent {
    fn try_spend(&self, id: &str, _expires_at_unix_ms: i64) -> Result<Spend, StoreError> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(StoreError::Unavailable);
        }
        let mut seen = self.seen.lock().expect("spent lock");
        if seen.iter().any(|s| s == id) {
            Ok(Spend::AlreadySpent)
        } else {
            seen.push(id.to_string());
            Ok(Spend::First)
        }
    }
}

struct AuditLog {
    n: AtomicU64,
}

impl AuditSink for AuditLog {
    fn append(&self, _entry: &[u8]) -> Result<AuditReceipt, StoreError> {
        let seq = self.n.fetch_add(1, Ordering::SeqCst);
        Ok(AuditReceipt {
            seq,
            entry_hash: "11".repeat(32),
        })
    }
}

struct World {
    sk: SigningKey,
    keys: Keys,
    rev: Rev,
    spent: Spent,
    audit: AuditLog,
    ran: AtomicUsize,
}

impl World {
    fn new() -> World {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let vk = sk.verifying_key();
        assert!(
            !vk.is_conformance_test_key(),
            "profile checks must not use the conformance test key"
        );
        World {
            keys: Keys {
                kid: sk.kid().to_hex(),
                vk: vk.to_bytes(),
            },
            sk,
            rev: Rev,
            spent: Spent {
                fail: AtomicBool::new(false),
                seen: std::sync::Mutex::new(Vec::new()),
            },
            audit: AuditLog {
                n: AtomicU64::new(0),
            },
            ran: AtomicUsize::new(0),
        }
    }

    fn pep(&self) -> Pep<'_, Keys, Rev, Spent, AuditLog> {
        Pep::new(&self.keys, &self.rev, &self.spent, &self.audit)
    }

    fn kid(&self) -> &str {
        &self.keys.kid
    }

    fn binding_of(action: &str) -> String {
        let value = dos_core::canon::parse_strict(action.as_bytes()).expect("action json");
        fingerprint::view(&value).expect("action view").binding
    }

    /// Decision JSON with keys deliberately not in JCS order. `tail` is extra raw
    /// JSON members, including the leading comma, or empty.
    fn decision_json(&self, binding: &str, verdict: &str, tail: &str) -> String {
        format!(
            r#"{{"reason":"ok","token_expires_at_ms":{EXPIRES},"token_id":"{TOKEN}","capability":"tool:send","issued_at_ms":{ISSUED},"action_binding":"{binding}","action_ref":"n1","verdict":"{verdict}","kid":"{kid}","v":1{tail}}}"#,
            kid = self.kid(),
        )
    }

    fn jcs(raw: &str) -> Vec<u8> {
        canonicalize(raw.as_bytes()).expect("decision canonicalizes")
    }

    fn sign(&self, jcs: &[u8]) -> String {
        self.sk.sign(Domain::Decision, jcs).to_hex()
    }

    fn signed_allow(&self) -> (String, Vec<u8>, String) {
        let binding = Self::binding_of(ACTION);
        let raw = self.decision_json(&binding, "ALLOW", "");
        let jcs = Self::jcs(&raw);
        let sig = self.sign(&jcs);
        (raw, jcs, sig)
    }

    fn execute<'a>(
        &'a self,
        pep: &Pep<'a, Keys, Rev, Spent, AuditLog>,
        decision: &'a [u8],
        signature: &'a str,
        action: &'a str,
        authority: Verdict,
        evaluators: &'a [Verdict],
    ) -> Result<Executed<(), ()>, Refusal> {
        let req = Request {
            decision,
            signature,
            action: action.as_bytes(),
            token_id: TOKEN,
            now_unix_ms: NOW,
            authority,
            evaluators,
        };
        pep.execute(&req, |_permit| {
            self.ran.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
    }
}

fn assert_refused(world: &World, result: Result<Executed<(), ()>, Refusal>, code: Code) {
    let before = world.ran.load(Ordering::SeqCst);
    match result {
        Ok(_) => panic!("expected refusal {}, effect ran", code.as_str()),
        Err(e) => {
            assert_eq!(e.code, code, "wrong refusal");
            assert_eq!(
                world.ran.load(Ordering::SeqCst),
                before,
                "effect ran on {}",
                code.as_str()
            );
        }
    }
}

#[test]
fn forged_signature_and_raw_json_signature_are_refused() {
    let world = World::new();
    let (raw, jcs, sig) = world.signed_allow();
    assert_ne!(
        raw.as_bytes(),
        jcs.as_slice(),
        "fixture must not already be JCS, or this check is vacuous"
    );
    let pep = world.pep();

    let forged = flip_hex(&sig);
    assert_refused(
        &world,
        world.execute(&pep, &jcs, &forged, ACTION, Verdict::Allow, &[]),
        Code::BadSignature,
    );

    let over_raw = world.sign(raw.as_bytes());
    assert_refused(
        &world,
        world.execute(&pep, raw.as_bytes(), &over_raw, ACTION, Verdict::Allow, &[]),
        Code::BadSignature,
    );

    world
        .execute(&pep, raw.as_bytes(), &sig, ACTION, Verdict::Allow, &[])
        .expect("signature over JCS bytes admits the non-canonical JSON body");
    assert_eq!(world.ran.load(Ordering::SeqCst), 1);
}

#[test]
fn mismatched_action_binding_is_refused() {
    let world = World::new();
    let (_raw, jcs, sig) = world.signed_allow();
    let other = ACTION.replace("\"amt\":5", "\"amt\":9");
    assert_ne!(other, ACTION);
    let pep = world.pep();
    assert_refused(
        &world,
        world.execute(&pep, &jcs, &sig, &other, Verdict::Allow, &[]),
        Code::BindingMismatch,
    );
    assert_eq!(world.ran.load(Ordering::SeqCst), 0);
}

#[test]
fn tool_name_disagreeing_with_capability_is_refused() {
    let world = World::new();
    let (_raw, jcs, sig) = world.signed_allow();
    let ambiguous = ACTION.replace(
        "\"capability\":\"tool:send\"",
        "\"capability\":\"tool:delete\"",
    );
    let parsed = dos_core::canon::parse_strict(ambiguous.as_bytes()).unwrap();
    assert_eq!(
        fingerprint::view(&parsed).unwrap_err(),
        fingerprint::FingerprintError::Ambiguous
    );
    let pep = world.pep();
    assert_refused(
        &world,
        world.execute(&pep, &jcs, &sig, &ambiguous, Verdict::Allow, &[]),
        Code::AmbiguousAction,
    );
}

#[test]
fn replay_is_refused_and_a_failed_spend_does_not_run() {
    let world = World::new();
    let (_raw, jcs, sig) = world.signed_allow();
    let pep = world.pep();
    world
        .execute(&pep, &jcs, &sig, ACTION, Verdict::Allow, &[])
        .expect("first spend");
    assert_eq!(world.ran.load(Ordering::SeqCst), 1);
    assert_refused(
        &world,
        world.execute(&pep, &jcs, &sig, ACTION, Verdict::Allow, &[]),
        Code::AlreadySpent,
    );
    assert_eq!(world.ran.load(Ordering::SeqCst), 1);

    let closed = World::new();
    closed.spent.fail.store(true, Ordering::SeqCst);
    let (_raw, jcs, sig) = closed.signed_allow();
    let pep = closed.pep();
    assert_refused(
        &closed,
        closed.execute(&pep, &jcs, &sig, ACTION, Verdict::Allow, &[]),
        Code::SpentStoreUnavailable,
    );
    assert_eq!(closed.ran.load(Ordering::SeqCst), 0);
}

#[test]
fn deny_cannot_be_raised_to_allow() {
    assert_eq!(meet(Verdict::Deny, Verdict::Allow), Verdict::Deny);
    assert_eq!(
        compose_with(
            Verdict::Deny,
            [Verdict::Allow, Verdict::Limit, Verdict::Contain]
        ),
        Verdict::Deny
    );
    assert_eq!(verdict::parse("allow"), Verdict::Deny);
    assert_eq!(verdict::parse("ALLOW "), Verdict::Deny);

    let injected = Value::Object(vec![
        ("verdict".to_string(), Value::String("DENY".to_string())),
        ("elevate".to_string(), Value::String("ALLOW".to_string())),
        ("token_id".to_string(), Value::String("minted".to_string())),
        ("signature".to_string(), Value::String("00".repeat(64))),
    ]);
    let external = canonicalize_external("foreign", &injected);
    assert_eq!(external.verdict, Verdict::Deny);
    assert!(!external.reason.contains("minted"));

    let omitted = Value::Object(vec![(
        "reason".to_string(),
        Value::String("please".to_string()),
    )]);
    assert_eq!(
        canonicalize_external("foreign", &omitted).verdict,
        Verdict::Deny
    );
    assert_eq!(
        canonicalize_external("foreign", &Value::String("ALLOW".to_string())).verdict,
        Verdict::Allow,
        "an exact ALLOW string is a verdict, not a minted token"
    );

    let world = World::new();
    let (_raw, jcs, sig) = world.signed_allow();
    let pep = world.pep();
    let elevators = [Verdict::Allow, Verdict::Limit];
    assert_refused(
        &world,
        world.execute(&pep, &jcs, &sig, ACTION, Verdict::Deny, &elevators),
        Code::VerdictDeny,
    );
    assert_refused(
        &world,
        world.execute(&pep, &jcs, &sig, ACTION, Verdict::Allow, &[Verdict::Deny]),
        Code::VerdictDeny,
    );
    assert_eq!(world.ran.load(Ordering::SeqCst), 0);
}

#[test]
fn limit_obligation_is_not_dropped_when_contain_wins_the_meet() {
    assert_eq!(meet(Verdict::Limit, Verdict::Contain), Verdict::Contain);

    let world = World::new();
    let binding = World::binding_of(ACTION);
    let raw = world.decision_json(
        &binding,
        "LIMIT",
        r#","containment":{"allowed_tools":["send"]}"#,
    );
    let jcs = World::jcs(&raw);
    let sig = world.sign(&jcs);
    let pep = world.pep();
    assert_refused(
        &world,
        world.execute(&pep, &jcs, &sig, ACTION, Verdict::Contain, &[]),
        Code::LimitWithoutPayload,
    );
    assert_eq!(world.ran.load(Ordering::SeqCst), 0);
}

#[test]
fn wrong_version_is_refused() {
    let world = World::new();
    let binding = World::binding_of(ACTION);
    let raw = world.decision_json(&binding, "ALLOW", "");
    let raw = raw.replace("\"v\":1", "\"v\":2");
    let jcs = World::jcs(&raw);
    let sig = world.sign(&jcs);
    let pep = world.pep();
    assert_refused(
        &world,
        world.execute(&pep, &jcs, &sig, ACTION, Verdict::Allow, &[]),
        Code::BadVersion,
    );
}

/// Current product path: the MCP gateway's policy engine can allow the same call
/// twice. It does not verify a signed binding, spend a token, or call `Pep::execute`.
#[test]
fn gap_mcp_policy_engine_allows_the_same_call_twice() {
    let engine = PolicyEngine::from_policy_text("profile = \"open\"", "origin", "client");
    let req = CallRequest {
        server: "srv".to_string(),
        tool: "write_file".to_string(),
        arguments: serde_json::Map::new(),
        hints: Vec::new(),
    };
    for _ in 0..2 {
        match engine.decide(&req, None) {
            Ok(dos_exec::Verdict::Allow { .. }) => {}
            Ok(other) => {
                panic!("PolicyEngine allowed a repeat only if this is Allow, got {other:?}")
            }
            Err(e) => panic!("PolicyEngine decide failed: {e}"),
        }
    }
}

fn flip_hex(sig: &str) -> String {
    let mut chars: Vec<char> = sig.chars().collect();
    let last = chars.last_mut().expect("signature");
    *last = if *last == '0' { '1' } else { '0' };
    chars.into_iter().collect()
}
