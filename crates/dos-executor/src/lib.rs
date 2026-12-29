//! `dos-executor`: the effect side of the keyd split (decision D-05).
//!
//! It owns the upstream MCP server (its pipes and its credentials) and runs a call only for a
//! one-shot permit from dos-keyd, through `dos_pep::Pep::execute`:
//!
//! - the decision signature is checked under keyd's pinned public key (the executor holds no
//!   signing key and trusts no other);
//! - the action must match the decision's binding, the decision must be unexpired, and the
//!   context digest must match the permit's hints;
//! - the token is spent once at keyd (`SPEND` frame, keyd's durable store and clock);
//! - intent and outcome go to the executor's own signed audit log;
//! - the effect sends exactly the signed payload to the upstream.
//!
//! It accepts only EXECUTE frames; everything else is refused. On a unix socket it accepts
//! them only from the relay's uid (`SO_PEERCRED`, E-KEYD-1, D-44).
#![forbid(unsafe_code)]

pub mod keys;
pub mod upstream;

use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dos_audit::FileSink;
use dos_core::canon::{Value as Canon, parse_strict, to_jcs};
use dos_core::store::{
    AuditReceipt, AuditSink, KeyStore, RevocationSource, Spend, SpendAt, SpentStore, StoreError,
};
use dos_core::verdict::Verdict;
use dos_keyd_proto::net::{Client, Peer, bad_request, encode};
use dos_keyd_proto::permit::{Permit, token_bytes};
use dos_keyd_proto::{Request, Response, Status, decode_request, refusal};
use dos_pep::{Class, Pep, Request as PepRequest};
use serde_json::{Map, Value};

use upstream::Upstream;

/// Trusts exactly keyd's decision key, pinned at start.
struct PinnedKey {
    kid: String,
    key: [u8; 32],
}

impl KeyStore for PinnedKey {
    fn verifying_key(&self, kid: &str, _now: i64) -> Result<Option<[u8; 32]>, StoreError> {
        Ok((kid == self.kid).then_some(self.key))
    }
}

/// No revocation backend yet (plan PR 2); the PEP still asks on every call.
struct NoRevocations;

impl RevocationSource for NoRevocations {
    fn any_revoked(&self, _ids: &[String], _now: i64) -> Result<bool, StoreError> {
        Ok(false)
    }
    fn min_epoch(&self, _root_kid: &str) -> Result<u64, StoreError> {
        Ok(0)
    }
}

/// The spent store is keyd's: every spend is one SPEND round trip, answered from keyd's
/// durable store at keyd's clock. Any failure is `Unavailable` (the PEP refuses).
pub struct KeydSpent(pub Client);

impl KeydSpent {
    fn ask(&self, token_id: &str, expires_at_unix_ms: i64) -> Result<SpendAt, StoreError> {
        let token = token_bytes(token_id).ok_or(StoreError::InvalidInput)?;
        let expires_at_ms =
            u64::try_from(expires_at_unix_ms).map_err(|_| StoreError::InvalidInput)?;
        let resp = self
            .0
            .call(&Request::Spend {
                token,
                expires_at_ms,
            })
            .map_err(|_| StoreError::Unavailable)?;
        let Response::Ok(body) = resp else {
            return Err(StoreError::Unavailable);
        };
        let v: Value = serde_json::from_slice(&body).map_err(|_| StoreError::Unavailable)?;
        let high_water = v
            .get("high_water")
            .and_then(Value::as_i64)
            .filter(|h| *h >= 0)
            .ok_or(StoreError::Unavailable)?;
        let spend = match v.get("spend").and_then(Value::as_str) {
            Some("first") => Spend::First,
            Some("already_spent") => Spend::AlreadySpent,
            _ => return Err(StoreError::Unavailable),
        };
        Ok(SpendAt { spend, high_water })
    }
}

impl SpentStore for KeydSpent {
    fn try_spend(&self, token_id: &str, expires_at_unix_ms: i64) -> Result<Spend, StoreError> {
        self.ask(token_id, expires_at_unix_ms).map(|a| a.spend)
    }

    /// keyd's mark comes back with the spend; the PEP refuses when it is at or after the
    /// expiry, whatever the outcome.
    fn try_spend_at(
        &self,
        token_id: &str,
        expires_at_unix_ms: i64,
        _now_unix_ms: i64,
    ) -> Result<SpendAt, StoreError> {
        self.ask(token_id, expires_at_unix_ms)
    }
}

/// The signed log as the PEP's sink: `kid` (reserved by `FileSink`) is written as
/// `decision_kid`, as `dos_gateway::trusted::PepSink` does.
struct PepSink(FileSink);

impl AuditSink for PepSink {
    fn append(&self, entry_jcs: &[u8]) -> Result<AuditReceipt, StoreError> {
        let Canon::Object(fields) =
            parse_strict(entry_jcs).map_err(|_| StoreError::InvalidInput)?
        else {
            return Err(StoreError::InvalidInput);
        };
        if fields.iter().any(|(k, _)| k == "decision_kid") {
            return Err(StoreError::InvalidInput);
        }
        let renamed = fields
            .into_iter()
            .map(|(k, v)| (if k == "kid" { "decision_kid".into() } else { k }, v))
            .collect();
        let bytes = to_jcs(&Canon::Object(renamed)).map_err(|_| StoreError::InvalidInput)?;
        self.0.append(&bytes)
    }
}

pub struct Config {
    /// The relay's uid: the only peer whose EXECUTE frames are run. `None` only for the
    /// development TCP transport.
    pub relay_uid: Option<u32>,
    /// The executor's home: `audit.key`, `audit.jsonl`.
    pub home: PathBuf,
    /// The server name; a permit for another server is refused.
    pub server: String,
    /// keyd's decision verifying key (32 bytes), pinned.
    pub keyd_pub: [u8; 32],
    /// How to reach keyd for SPEND.
    pub keyd: Client,
    pub upstream: Vec<String>,
    pub upstream_timeout: Duration,
    /// Environment variables passed to the upstream (D-06); everything else is cleared.
    pub pass_env: Vec<String>,
}

pub struct Executor {
    keys: PinnedKey,
    spent: KeydSpent,
    audit: PepSink,
    upstream: Upstream,
    server: String,
    relay_uid: Option<u32>,
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(-1, |d| i64::try_from(d.as_millis()).unwrap_or(-1))
}

fn json_to_jcs(v: &Value) -> Result<Vec<u8>, String> {
    let raw = serde_json::to_vec(v).map_err(|e| e.to_string())?;
    let c = parse_strict(&raw).map_err(|e| format!("not exact I-JSON ({e})"))?;
    to_jcs(&c).map_err(|e| e.to_string())
}

fn canon_to_map(v: &Canon) -> Result<Map<String, Value>, String> {
    let b = to_jcs(v).map_err(|e| e.to_string())?;
    serde_json::from_slice(&b).map_err(|e| e.to_string())
}

impl Executor {
    pub fn open(c: Config) -> Result<Executor, String> {
        let audit_seed = keys::ensure_seed(&c.home, "audit.key")?;
        let audit_path = c.home.join("audit.jsonl");
        let sink = FileSink::open(&audit_path, &audit_seed)
            .map_err(|e| format!("cannot open {}: {}", audit_path.display(), e.code()))?;
        let vk = dos_core::sign::VerifyingKey::from_bytes(&c.keyd_pub)
            .map_err(|_| "the keyd public key is not a valid Ed25519 key")?;
        let upstream = Upstream::start(&c.upstream, c.upstream_timeout, &c.pass_env)?;
        Ok(Executor {
            keys: PinnedKey {
                kid: vk.kid().to_hex(),
                key: c.keyd_pub,
            },
            spent: KeydSpent(c.keyd),
            audit: PepSink(sink),
            upstream,
            server: c.server,
            relay_uid: c.relay_uid,
        })
    }

    /// One request frame in, one response frame out.
    pub fn handle_frame(&self, peer: Peer, frame: &[u8]) -> Vec<u8> {
        encode(&match decode_request(frame) {
            Ok(Request::Execute { .. })
                if self.relay_uid.is_some_and(|want| peer.uid != Some(want)) =>
            {
                refusal(
                    Status::Denied,
                    "peer_not_allowed",
                    "this peer may not send this frame",
                )
            }
            Ok(Request::Execute { permit_jcs }) => self.execute(&permit_jcs),
            Ok(_) => refusal(
                Status::Denied,
                "wrong_endpoint",
                "the executor accepts only EXECUTE",
            ),
            Err(e) => bad_request(e),
        })
    }

    fn execute(&self, permit_jcs: &[u8]) -> Response {
        let permit = match Permit::parse(permit_jcs) {
            Ok(p) => p,
            Err(e) => return refusal(Status::Denied, "bad_permit", &e),
        };
        let pep = Pep::new(&self.keys, &NoRevocations, &self.spent, &self.audit);
        // The signed verdict is met with these; ALLOW and no evaluators leave it unchanged,
        // so nothing here can raise what keyd signed.
        let req = PepRequest {
            decision: &permit.decision,
            signature: &permit.signature,
            action: &permit.action,
            token_id: &permit.token_id,
            now_unix_ms: now_ms(),
            authority: Verdict::Allow,
            evaluators: &[],
        };
        let prefix = format!("{}/", self.server);
        let ran = pep.execute_in_context(&req, &permit.hints, |p| {
            let tool = p
                .tool()
                .strip_prefix(&prefix)
                .ok_or_else(|| format!("the permit is for another server ({})", p.tool()))?;
            let args = canon_to_map(p.payload())?;
            let result = self.upstream.call_tool(tool, &args)?;
            json_to_jcs(&result)
        });
        match ran {
            Ok(done) => match done.result {
                Ok(b) if dos_keyd_proto::result_is_jcs_object(&b) => Response::Ok(b),
                Ok(_) => refusal(
                    Status::Indeterminate,
                    "effect_failed",
                    "result is not an object",
                ),
                Err(e) => refusal(Status::Indeterminate, "effect_failed", &e),
            },
            Err(r) => {
                let st = match r.class() {
                    Class::Denied => Status::Denied,
                    Class::Deferred => Status::Deferred,
                    Class::Indeterminate => Status::Indeterminate,
                };
                let code = r.code.as_str();
                let msg = format!("the enforcement point refused the call ({code})");
                refusal(st, code, &msg)
            }
        }
    }
}
