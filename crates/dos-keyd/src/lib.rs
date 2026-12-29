//! `dos-keyd`: the deciding process of the keyd split (`design/keyd-split.md`, decision D-05).
//!
//! It decides, signs and spends; it never runs an effect. It is the only holder of the
//! decision signing key (inside `dos_kernel::Minter`), its audit key and the spent store. It
//! accepts only `dos_keyd_proto` frames:
//!
//! - LIST_TOOLS: the owner's pinned tool manifest.
//! - TOOL_CALL: asks its own policy (`dos-decision`) about the exact arguments, with hints
//!   from the manifest (never from the caller), signs only an ALLOW, and answers with a
//!   one-shot permit (`dos_keyd_proto::permit`).
//! - SPEND (from the executor's PEP): spends a token id once in keyd's durable store, at
//!   keyd's clock.
//! - EXECUTE is refused: effects run in `dos-executor`, which holds the upstream credentials.
//!
//! Peers (E-KEYD-1, D-44): on a unix socket keyd knows each peer's uid from the kernel. With
//! [`PeerUids`] configured, LIST_TOOLS and TOOL_CALL are answered only for the relay's uid and
//! SPEND only for the executor's uid; any other peer, or a peer whose uid is unknown, is
//! refused (`peer_not_allowed`) before the frame is acted on.
#![forbid(unsafe_code)]

pub mod keys;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use dos_audit::FileSink;
use dos_core::canon::{Value as Canon, parse_strict, to_jcs};
use dos_core::sign::SigningKey;
use dos_core::store::{AuditSink, Spend, SpentStore, StoreError};
use dos_core::verdict::Verdict;
use dos_decision::{Call, Decision, FixedEnv, Flavor, GatewayPolicy, Value as Py, evaluate};
use dos_kernel::{Decided, Kernel, Minter, PolicySource, Proposal, Target};
use dos_keyd_proto::net::{Peer, bad_request, encode};
use dos_keyd_proto::permit::{Permit, token_hex};
use dos_keyd_proto::{Request, Response, Status, decode_request, refusal};
use dos_store::SqliteSpentStore;
use serde_json::Value;

// ------------------------------------------------------------------ policy

/// The gateway policy, enforced. Observe mode is not honoured here (a DENY or an ASK is
/// never lifted), and there are no approvals yet: an ASK is DEFER, which never mints.
pub struct KeydPolicy {
    policy: Result<GatewayPolicy, String>,
    client: String,
    env: FixedEnv,
}

impl KeydPolicy {
    pub fn new(policy: Result<GatewayPolicy, String>, client: &str) -> KeydPolicy {
        let flavor = if cfg!(windows) {
            Flavor::Nt
        } else {
            Flavor::Posix
        };
        KeydPolicy {
            policy,
            client: client.to_owned(),
            // D-06: the policy engine does not read keyd's environment; path rules that
            // expand variables see none.
            env: FixedEnv {
                flavor,
                vars: Vec::new(),
            },
        }
    }
}

fn to_py(v: &Canon) -> Py {
    match v {
        Canon::Null => Py::Null,
        Canon::Bool(b) => Py::Bool(*b),
        Canon::Number(n) => {
            let f = n.get();
            if f.fract() == 0.0 && f.abs() <= 9_007_199_254_740_991.0 {
                Py::Int(f as i128)
            } else {
                Py::Float(f)
            }
        }
        Canon::String(s) => Py::Str(s.clone()),
        Canon::Array(a) => Py::Array(a.iter().map(to_py).collect()),
        Canon::Object(m) => Py::Object(m.iter().map(|(k, x)| (k.clone(), to_py(x))).collect()),
    }
}

impl PolicySource for KeydPolicy {
    fn decide(
        &self,
        p: &Proposal<'_>,
        hints: &[String],
        approval: Option<&str>,
    ) -> Result<Verdict, String> {
        if approval.is_some() {
            return Ok(Verdict::Deny);
        }
        let policy = self.policy.as_ref().map_err(Clone::clone)?;
        let Target::Tool { server, tool } = p.target else {
            return Ok(Verdict::Deny);
        };
        let args = to_py(&p.payload);
        let call = Call {
            client: &self.client,
            server,
            tool,
            model: None,
            args: Some(&args),
            hints,
        };
        Ok(match evaluate(policy, &call, &[], &self.env).decision {
            Decision::Allow => Verdict::Allow,
            Decision::Ask => Verdict::Defer,
            Decision::Deny => Verdict::Deny,
        })
    }
}

// ------------------------------------------------------------------ keyd

/// Which uid may send what (from keyd's command line or unit, never from a peer).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerUids {
    /// The relay's uid: LIST_TOOLS and TOOL_CALL.
    pub relay: u32,
    /// The executor's uid: SPEND.
    pub executor: u32,
}

pub struct Config {
    /// `Some` on the production unix socket: every frame is checked against the peer's uid.
    /// `None` only for the development TCP transport (no peer check is possible there).
    pub peers: Option<PeerUids>,
    /// keyd's own home: `kernel.key`, `kernel.pub`, `audit.key`, `spent.sqlite`, `audit.jsonl`.
    pub home: PathBuf,
    /// The policy text (TOML) and its origin for error messages.
    pub policy_text: String,
    pub policy_origin: String,
    /// The client name the policy's `client` globs match; the actor is `agent:<client>`.
    pub client: String,
    /// The server name (slug) the policy's `server` globs match.
    pub server: String,
    /// The owner's tool manifest: a `tools/list` result (`{"tools":[...]}`). Only these tools
    /// can get a permit; their annotations are the hints the policy sees.
    pub tools: Value,
    /// The owner-pinned reversible allow-list (D-34, D-44). Every other tool is irreversible
    /// and needs a dos-cell owner consent (`design/keyd-split.md` 7), which this version does
    /// not verify yet, so it is always refused. A tool the manifest marks `destructiveHint` is
    /// irreversible even if listed here.
    pub reversible: BTreeSet<String>,
}

pub struct Keyd {
    minter: Minter<KeydPolicy>,
    verifying_key: [u8; 32],
    spent: SqliteSpentStore,
    audit: FileSink,
    tools: Value,
    hints: BTreeMap<String, Vec<String>>,
    /// Tools whose raw manifest annotation says `destructiveHint: true` (HUNT-KEYD-2: the
    /// derived hints drop `hint:destructive` when `readOnlyHint` is also true).
    destructive: BTreeSet<String>,
    server: String,
    actor: String,
    reversible: BTreeSet<String>,
    peers: Option<PeerUids>,
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(-1, |d| i64::try_from(d.as_millis()).unwrap_or(-1))
}

fn random16() -> Result<[u8; 16], String> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).map_err(|e| format!("no randomness: {e}"))?;
    Ok(b)
}

fn json_to_jcs(v: &Value) -> Result<Vec<u8>, String> {
    let raw = serde_json::to_vec(v).map_err(|e| e.to_string())?;
    let c = parse_strict(&raw).map_err(|e| format!("not exact I-JSON ({e})"))?;
    to_jcs(&c).map_err(|e| e.to_string())
}

/// Oracle `tool_hints` (as `dos_exec::tool_hints`, which keyd does not link).
pub fn tool_hints(tool: &Value) -> Vec<String> {
    let Some(ann) = tool.get("annotations").and_then(Value::as_object) else {
        return Vec::new();
    };
    let yes = |k: &str| ann.get(k) == Some(&Value::Bool(true));
    let mut out = Vec::new();
    if yes("readOnlyHint") {
        out.push("hint:readonly".to_owned());
    }
    if yes("destructiveHint") && !yes("readOnlyHint") {
        out.push("hint:destructive".to_owned());
    }
    if yes("openWorldHint") {
        out.push("hint:openworld".to_owned());
    }
    out
}

/// Tools whose manifest annotation has `destructiveHint: true`, whatever else it says. The
/// irreversible check reads this, not the derived hints (HUNT-KEYD-2).
pub fn manifest_destructive(tools: &Value) -> BTreeSet<String> {
    tools
        .get("tools")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|t| {
            t.get("annotations")
                .and_then(|a| a.get("destructiveHint"))
                .is_some_and(|d| d == &Value::Bool(true))
        })
        .filter_map(|t| t.get("name").and_then(Value::as_str).map(str::to_owned))
        .collect()
}

/// Tool name to hints, from a manifest `{"tools":[{"name":..,"annotations":..},..]}`.
pub fn manifest_hints(tools: &Value) -> Result<BTreeMap<String, Vec<String>>, String> {
    let list = tools
        .get("tools")
        .and_then(Value::as_array)
        .ok_or("the tool manifest has no tools array")?;
    let mut out = BTreeMap::new();
    for t in list {
        let name = t
            .get("name")
            .and_then(Value::as_str)
            .ok_or("a manifest tool has no name")?;
        if out.insert(name.to_owned(), tool_hints(t)).is_some() {
            return Err(format!("tool {name} is listed twice in the manifest"));
        }
    }
    Ok(out)
}

impl Keyd {
    pub fn open(c: Config) -> Result<Keyd, String> {
        let seed = keys::ensure_seed(&c.home, "kernel.key")?;
        let audit_seed = keys::ensure_seed(&c.home, "audit.key")?;
        let spent_path = c.home.join("spent.sqlite");
        let spent = SqliteSpentStore::open(&spent_path)
            .map_err(|e| format!("cannot open {}: {}", spent_path.display(), e.code()))?;
        let audit_path = c.home.join("audit.jsonl");
        let audit = FileSink::open(&audit_path, &audit_seed)
            .map_err(|e| format!("cannot open {}: {}", audit_path.display(), e.code()))?;
        let policy = dos_decision::parse_policy(&c.policy_text, &c.policy_origin)
            .map_err(|e| format!("policy error (fail-closed): {e}"));
        if let Err(e) = &policy {
            eprintln!("dos-keyd: {e}; every call is denied");
        }
        let hints = manifest_hints(&c.tools)?;
        let destructive = manifest_destructive(&c.tools);
        let minter = Minter::new(
            Kernel::new(SigningKey::from_bytes(&seed)),
            KeydPolicy::new(policy, &c.client),
        );
        let verifying_key = minter.verifying_key().to_bytes();
        // The public key, for the executor to pin (not a secret).
        let pub_path = c.home.join("kernel.pub");
        std::fs::write(&pub_path, dos_core::sign::hex_encode(&verifying_key))
            .map_err(|e| format!("cannot write {}: {e}", pub_path.display()))?;
        Ok(Keyd {
            minter,
            verifying_key,
            spent,
            audit,
            tools: c.tools,
            hints,
            destructive,
            server: c.server,
            actor: format!("agent:{}", c.client),
            reversible: c.reversible,
            peers: c.peers,
        })
    }

    pub fn kid_hex(&self) -> String {
        self.minter.kid_hex()
    }

    /// The decision verifying key as hex, for the executor to pin.
    pub fn verifying_key_hex(&self) -> String {
        dos_core::sign::hex_encode(&self.verifying_key)
    }

    /// Appends one entry to keyd's signed log. `Err` if it was not written.
    fn audit_entry(
        &self,
        kind: &str,
        code: &str,
        tool: &str,
        token: Option<&str>,
    ) -> Result<(), StoreError> {
        let mut f = vec![
            ("kind".to_owned(), Canon::String(kind.into())),
            ("code".to_owned(), Canon::String(code.into())),
            ("stage".to_owned(), Canon::String("keyd".into())),
            (
                "capability".to_owned(),
                Canon::String(format!("tool:{}/{tool}", self.server)),
            ),
        ];
        if let Some(t) = token {
            f.push(("token_id".to_owned(), Canon::String(t.into())));
        }
        let written = to_jcs(&Canon::Object(f))
            .map_err(|_| StoreError::InvalidInput)
            .and_then(|b| self.audit.append(&b));
        if let Err(e) = &written {
            eprintln!("dos-keyd: audit write failed: {}", e.code());
        }
        written.map(|_| ())
    }

    fn refuse(&self, status: Status, code: &str, tool: &str, msg: &str) -> Response {
        // The call is refused either way; a failed entry is reported on stderr.
        let _ = self.audit_entry("refused", code, tool, None);
        refusal(status, code, msg)
    }

    /// One request frame from `peer` in, one response frame out.
    pub fn handle_frame(&self, peer: Peer, frame: &[u8]) -> Vec<u8> {
        encode(&match decode_request(frame) {
            Ok(r) => match self.peer_refusal(peer, &r) {
                Some(refused) => refused,
                None => self.handle(r),
            },
            Err(e) => bad_request(e),
        })
    }

    /// `Some(refusal)` if `peer` may not send `r`. Without configured uids (development TCP)
    /// every peer may send every kind.
    pub fn peer_refusal(&self, peer: Peer, r: &Request) -> Option<Response> {
        let rule = self.peers?;
        let wanted = match r {
            Request::ListTools | Request::ToolCall { .. } => rule.relay,
            Request::Spend { .. } => rule.executor,
            // Refused anyway (wrong_endpoint); no peer check needed to say so.
            Request::Execute { .. } => return None,
        };
        if peer.uid == Some(wanted) {
            return None;
        }
        let who = peer
            .uid
            .map_or_else(|| "unknown".to_owned(), |u| u.to_string());
        eprintln!("dos-keyd: refused a frame from uid {who}");
        Some(refusal(
            Status::Denied,
            "peer_not_allowed",
            "this peer may not send this frame",
        ))
    }

    pub fn handle(&self, r: Request) -> Response {
        match r {
            Request::ListTools => match json_to_jcs(&self.tools) {
                Ok(b) => Response::Ok(b),
                Err(e) => refusal(Status::Indeterminate, "manifest", &e),
            },
            Request::ToolCall {
                tool,
                args_jcs,
                consent,
            } => self.tool_call(&tool, &args_jcs, consent.is_some()),
            Request::Spend {
                token,
                expires_at_ms,
            } => self.spend(&token, expires_at_ms),
            Request::Execute { .. } => refusal(
                Status::Denied,
                "wrong_endpoint",
                "keyd runs no effects; send permits to the executor",
            ),
        }
    }

    fn spend(&self, token: &[u8; 16], expires_at_ms: u64) -> Response {
        let Ok(expires) = i64::try_from(expires_at_ms) else {
            return refusal(Status::Denied, "bad_time", "expiry out of range");
        };
        let id = token_hex(token);
        match self.spent.try_spend_at(&id, expires, now_ms()) {
            Ok(at) => {
                let spend = match at.spend {
                    Spend::First => "first",
                    Spend::AlreadySpent => "already_spent",
                };
                let Ok(mark) = dos_core::canon::Number::new(at.high_water as f64) else {
                    return refusal(Status::Indeterminate, "internal", "");
                };
                let body = Canon::Object(vec![
                    ("high_water".into(), Canon::Number(mark)),
                    ("spend".into(), Canon::String(spend.into())),
                ]);
                match to_jcs(&body) {
                    Ok(b) => Response::Ok(b),
                    Err(_) => refusal(Status::Indeterminate, "internal", ""),
                }
            }
            Err(StoreError::InvalidInput) => {
                refusal(Status::Denied, "bad_token", "the token id is not valid")
            }
            Err(StoreError::Unavailable) => refusal(
                Status::Indeterminate,
                "spent_store_unavailable",
                "the spent store did not answer",
            ),
        }
    }

    fn tool_call(&self, tool: &str, args_jcs: &[u8], has_consent: bool) -> Response {
        // Allowlist: only tools in the owner's manifest.
        let Some(hints) = self.hints.get(tool) else {
            return self.refuse(Status::Denied, "unknown_tool", tool, "no such tool");
        };
        if !self.reversible.contains(tool)
            || self.destructive.contains(tool)
            || hints.iter().any(|h| h == "hint:destructive")
        {
            // Irreversible unless the owner pinned it reversible (D-44). design 7: needs a
            // dos-cell owner consent; not verified in this version, so refused.
            let code = if has_consent {
                "cell_consent_unverified"
            } else {
                "cell_consent_required"
            };
            return self.refuse(
                Status::Deferred,
                code,
                tool,
                "an irreversible effect needs every owner's dos-cell consent",
            );
        }
        let payload = match parse_strict(args_jcs) {
            Ok(v @ Canon::Object(_)) => v,
            _ => return self.refuse(Status::Denied, "malformed_action", tool, "bad arguments"),
        };
        let (Ok(nonce), Ok(token)) = (random16(), random16()) else {
            return self.refuse(
                Status::Indeterminate,
                "no_randomness",
                tool,
                "no randomness",
            );
        };
        let proposal = Proposal {
            target: Target::Tool {
                server: &self.server,
                tool,
            },
            actor: &self.actor,
            purpose: "",
            labels: &[],
            payload,
        };
        let m = match self
            .minter
            .mint(&proposal, hints, None, &[], &nonce, &token, now_ms())
        {
            Ok(m) => m,
            Err(e) => return self.refuse(Status::Denied, e.code(), tool, "no decision"),
        };
        let d = match m.decided {
            Decided::Refused(v) => {
                let (st, code) = if v == Verdict::Defer {
                    (Status::Deferred, "verdict_defer")
                } else {
                    (Status::Denied, "not_permitting")
                };
                let msg = format!("the composed verdict is {}", v.as_str());
                return self.refuse(st, code, tool, &msg);
            }
            Decided::Minted(d) => d,
        };
        let permit = Permit {
            action: m.action.jcs().to_vec(),
            decision: d.decision,
            hints: hints.clone(),
            signature: d.signature,
            token_id: d.token_id,
        };
        match permit.to_jcs() {
            // HUNT-KEYD-1: no permit leaves keyd unless its entry is in the signed log.
            Ok(b) => match self.audit_entry("permit", "minted", tool, Some(&permit.token_id)) {
                Ok(()) => Response::Ok(b),
                Err(_) => refusal(
                    Status::Indeterminate,
                    "audit_unavailable",
                    "the permit could not be logged; none was issued",
                ),
            },
            Err(e) => self.refuse(Status::Indeterminate, "permit_encoding", tool, &e),
        }
    }
}

/// keyd's home layout, for deployment tooling and tests.
pub fn key_path(home: &Path) -> PathBuf {
    home.join("kernel.key")
}
