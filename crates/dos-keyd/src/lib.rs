//! `dos-keyd`: the trusted process of the keyd split (`design/keyd-split.md`).
//!
//! It is the only holder of the decision signing key (inside `dos_kernel::Minter`), the
//! audit key (inside `dos_audit::FileSink`) and the upstream MCP server's pipes and
//! credentials (`upstream::Upstream`). It accepts only `dos_keyd_proto` frames. For a
//! TOOL_CALL it asks its own policy (`dos-decision`) about the exact arguments, signs only an
//! ALLOW, and runs the call through `dos_pep::Pep::execute`, whose effect is the only code
//! that writes to the upstream. Nothing the gateway sends is a verdict, a hint or a reason.
#![forbid(unsafe_code)]

pub mod keys;
pub mod upstream;

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dos_audit::FileSink;
use dos_core::canon::{Value as Canon, parse_strict, to_jcs};
use dos_core::sign::SigningKey;
use dos_core::store::{AuditReceipt, AuditSink, KeyStore, RevocationSource, StoreError};
use dos_core::verdict::Verdict;
use dos_decision::{Call, Decision, FixedEnv, Flavor, GatewayPolicy, Value as Py, evaluate};
use dos_kernel::{Decided, Kernel, Minter, PolicySource, Proposal, Target};
use dos_keyd_proto::{
    DecodeError, ReadError, Request, Response, Status, decode_request, encode_response,
    read_request_frame, refusal,
};
use dos_pep::{Class, Pep, Request as PepRequest};
use dos_store::SqliteSpentStore;
use serde_json::{Map, Value};

use upstream::Upstream;

/// Most connections served at once; more wait in the listen backlog.
pub const MAX_CONNECTIONS: usize = 16;
/// A connection that sends nothing for this long is closed.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(60);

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
            env: FixedEnv {
                flavor,
                vars: std::env::vars().collect(),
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

// ------------------------------------------------------------------ stores

struct KernelKeys {
    kid: String,
    key: [u8; 32],
}

impl KeyStore for KernelKeys {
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

// ------------------------------------------------------------------ keyd

pub struct Config {
    /// keyd's own home: `kernel.key`, `audit.key`, `spent.sqlite`, `audit.jsonl`.
    pub home: PathBuf,
    /// The policy text (TOML) and its origin for error messages.
    pub policy_text: String,
    pub policy_origin: String,
    /// The client name the policy's `client` globs match; the actor is `agent:<client>`.
    pub client: String,
    /// The server name (slug) the policy's `server` globs match.
    pub server: String,
    /// Tools whose effect cannot be undone. They need a dos-cell owner consent
    /// (`design/keyd-split.md` 7), which this version does not verify yet, so they are
    /// always refused. Tools the upstream marks `destructiveHint` are treated the same.
    pub irreversible: BTreeSet<String>,
    pub upstream: Vec<String>,
    pub upstream_timeout: Duration,
}

pub struct Keyd {
    minter: Minter<KeydPolicy>,
    keys: KernelKeys,
    spent: SqliteSpentStore,
    audit: PepSink,
    upstream: Upstream,
    server: String,
    actor: String,
    irreversible: BTreeSet<String>,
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

fn canon_to_map(v: &Canon) -> Result<Map<String, Value>, String> {
    let b = to_jcs(v).map_err(|e| e.to_string())?;
    serde_json::from_slice(&b).map_err(|e| e.to_string())
}

impl Keyd {
    pub fn open(c: Config) -> Result<Keyd, String> {
        let seed = keys::ensure_seed(&c.home, "kernel.key")?;
        let audit_seed = keys::ensure_seed(&c.home, "audit.key")?;
        let spent_path = c.home.join("spent.sqlite");
        let spent = SqliteSpentStore::open(&spent_path)
            .map_err(|e| format!("cannot open {}: {}", spent_path.display(), e.code()))?;
        let audit_path = c.home.join("audit.jsonl");
        let sink = FileSink::open(&audit_path, &audit_seed)
            .map_err(|e| format!("cannot open {}: {}", audit_path.display(), e.code()))?;
        let policy = dos_decision::parse_policy(&c.policy_text, &c.policy_origin)
            .map_err(|e| format!("policy error (fail-closed): {e}"));
        if let Err(e) = &policy {
            eprintln!("dos-keyd: {e}; every call is denied");
        }
        let minter = Minter::new(
            Kernel::new(SigningKey::from_bytes(&seed)),
            KeydPolicy::new(policy, &c.client),
        );
        let keys = KernelKeys {
            kid: minter.kid_hex(),
            key: minter.verifying_key().to_bytes(),
        };
        let upstream = Upstream::start(&c.upstream, c.upstream_timeout)?;
        Ok(Keyd {
            minter,
            keys,
            spent,
            audit: PepSink(sink),
            upstream,
            server: c.server,
            actor: format!("agent:{}", c.client),
            irreversible: c.irreversible,
        })
    }

    /// The decision verifying key, for the owner to pin (not a secret).
    pub fn kid_hex(&self) -> String {
        self.minter.kid_hex()
    }

    fn audit_refused(&self, code: &str, tool: &str) {
        let entry = Canon::Object(vec![
            ("kind".into(), Canon::String("refused".into())),
            ("code".into(), Canon::String(code.into())),
            ("stage".into(), Canon::String("keyd".into())),
            (
                "capability".into(),
                Canon::String(format!("tool:{}/{tool}", self.server)),
            ),
        ]);
        let written = to_jcs(&entry)
            .map_err(|_| StoreError::InvalidInput)
            .and_then(|b| self.audit.append(&b));
        if let Err(e) = written {
            eprintln!("dos-keyd: audit write failed for a refusal: {}", e.code());
        }
    }

    fn refuse(&self, status: Status, code: &str, tool: &str, msg: &str) -> Response {
        self.audit_refused(code, tool);
        refusal(status, code, msg)
    }

    /// One frame in, one response frame out. Never panics on any input (a panic below this
    /// point would be a bug; it is caught and answered INDETERMINATE).
    pub fn handle_frame(&self, frame: &[u8]) -> Vec<u8> {
        let resp =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                match decode_request(frame) {
                    Ok(r) => self.handle(r),
                    Err(e) => bad_request(e),
                }
            }))
            .unwrap_or_else(|_| refusal(Status::Indeterminate, "internal", "keyd internal error"));
        encode(&resp)
    }

    pub fn handle(&self, r: Request) -> Response {
        match r {
            Request::ListTools => {
                match json_to_jcs(&serde_json::json!({"tools": self.upstream.tools})) {
                    Ok(b) => Response::Ok(b),
                    Err(e) => refusal(Status::Indeterminate, "upstream_tools", &e),
                }
            }
            Request::ToolCall {
                tool,
                args_jcs,
                consent,
            } => self.tool_call(&tool, &args_jcs, consent.is_some()),
        }
    }

    fn tool_call(&self, tool: &str, args_jcs: &[u8], has_consent: bool) -> Response {
        // Allowlist: only tools the upstream itself listed at start.
        let Some(hints) = self.upstream.hints.get(tool) else {
            return self.refuse(
                Status::Denied,
                "unknown_tool",
                tool,
                "no such tool upstream",
            );
        };
        if self.irreversible.contains(tool) || hints.iter().any(|h| h == "hint:destructive") {
            // design 7: needs a dos-cell owner consent; not verified in this version.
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
        let (nonce, token) = match (random16(), random16()) {
            (Ok(n), Ok(t)) => (n, t),
            _ => {
                return self.refuse(
                    Status::Indeterminate,
                    "no_randomness",
                    tool,
                    "no randomness",
                );
            }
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
                return self.refuse(
                    st,
                    code,
                    tool,
                    &format!("the composed verdict is {}", v.as_str()),
                );
            }
            Decided::Minted(d) => d,
        };
        let pep = Pep::new(&self.keys, &NoRevocations, &self.spent, &self.audit);
        let req = PepRequest {
            decision: &d.decision,
            signature: &d.signature,
            action: m.action.jcs(),
            token_id: &d.token_id,
            now_unix_ms: now_ms(),
            authority: m.authority,
            evaluators: &m.evaluators,
        };
        let ran = pep.execute_in_context(&req, hints, |permit| {
            let args = canon_to_map(permit.payload())?;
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
                refusal(
                    st,
                    code,
                    &format!("the enforcement point refused the call ({code})"),
                )
            }
        }
    }

    /// Serves one connection: frames in order until the peer closes. A frame whose header is
    /// refused gets one BAD_REQUEST answer and the connection is closed (no resync).
    pub fn serve_conn<S: Read + Write>(&self, s: &mut S) {
        loop {
            match read_request_frame(s) {
                Ok(frame) => {
                    let out = self.handle_frame(&frame);
                    if s.write_all(&out).and_then(|()| s.flush()).is_err() {
                        return;
                    }
                }
                Err(ReadError::Closed) => return,
                Err(ReadError::Header(e)) => {
                    let _ = s.write_all(&encode(&bad_request(e)));
                    let _ = s.flush();
                    return;
                }
                Err(ReadError::Io(_)) => return,
            }
        }
    }
}

fn bad_request(e: DecodeError) -> Response {
    refusal(
        Status::BadRequest,
        e.code(),
        "the frame is not a canonical keyd v1 request",
    )
}

fn encode(r: &Response) -> Vec<u8> {
    match encode_response(r) {
        Ok(b) => b,
        // Unreachable for responses built by `refusal`; still never panic.
        Err(_) => {
            encode_response(&refusal(Status::Indeterminate, "internal", "")).unwrap_or_default()
        }
    }
}

// ------------------------------------------------------------------ listeners

struct Slot(Arc<AtomicUsize>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn take_slot(n: &Arc<AtomicUsize>) -> Option<Slot> {
    let prev = n.fetch_add(1, Ordering::SeqCst);
    if prev >= MAX_CONNECTIONS {
        n.fetch_sub(1, Ordering::SeqCst);
        None
    } else {
        Some(Slot(Arc::clone(n)))
    }
}

/// Development transport: TCP on a loopback address only. ANY local user can connect, so it
/// is not a security boundary (no peer check); production uses [`serve_unix`].
pub fn serve_tcp(keyd: Arc<Keyd>, listener: std::net::TcpListener) -> Result<(), String> {
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    if !addr.ip().is_loopback() {
        return Err(format!("{addr} is not a loopback address; refusing"));
    }
    let busy = Arc::new(AtomicUsize::new(0));
    for conn in listener.incoming() {
        let Ok(mut s) = conn else { continue };
        let Some(slot) = take_slot(&busy) else {
            continue;
        };
        let _ = s.set_read_timeout(Some(IDLE_TIMEOUT));
        let k = Arc::clone(&keyd);
        let _ = std::thread::Builder::new()
            .name("keyd-conn".into())
            .spawn(move || {
                let _slot = slot;
                k.serve_conn(&mut s);
            });
    }
    Ok(())
}

/// Production transport on Unix: a socket file created 0600 by keyd's user, then opened to
/// the relay group by the deployment (`deploy/keyd/`). Peer uid checks (SO_PEERCRED) are an
/// owner choice, see ESCALATION E-KEYD-1; the file mode is the boundary in this version.
#[cfg(unix)]
pub fn serve_unix(keyd: Arc<Keyd>, path: &Path, mode: u32) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt as _;
    let _ = std::fs::remove_file(path);
    let listener = std::os::unix::net::UnixListener::bind(path)
        .map_err(|e| format!("cannot bind {}: {e}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .map_err(|e| format!("cannot chmod {}: {e}", path.display()))?;
    let busy = Arc::new(AtomicUsize::new(0));
    for conn in listener.incoming() {
        let Ok(mut s) = conn else { continue };
        let Some(slot) = take_slot(&busy) else {
            continue;
        };
        let _ = s.set_read_timeout(Some(IDLE_TIMEOUT));
        let k = Arc::clone(&keyd);
        let _ = std::thread::Builder::new()
            .name("keyd-conn".into())
            .spawn(move || {
                let _slot = slot;
                k.serve_conn(&mut s);
            });
    }
    Ok(())
}

/// keyd's home layout, for deployment tooling and tests.
pub fn key_path(home: &Path) -> PathBuf {
    home.join("kernel.key")
}
