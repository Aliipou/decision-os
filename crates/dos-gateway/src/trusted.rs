//! `TrustedPath`: every call goes through `dos_kernel::Minter` (which asks the policy itself
//! and signs only a policy ALLOW) and then `dos_pep::Pep::execute`, whose effect is the only
//! way to forward it. A caller, the proxy, or a model proposes; nobody passes in "allowed".
//! Mode A (in process). Design: `design/trusted-path.md` 2.1, `design/trusted-path-1.md`.
//!
//! Files, next to the audit log: `kernel/kernel.key` (decision signing seed, created on
//! first use, owner-only), `kernel/spent.sqlite` (one-time tokens, `dos-store`).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dos_audit::FileSink;
use dos_core::canon::{Value as Canon, parse_strict, to_jcs};
use dos_core::sign::{SigningKey, hex_encode};
use dos_core::store::{
    AuditReceipt, AuditSink, KeyStore, RevocationSource, Spend, SpentStore, StoreError,
};
use dos_core::verdict::Verdict;
use dos_exec::{
    CallRequest, DecisionEngine, Forward, MediationRefusal, Mediator, Verdict as Policy,
};
use dos_kernel::{Decided, Kernel, Minter, PolicySource, Proposal, Target};
use dos_pep::{Class, Pep, Request};
use dos_store::SqliteSpentStore;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

/// The kernel directory for an audit log at `audit`: `<dir of audit>/kernel`.
pub fn kernel_dir(audit: &Path) -> PathBuf {
    match audit.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.join("kernel"),
        _ => PathBuf::from("kernel"),
    }
}

/// The kernel signing seed in `dir/kernel.key`, created on first use (never overwritten).
/// On Unix the directory is created 0700 and a key readable by group or others is refused.
/// On Windows the key is created with an owner-only DACL (protected, nothing inherited or
/// kept, one full-control entry for the current user's SID), set before the seed is
/// written, wherever `dir` is; if it cannot be set, no key is created. At every load the
/// DACL is read back (`icacls /save`) and a key that is not owner-only is refused, as on
/// Unix. Custody moves to mode B later.
pub fn ensure_kernel_key(dir: &Path) -> Result<[u8; 32], String> {
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        b.mode(0o700);
    }
    b.create(dir)
        .map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    let path = dir.join("kernel.key");
    if !path.exists() {
        let hex = dos_ui::home::new_secret_hex()?;
        #[cfg(windows)]
        create_owner_only(&path, &hex)?;
        #[cfg(not(windows))]
        dos_ui::home::create_new_file(&path, &hex)
            .map_err(|e| format!("cannot create {}: {e}", path.display()))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?
            .permissions()
            .mode();
        if mode & 0o077 != 0 {
            return Err(format!(
                "{} is readable by other users (mode {:o}); refusing to use it",
                path.display(),
                mode & 0o777
            ));
        }
    }
    #[cfg(windows)]
    {
        let sddl = dacl_sddl(&path)?;
        if !owner_only_sddl(&sddl, &current_user_sid()?) {
            return Err(format!(
                "{} is not owner-only (DACL {sddl}); refusing to use it",
                path.display()
            ));
        }
    }
    dos_ui::home::read_key(&path)
}

/// `System32\<exe>` under `%SystemRoot%` (default `C:\Windows`), never a `PATH` lookup.
#[cfg(windows)]
fn system32(exe: &str) -> PathBuf {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
    PathBuf::from(root).join("System32").join(exe)
}

/// The SID of the user this process runs as (`whoami /user`).
#[cfg(windows)]
pub fn current_user_sid() -> Result<String, String> {
    let out = std::process::Command::new(system32("whoami.exe"))
        .args(["/user", "/fo", "csv", "/nh"])
        .output()
        .map_err(|e| format!("cannot run whoami: {e}"))?;
    let text = String::from_utf8_lossy(&out.stdout);
    let sid = text
        .trim()
        .rsplit(',')
        .next()
        .map(|s| s.trim_matches('"'))
        .unwrap_or("");
    let ok = out.status.success()
        && sid
            .strip_prefix("S-1-")
            .is_some_and(|r| !r.is_empty() && r.bytes().all(|b| b.is_ascii_digit() || b == b'-'));
    if ok {
        Ok(sid.to_owned())
    } else {
        Err("cannot determine the current user's SID".into())
    }
}

/// The script `restrict_to_owner` runs: a new, protected DACL (nothing inherited, nothing
/// kept) with one full-control entry for the user the process runs as, on the file named by
/// `DOS_KEY_PATH` (the path is never part of the command text).
#[cfg(windows)]
const OWNER_ONLY_PS: &str = "$ErrorActionPreference='Stop'; \
$a=New-Object System.Security.AccessControl.FileSecurity; \
$a.SetAccessRuleProtection($true,$false); \
$u=[System.Security.Principal.WindowsIdentity]::GetCurrent().User; \
$a.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($u,\
[System.Security.AccessControl.FileSystemRights]::FullControl,\
[System.Security.AccessControl.AccessControlType]::Allow))); \
[System.IO.File]::SetAccessControl($env:DOS_KEY_PATH,$a)";

/// Replaces the DACL of `path` with exactly one full-control entry for the current user,
/// protected from inheritance, then checks the result: `icacls /save` must report the SDDL
/// `D:P..(A;;FA;;;<SID>)` and nothing else. Removing only inherited entries is not enough:
/// a file created where nothing is inheritable gets explicit entries from the creator's
/// default DACL (SYSTEM, Administrators), which the CI run of 2026-12-22 showed.
#[cfg(windows)]
pub fn restrict_to_owner(path: &Path) -> Result<(), String> {
    let sid = current_user_sid()?;
    let ps = system32("WindowsPowerShell\\v1.0\\powershell.exe");
    let st = std::process::Command::new(ps)
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
        ])
        .args(["-Command", OWNER_ONLY_PS])
        .env("DOS_KEY_PATH", path)
        .output()
        .map_err(|e| format!("cannot run powershell: {e}"))?;
    if !st.status.success() {
        return Err(format!(
            "cannot restrict {} to its owner (exit {:?})",
            path.display(),
            st.status.code()
        ));
    }
    let sddl = dacl_sddl(path)?;
    if owner_only_sddl(&sddl, &sid) {
        Ok(())
    } else {
        Err(format!(
            "{} is not owner-only after restricting it ({sddl})",
            path.display()
        ))
    }
}

/// The DACL of `path` as SDDL (`icacls <path> /save <tmp>`, UTF-16LE).
#[cfg(windows)]
pub fn dacl_sddl(path: &Path) -> Result<String, String> {
    let mut save = path.as_os_str().to_os_string();
    save.push(".sddl");
    let save = PathBuf::from(save);
    let _ = std::fs::remove_file(&save);
    let st = std::process::Command::new(system32("icacls.exe"))
        .arg(path)
        .arg("/save")
        .arg(&save)
        .output()
        .map_err(|e| format!("cannot run icacls: {e}"))?;
    let bytes = std::fs::read(&save);
    let _ = std::fs::remove_file(&save);
    let bytes = bytes.map_err(|e| format!("cannot read the saved ACL: {e}"))?;
    if !st.status.success() {
        return Err(format!("icacls /save failed (exit {:?})", st.status.code()));
    }
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .filter_map(|c| <[u8; 2]>::try_from(c).ok())
        .map(u16::from_le_bytes)
        .collect();
    let text = String::from_utf16(&units).map_err(|_| "the saved ACL is not UTF-16")?;
    text.lines()
        .map(str::trim)
        .find(|l| l.starts_with("D:"))
        .map(str::to_owned)
        .ok_or_else(|| "no DACL in the saved ACL".into())
}

/// `D:<flags with P>(A;;FA;;;<sid>)` and nothing more: protected, one allow-full-control
/// entry for `sid`, no other entry, no SACL or other section. SDDL writes the local built-in
/// Administrator account (`S-1-5-21-<machine>-500`) as the alias `LA` (seen on the CI runner,
/// whose user is that account), so `LA` is accepted for a `-500` account SID. The machine part
/// is not compared (the alias hides it).
pub fn owner_only_sddl(sddl: &str, sid: &str) -> bool {
    let Some(rest) = sddl.strip_prefix("D:") else {
        return false;
    };
    let Some(open) = rest.find('(') else {
        return false;
    };
    let (flags, aces) = rest.split_at(open);
    flags.contains('P')
        && flags
            .bytes()
            .all(|b| matches!(b, b'P' | b'A' | b'I' | b'R'))
        && aces
            .strip_prefix("(A;;FA;;;")
            .and_then(|r| r.strip_suffix(')'))
            .is_some_and(|who| who == sid || (who == "LA" && is_builtin_admin(sid)))
}

/// `S-1-5-21-<a>-<b>-<c>-500`: an account domain's built-in Administrator.
fn is_builtin_admin(sid: &str) -> bool {
    let parts: Vec<&str> = sid.split('-').collect();
    parts.len() == 8
        && parts.first() == Some(&"S")
        && parts.get(1..4) == Some(&["1", "5", "21"][..])
        && parts.last() == Some(&"500")
        && parts
            .iter()
            .skip(1)
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

/// Creates `path` holding `hex` with an owner-only ACL: an empty temporary file is created,
/// restricted, then written, and hard-linked into place (a link shares the file's ACL; an
/// existing key is never overwritten). The seed is never in a file with the inherited ACL.
#[cfg(windows)]
fn create_owner_only(path: &Path, hex: &str) -> Result<(), String> {
    use std::io::Write as _;
    let fail = |e: String| format!("cannot create {}: {e}", path.display());
    let mut tmp = path.as_os_str().to_os_string();
    tmp.push(format!(".{}.acl.tmp", std::process::id()));
    let tmp = PathBuf::from(tmp);
    let written = (|| {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| e.to_string())?;
        restrict_to_owner(&tmp)?;
        f.write_all(hex.as_bytes()).map_err(|e| e.to_string())?;
        f.write_all(b"\n").map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
        drop(f);
        match std::fs::hard_link(&tmp, path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && path.exists() => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    })();
    let _ = std::fs::remove_file(&tmp);
    written.map_err(fail)
}

/// Trusts exactly the kernel's own verifying key.
pub struct KernelKeys {
    kid: String,
    key: [u8; 32],
}

impl KeyStore for KernelKeys {
    fn verifying_key(&self, kid: &str, _now: i64) -> Result<Option<[u8; 32]>, StoreError> {
        Ok((kid == self.kid).then_some(self.key))
    }
}

/// No revocation backend exists before plan PR 2 (`SqliteRevocations`): nothing is revoked
/// and every epoch is 0. The PEP still asks it on every call (row 21).
pub struct NoRevocationStore;

impl RevocationSource for NoRevocationStore {
    fn any_revoked(&self, _ids: &[String], _now: i64) -> Result<bool, StoreError> {
        Ok(false)
    }
    fn min_epoch(&self, _root_kid: &str) -> Result<u64, StoreError> {
        Ok(0)
    }
}

/// The signed log as the PEP's sink. `dos-pep` names the decision key `kid` in its
/// `intent` entry, but `kid` is a field `dos_audit::FileSink` reserves for its own signing
/// key and refuses (so every intent was `audit_unavailable`). It is written as
/// `decision_kid`; nothing else changes. Unparseable input is refused, not passed on.
pub struct PepSink(FileSink);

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
            .map(|(k, v)| {
                (
                    if k == "kid" {
                        "decision_kid".to_owned()
                    } else {
                        k
                    },
                    v,
                )
            })
            .collect();
        let bytes = to_jcs(&Canon::Object(renamed)).map_err(|_| StoreError::InvalidInput)?;
        self.0.append(&bytes)
    }
}

/// Any spent store, boxed (the persistent sqlite one in production).
struct BoxedSpent(Box<dyn SpentStore + Send + Sync>);

impl SpentStore for BoxedSpent {
    fn try_spend(&self, token_id: &str, expires_at_unix_ms: i64) -> Result<Spend, StoreError> {
        self.0.try_spend(token_id, expires_at_unix_ms)
    }
}

/// The sqlite store shared between the PEP (spend) and the purge of expired entries.
struct SharedSqlite(Arc<SqliteSpentStore>);

impl SpentStore for SharedSqlite {
    fn try_spend(&self, token_id: &str, expires_at_unix_ms: i64) -> Result<Spend, StoreError> {
        self.0.try_spend(token_id, expires_at_unix_ms)
    }
}

/// Purge only entries expired this long ago, so a process whose clock runs behind never
/// sees a token it would still accept disappear (clock skew margin).
pub const PURGE_MARGIN_MS: i64 = 10 * 60 * 1000;
/// Purge once at open and then every this many proposals (bounded growth).
const PURGE_EVERY: u64 = 1024;
/// How long a spent approval id is remembered: longer than any approval stays valid
/// (the ask timeout is clamped to 86 400 s, plus the ledger slack).
pub const APPROVAL_SPEND_MS: i64 = (86_400 + 3_600) * 1000;
/// Slack added to the ask timeout for an approved record (human answer, then the mint).
pub const APPROVAL_SLACK: Duration = Duration::from_secs(60);

/// The gateway's own approval store (`<home>/approvals`). An approval counts only if its
/// record is here, a human resolved it as approved, it names the same server and tool, and
/// it is younger than `ttl`. The id itself binds the canonical call and the client
/// (`engine::call_fingerprint`), which the engine checks.
pub struct ApprovalLedger {
    pub dir: PathBuf,
    pub ttl: Duration,
}

impl ApprovalLedger {
    fn approved(&self, req: &CallRequest, id: &str) -> bool {
        let Some(rec) = dos_ui::approvals::approved(&self.dir, id) else {
            return false;
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let fresh = rec.created_unix <= now.saturating_add(60)
            && now <= rec.created_unix.saturating_add(self.ttl.as_secs());
        fresh && rec.server == req.server && rec.tool == req.tool
    }
}

/// The gateway policy engine as the minter's policy source. It is asked about the payload
/// that will be signed (converted back to the arguments that will be forwarded), never
/// about the caller's copy. Ask becomes DEFER; an engine error is no decision. An approval
/// id lifts an Ask only through the [`ApprovalLedger`]; without one, no approval counts.
pub struct EnginePolicy {
    engine: Arc<dyn DecisionEngine>,
    ledger: Option<ApprovalLedger>,
}

fn verdict_of(v: Result<Policy, dos_exec::EngineError>) -> Result<Verdict, String> {
    match v {
        Ok(Policy::Allow { .. }) => Ok(Verdict::Allow),
        Ok(Policy::Deny { .. }) => Ok(Verdict::Deny),
        Ok(Policy::Ask { .. }) => Ok(Verdict::Defer),
        Err(e) => Err(format!("decision engine error: {e}")),
    }
}

impl PolicySource for EnginePolicy {
    fn decide(
        &self,
        p: &Proposal<'_>,
        hints: &[String],
        approval: Option<&str>,
    ) -> Result<Verdict, String> {
        let (server, tool) = match p.target {
            Target::Tool { server, tool } => (server, tool),
            Target::Resource { server, .. } => (server, "resources/read"),
            Target::ModelTool { name } => ("llm", name),
        };
        let req = CallRequest {
            server: server.to_owned(),
            tool: tool.to_owned(),
            arguments: from_canon(&p.payload)?,
            hints: hints.to_vec(),
        };
        // The policy's answer without any approval first.
        let plain = verdict_of(self.engine.decide(&req, None))?;
        let (Verdict::Defer, Some(id), Some(ledger)) = (plain, approval, &self.ledger) else {
            return Ok(plain);
        };
        if !ledger.approved(&req, id) {
            return Ok(Verdict::Defer);
        }
        // The engine checks that the id is bound to this canonical call and client.
        verdict_of(self.engine.decide(&req, Some(id)))
    }
}
/// A signed decision, the exact action it is bound to, and the verdicts it was minted
/// under (the PEP is given the same ones), as the PEP receives them.
#[derive(Clone, Debug)]
pub struct Ticket {
    pub action: Vec<u8>,
    pub decision: Vec<u8>,
    pub signature: String,
    pub token_id: String,
    pub authority: Verdict,
    pub evaluators: Vec<Verdict>,
}

impl Ticket {
    /// SHA-256 hex of the decision bytes (the `decision_digest` of the PEP's entries).
    pub fn decision_digest(&self) -> String {
        hex_encode(&Sha256::digest(&self.decision))
    }
}

pub struct TrustedPath {
    minter: Minter<EnginePolicy>,
    keys: KernelKeys,
    revocations: NoRevocationStore,
    spent: BoxedSpent,
    /// The sqlite store again, for purging expired entries (`None` for another store).
    sqlite: Option<Arc<SqliteSpentStore>>,
    proposals: AtomicU64,
    audit: PepSink,
    actor: String,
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

fn denied(code: &str, message: impl Into<String>) -> MediationRefusal {
    MediationRefusal::Denied {
        code: code.to_owned(),
        message: message.into(),
    }
}

/// serde_json arguments to the canonical value the decision is signed over. Integers
/// beyond 2^53 - 1, duplicate keys and other non-I-JSON input are refused.
pub fn to_canon(args: &Map<String, Value>) -> Result<Canon, String> {
    let bytes = serde_json::to_vec(args).map_err(|e| e.to_string())?;
    parse_strict(&bytes).map_err(|e| format!("arguments are not exact I-JSON ({e})"))
}

fn from_canon(v: &Canon) -> Result<Map<String, Value>, String> {
    let bytes = to_jcs(v).map_err(|e| e.to_string())?;
    serde_json::from_slice(&bytes).map_err(|e| e.to_string())
}

impl TrustedPath {
    /// Opens the kernel key and the persistent spent store (`kernel_dir/spent.sqlite`),
    /// writing to `audit`. `actor` is the client name; the action's actor is
    /// `agent:<actor>`. `policy` is the engine the minter asks about every call.
    pub fn open(
        kernel_dir: &Path,
        audit: FileSink,
        actor: &str,
        policy: Arc<dyn DecisionEngine>,
    ) -> Result<TrustedPath, String> {
        let seed = ensure_kernel_key(kernel_dir)?;
        let db = kernel_dir.join("spent.sqlite");
        let spent = SqliteSpentStore::open(&db)
            .map_err(|e| format!("cannot open the spent store {}: {}", db.display(), e.code()))?;
        let spent = Arc::new(spent);
        let mut tp = Self::assemble(
            seed,
            Box::new(SharedSqlite(Arc::clone(&spent))),
            audit,
            actor,
            policy,
        );
        tp.sqlite = Some(spent);
        tp.purge_expired();
        Ok(tp)
    }

    /// Accept human approvals from `dir` (the gateway's approval store), valid for `ttl`
    /// after the record was written. Without this, no approval id lifts an Ask.
    pub fn with_approvals(mut self, dir: impl Into<PathBuf>, ttl: Duration) -> Self {
        self.minter.policy_mut().ledger = Some(ApprovalLedger {
            dir: dir.into(),
            ttl,
        });
        self
    }

    /// Deletes spent entries that expired more than [`PURGE_MARGIN_MS`] ago; never an
    /// unexpired one. Housekeeping only: an error is logged, nothing is refused.
    pub fn purge_expired(&self) {
        let Some(db) = &self.sqlite else { return };
        if let Err(e) = db.purge_expired(now_ms().saturating_sub(PURGE_MARGIN_MS)) {
            eprintln!("decision-os: spent store purge failed: {}", e.code());
        }
    }

    /// As [`TrustedPath::open`] with another spent store (any error it returns refuses).
    pub fn open_with_spent_store(
        kernel_dir: &Path,
        spent: Box<dyn SpentStore + Send + Sync>,
        audit: FileSink,
        actor: &str,
        policy: Arc<dyn DecisionEngine>,
    ) -> Result<TrustedPath, String> {
        let seed = ensure_kernel_key(kernel_dir)?;
        Ok(Self::assemble(seed, spent, audit, actor, policy))
    }

    fn assemble(
        seed: [u8; 32],
        spent: Box<dyn SpentStore + Send + Sync>,
        audit: FileSink,
        actor: &str,
        policy: Arc<dyn DecisionEngine>,
    ) -> TrustedPath {
        let minter = Minter::new(
            Kernel::new(SigningKey::from_bytes(&seed)),
            EnginePolicy {
                engine: policy,
                ledger: None,
            },
        );
        let keys = KernelKeys {
            kid: minter.kid_hex(),
            key: minter.verifying_key().to_bytes(),
        };
        TrustedPath {
            minter,
            keys,
            revocations: NoRevocationStore,
            spent: BoxedSpent(spent),
            sqlite: None,
            proposals: AtomicU64::new(0),
            audit: PepSink(audit),
            actor: format!("agent:{actor}"),
        }
    }

    /// A refusal before the PEP, written to the log (the call is refused either way).
    fn audit_refused(&self, code: &str, class: &str, capability: &str, verdict: Option<Verdict>) {
        let mut f = vec![
            ("kind".to_owned(), Canon::String("refused".into())),
            ("code".to_owned(), Canon::String(code.into())),
            ("class".to_owned(), Canon::String(class.into())),
            ("stage".to_owned(), Canon::String("kernel".into())),
            ("capability".to_owned(), Canon::String(capability.into())),
        ];
        if let Some(v) = verdict {
            f.push(("verdict".to_owned(), Canon::String(v.as_str().into())));
        }
        let written = to_jcs(&Canon::Object(f))
            .map_err(|_| StoreError::InvalidInput)
            .and_then(|b| self.audit.append(&b));
        if let Err(e) = written {
            eprintln!(
                "decision-os: audit write failed for a refusal: {}",
                e.code()
            );
        }
    }

    /// Proposes a call. The minter asks the policy about exactly these arguments (with the
    /// human approval `approval`, if the call was released by one) and signs only an ALLOW.
    /// `Ok` only for a signed decision.
    pub fn propose(
        &self,
        target: Target<'_>,
        args: &Map<String, Value>,
        hints: &[String],
        approval: Option<&str>,
    ) -> Result<Ticket, MediationRefusal> {
        let label = match target {
            Target::Tool { server, tool } => format!("tool:{server}/{tool}"),
            Target::Resource { server, .. } => format!("resource:{server}"),
            Target::ModelTool { name } => format!("tool:llm/{name}"),
        };
        let fail = |code: &str, why: String| {
            self.audit_refused(code, "denied", &label, None);
            denied(code, why)
        };
        if self.proposals.fetch_add(1, Ordering::Relaxed) % PURGE_EVERY == PURGE_EVERY - 1 {
            self.purge_expired();
        }
        let payload = to_canon(args).map_err(|e| fail("malformed_action", e))?;
        let nonce = random16().map_err(|e| fail("no_randomness", e))?;
        let token = random16().map_err(|e| fail("no_randomness", e))?;
        let proposal = Proposal {
            target,
            actor: &self.actor,
            purpose: "",
            labels: &[],
            payload,
        };
        let m = self
            .minter
            .mint(&proposal, hints, approval, &[], &nonce, &token, now_ms())
            .map_err(|e| fail(e.code(), format!("no decision ({})", e.code())))?;
        match m.decided {
            Decided::Refused(v) => {
                let (class, code) = if v == Verdict::Defer {
                    ("deferred", "verdict_defer")
                } else {
                    ("denied", "not_permitting")
                };
                self.audit_refused(code, class, m.action.capability(), Some(v));
                let msg = format!("the composed verdict is {}", v.as_str());
                Err(if v == Verdict::Defer {
                    MediationRefusal::Deferred {
                        code: code.into(),
                        message: msg,
                    }
                } else {
                    denied(code, msg)
                })
            }
            Decided::Minted(d) => {
                if let Some(id) = approval {
                    self.spend_approval(id, m.action.capability())?;
                }
                Ok(Ticket {
                    action: m.action.jcs().to_vec(),
                    decision: d.decision,
                    signature: d.signature,
                    token_id: d.token_id,
                    authority: m.authority,
                    evaluators: m.evaluators,
                })
            }
        }
    }

    /// Spends a human approval id once, atomically, in the persistent spent store, before
    /// the decision it released leaves the minter. A second use, or any store error, refuses.
    fn spend_approval(&self, id: &str, capability: &str) -> Result<(), MediationRefusal> {
        let key = format!("approval:{id}");
        match self
            .spent
            .try_spend(&key, now_ms().saturating_add(APPROVAL_SPEND_MS))
        {
            Ok(Spend::First) => {
                if let Some(l) = &self.minter.policy().ledger {
                    dos_ui::approvals::remove(&l.dir, id);
                }
                Ok(())
            }
            Ok(Spend::AlreadySpent) => {
                self.audit_refused("approval_spent", "denied", capability, None);
                Err(denied("approval_spent", "this approval was already used"))
            }
            Err(StoreError::InvalidInput) => {
                self.audit_refused("bad_approval_id", "denied", capability, None);
                Err(denied("bad_approval_id", "the approval id is not valid"))
            }
            Err(StoreError::Unavailable) => {
                self.audit_refused("spent_store_unavailable", "indeterminate", capability, None);
                Err(MediationRefusal::Indeterminate {
                    code: "spent_store_unavailable".into(),
                    message: "the approval could not be recorded as used".into(),
                })
            }
        }
    }

    /// Runs `effect` through the PEP: verify, bind, expire, spend once, audit intent, run,
    /// audit outcome. The effect receives the signed payload, never the caller's copy.
    /// For a call made with no hints; see [`TrustedPath::execute_in_context`].
    pub fn execute(&self, t: &Ticket, effect: &mut Forward<'_>) -> Result<Value, MediationRefusal> {
        self.execute_in_context(t, &[], effect)
    }

    /// As [`TrustedPath::execute`] for a call made with `hints`: the PEP refuses a decision
    /// minted under other hints (`context_mismatch`), so a ticket cannot be replayed under a
    /// policy context it was not decided under.
    pub fn execute_in_context(
        &self,
        t: &Ticket,
        hints: &[String],
        effect: &mut Forward<'_>,
    ) -> Result<Value, MediationRefusal> {
        let pep = Pep::new(&self.keys, &self.revocations, &self.spent, &self.audit);
        let req = Request {
            decision: &t.decision,
            signature: &t.signature,
            action: &t.action,
            token_id: &t.token_id,
            now_unix_ms: now_ms(),
            authority: t.authority,
            evaluators: &t.evaluators,
        };
        let ran = pep.execute_in_context(&req, hints, |permit| {
            let args = from_canon(permit.payload())?;
            effect(&args)
        });
        match ran {
            Ok(done) => done.result.map_err(|e| MediationRefusal::Indeterminate {
                code: "effect_failed".into(),
                message: e,
            }),
            Err(r) => {
                let code = r.code.as_str().to_owned();
                let message = format!("the enforcement point refused the call ({code})");
                Err(match r.class() {
                    Class::Denied => MediationRefusal::Denied { code, message },
                    Class::Deferred => MediationRefusal::Deferred { code, message },
                    Class::Indeterminate => MediationRefusal::Indeterminate { code, message },
                })
            }
        }
    }

    /// `propose` then `execute`.
    pub fn submit(
        &self,
        target: Target<'_>,
        args: &Map<String, Value>,
        hints: &[String],
        approval: Option<&str>,
        effect: &mut Forward<'_>,
    ) -> Result<Value, MediationRefusal> {
        let t = self.propose(target, args, hints, approval)?;
        self.execute_in_context(&t, hints, effect)
    }
}

impl Mediator for TrustedPath {
    fn mediate(
        &self,
        req: &CallRequest,
        forward: &mut Forward<'_>,
    ) -> Result<Value, MediationRefusal> {
        self.mediate_approved(req, None, forward)
    }

    /// The proxy's own verdict is not trusted here: the minter asks the policy again about
    /// the exact arguments it signs, with the approval the call was released with.
    fn mediate_approved(
        &self,
        req: &CallRequest,
        approval: Option<&str>,
        forward: &mut Forward<'_>,
    ) -> Result<Value, MediationRefusal> {
        let target = if req.tool == "resources/read" {
            let Some(Value::String(uri)) = req.arguments.get("uri") else {
                self.audit_refused(
                    "bad_name",
                    "denied",
                    &format!("resource:{}", req.server),
                    None,
                );
                return Err(denied("bad_name", "resources/read needs a string uri"));
            };
            Target::Resource {
                server: &req.server,
                uri,
            }
        } else {
            Target::Tool {
                server: &req.server,
                tool: &req.tool,
            }
        };
        self.submit(target, &req.arguments, &req.hints, approval, forward)
    }
}
