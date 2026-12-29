//! `TrustedPath`: every call goes through `dos_kernel::Minter` (which asks the policy itself
//! and signs only a policy ALLOW) and then `dos_pep::Pep::execute`, whose effect is the only
//! way to forward it. A caller, the proxy, or a model proposes; nobody passes in "allowed".
//! Mode A (in process). Design: `design/trusted-path.md` 2.1, `design/trusted-path-1.md`.
//!
//! Files, next to the audit log: `kernel/kernel.key` (decision signing seed, created on
//! first use, owner-only), `kernel/spent.sqlite` (one-time tokens, `dos-store`).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dos_audit::FileSink;
use dos_core::canon::{Value as Canon, parse_strict, to_jcs};
use dos_core::sign::{SigningKey, hex_encode};
use dos_core::store::{
    AuditReceipt, AuditSink, KeyStore, RevocationSource, Spend, SpendAt, SpentStore, StoreError,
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
/// On Windows the key is created with an owner-only security descriptor (owner = the current
/// user; protected DACL, nothing inherited or kept, one full-control entry for that user), set
/// before the seed is written, wherever `dir` is; if it cannot be set, no key is created. At
/// every load the descriptor is read back as full SIDs (never SDDL aliases, no temporary
/// file) and a key that is not owner-only, or not owned by the current user, is refused, as
/// on Unix. Custody moves to mode B later.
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
    check_owner_only(&path).map_err(|e| format!("{} {e}; refusing to use it", path.display()))?;
    dos_ui::home::read_key(&path)
}

/// `System32\<exe>` under `%SystemRoot%`, never a `PATH` lookup. Without `unsafe` (which this
/// crate forbids) there is no `GetSystemDirectoryW`, so the directory comes from the
/// `SystemRoot` variable the OS sets for every process; it must be an absolute path. Whoever
/// can set the gateway's environment can also choose the program it runs, so this adds no
/// new trust (documented in `design/trusted-path-1.md`).
#[cfg(windows)]
fn system32(exe: &str) -> Result<PathBuf, String> {
    let root = std::env::var_os("SystemRoot").ok_or("SystemRoot is not set")?;
    let root = PathBuf::from(root);
    if !root.is_absolute() {
        return Err(format!("SystemRoot {} is not absolute", root.display()));
    }
    Ok(root.join("System32").join(exe))
}

/// Runs a fixed Windows PowerShell script with `path` in `DOS_KEY_PATH` (the path is never
/// part of the command text). Its stdout, or why it failed.
#[cfg(windows)]
fn powershell(script: &str, path: &Path) -> Result<String, String> {
    let ps = system32("WindowsPowerShell\\v1.0\\powershell.exe")?;
    let out = std::process::Command::new(ps)
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
        ])
        .args(["-Command", script])
        .env("DOS_KEY_PATH", path)
        .output()
        .map_err(|e| format!("cannot run powershell: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "powershell failed (exit {:?}): {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// The SID of the user this process runs as (`whoami /user`).
#[cfg(windows)]
pub fn current_user_sid() -> Result<String, String> {
    let out = std::process::Command::new(system32("whoami.exe")?)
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
    if out.status.success() && is_sid(sid) {
        Ok(sid.to_owned())
    } else {
        Err("cannot determine the current user's SID".into())
    }
}

/// `S-1-<digits>(-<digits>)*`.
fn is_sid(s: &str) -> bool {
    s.strip_prefix("S-1-").is_some_and(|r| {
        r.split('-')
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
    })
}

/// A new, protected DACL with one full-control entry for the user the process runs as
/// (nothing inherited, nothing kept), and that user as the owner. The owner is written only
/// when it differs: setting it needs `WRITE_OWNER`, which a user does not always hold on a
/// file it already owns (D: roots grant Modify only). If it differs and cannot be changed,
/// the call fails and no key is created.
#[cfg(windows)]
const OWNER_ONLY_PS: &str = "$ErrorActionPreference='Stop'; \
$t=[System.Security.Principal.SecurityIdentifier]; \
$a=New-Object System.Security.AccessControl.FileSecurity; \
$u=[System.Security.Principal.WindowsIdentity]::GetCurrent().User; \
$o=[System.IO.File]::GetAccessControl($env:DOS_KEY_PATH).GetOwner($t); \
if($o.Value -ne $u.Value){$a.SetOwner($u)}; \
$a.SetAccessRuleProtection($true,$false); \
$a.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($u,\
[System.Security.AccessControl.FileSystemRights]::FullControl,\
[System.Security.AccessControl.AccessControlType]::Allow))); \
[System.IO.File]::SetAccessControl($env:DOS_KEY_PATH,$a)";

/// Prints the descriptor as full SIDs (no SDDL aliases): the user the process runs as, the
/// owner, whether the DACL is protected, and one line per entry. Nothing is written to disk.
#[cfg(windows)]
const READ_SD_PS: &str = "$ErrorActionPreference='Stop'; \
$t=[System.Security.Principal.SecurityIdentifier]; \
$sd=[System.IO.File]::GetAccessControl($env:DOS_KEY_PATH); \
'USER '+[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value; \
'OWNER '+$sd.GetOwner($t).Value; \
'PROTECTED '+$sd.AreAccessRulesProtected; \
foreach($r in $sd.GetAccessRules($true,$true,$t)){\
'RULE '+$r.IdentityReference.Value+' '+[int]$r.FileSystemRights+' '+$r.AccessControlType+' '+$r.IsInherited}; \
'END'";

/// `FileSystemRights.FullControl` (0x1F01FF).
const FULL_CONTROL: u32 = 0x001F_01FF;

/// Checks a descriptor printed by `READ_SD_PS`: the owner is the user, the DACL is protected
/// and has exactly one entry, allow full control for the user, not inherited. Every SID is
/// compared as a full SID string. `Err` names what is wrong.
pub fn owner_only_report(report: &str) -> Result<(), String> {
    let mut user = None;
    let mut owner = None;
    let mut protected = None;
    let mut rules = Vec::new();
    let mut ended = false;
    for line in report.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if ended {
            return Err("output after END".into());
        }
        let (k, v) = line.split_once(' ').unwrap_or((line, ""));
        match k {
            "USER" if user.is_none() => user = Some(v),
            "OWNER" if owner.is_none() => owner = Some(v),
            "PROTECTED" if protected.is_none() => protected = Some(v),
            "RULE" => rules.push(v),
            "END" => ended = true,
            _ => return Err(format!("unexpected line {line:?}")),
        }
    }
    let user = user.filter(|u| is_sid(u)).ok_or("no current user SID")?;
    if !ended {
        return Err("incomplete descriptor".into());
    }
    match owner {
        Some(o) if o == user => {}
        o => return Err(format!("is owned by {o:?}, not the current user {user}")),
    }
    if protected != Some("True") {
        return Err("has a DACL that is not protected from inheritance".into());
    }
    let want = format!("{user} {FULL_CONTROL} Allow False");
    match rules.as_slice() {
        [only] if *only == want => Ok(()),
        _ => Err(format!("is not owner-only (entries {rules:?})")),
    }
}

/// Reads the key's descriptor and checks it with [`owner_only_report`].
#[cfg(windows)]
pub fn check_owner_only(path: &Path) -> Result<(), String> {
    owner_only_report(&powershell(READ_SD_PS, path)?)
}

/// Gives `path` an owner-only descriptor and reads it back (see [`check_owner_only`]).
/// Removing only inherited entries is not enough: a file created where nothing is
/// inheritable gets explicit entries from the creator's default DACL (SYSTEM,
/// Administrators), as the CI run of 2026-12-22 showed.
#[cfg(windows)]
pub fn restrict_to_owner(path: &Path) -> Result<(), String> {
    powershell(OWNER_ONLY_PS, path)?;
    check_owner_only(path)
}

/// The DACL of `path` as SDDL, for diagnostics and tests (printed to stdout by
/// `GetSecurityDescriptorSddlForm`; no temporary file). The key check does not use it: SDDL
/// writes well-known SIDs as aliases.
#[cfg(windows)]
pub fn dacl_sddl(path: &Path) -> Result<String, String> {
    let s = powershell(
        "$ErrorActionPreference='Stop'; \
         [System.IO.File]::GetAccessControl($env:DOS_KEY_PATH).GetSecurityDescriptorSddlForm('Access')",
        path,
    )?;
    let s = s.trim();
    if s.starts_with("D:") {
        Ok(s.to_owned())
    } else {
        Err(format!("no DACL in {s:?}"))
    }
}

/// The SID an SDDL SID field names: a SID string as is, a fixed well-known alias as its SID,
/// `LA`/`LG` (the built-in Administrator and Guest of the machine) as `<machine>-500`/`-501`
/// when the machine SID is known, and `None` for anything else (a domain-relative alias or an
/// unknown one: never treated as a match).
pub fn sddl_sid(field: &str, machine: Option<&str>) -> Option<String> {
    if is_sid(field) {
        return Some(field.to_owned());
    }
    let fixed = match field {
        "WD" => "S-1-1-0",
        "CO" => "S-1-3-0",
        "CG" => "S-1-3-1",
        "OW" => "S-1-3-4",
        "NU" => "S-1-5-2",
        "IU" => "S-1-5-4",
        "SU" => "S-1-5-6",
        "AN" => "S-1-5-7",
        "ED" => "S-1-5-9",
        "PS" => "S-1-5-10",
        "AU" => "S-1-5-11",
        "RC" => "S-1-5-12",
        "SY" => "S-1-5-18",
        "LS" => "S-1-5-19",
        "NS" => "S-1-5-20",
        "BA" => "S-1-5-32-544",
        "BU" => "S-1-5-32-545",
        "BG" => "S-1-5-32-546",
        "PU" => "S-1-5-32-547",
        "AO" => "S-1-5-32-548",
        "SO" => "S-1-5-32-549",
        "PO" => "S-1-5-32-550",
        "BO" => "S-1-5-32-551",
        "RE" => "S-1-5-32-552",
        "RU" => "S-1-5-32-554",
        "RD" => "S-1-5-32-555",
        "NO" => "S-1-5-32-556",
        "MU" => "S-1-5-32-558",
        "LU" => "S-1-5-32-559",
        "IS" => "S-1-5-32-568",
        "CY" => "S-1-5-32-569",
        "ER" => "S-1-5-32-573",
        "RA" => "S-1-5-32-575",
        "HA" => "S-1-5-32-578",
        "RM" => "S-1-5-32-580",
        "WR" => "S-1-5-33",
        "AC" => "S-1-15-2-1",
        "LW" => "S-1-16-4096",
        "ME" => "S-1-16-8192",
        "MP" => "S-1-16-8448",
        "HI" => "S-1-16-12288",
        "SI" => "S-1-16-16384",
        "AS" => "S-1-18-1",
        "SS" => "S-1-18-2",
        "LA" | "LG" => {
            let m = machine.filter(|m| is_sid(m) && m.starts_with("S-1-5-21-"))?;
            return Some(format!("{m}-{}", if field == "LA" { 500 } else { 501 }));
        }
        _ => return None,
    };
    Some(fixed.to_owned())
}

/// As [`owner_only_sddl`] with the machine SID given (`None`: `LA`/`LG` match nothing).
pub fn owner_only_sddl_in(sddl: &str, sid: &str, machine: Option<&str>) -> bool {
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
            .filter(|who| !who.contains(['(', ')']))
            .and_then(|who| sddl_sid(who, machine))
            .is_some_and(|who| is_sid(sid) && who == sid)
}

/// `D:<flags with P>(A;;FA;;;<who>)` and nothing more, where `<who>` names `sid`: protected,
/// one allow-full-control entry, no other entry or section. SDDL writes well-known SIDs as
/// aliases (`SY` for LocalSystem, `LS`, `NS`, `LA` for the built-in Administrator, ...), so the
/// alias is resolved to its SID and SIDs are compared ([`sddl_sid`]); `LA`/`LG` resolve
/// against this machine's SID (on Windows; elsewhere they match nothing). Diagnostics and
/// tests use this; the key check itself reads full SIDs ([`owner_only_report`]).
pub fn owner_only_sddl(sddl: &str, sid: &str) -> bool {
    owner_only_sddl_in(sddl, sid, machine_sid().as_deref())
}

/// This machine's account-domain SID (`LA` resolved by the OS, minus `-500`), once.
#[cfg(windows)]
pub fn machine_sid() -> Option<String> {
    static M: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    M.get_or_init(|| {
        let out = powershell(
            "$ErrorActionPreference='Stop'; \
             ([System.Security.Principal.SecurityIdentifier]'LA').Value",
            Path::new(""),
        )
        .ok()?;
        out.trim()
            .strip_suffix("-500")
            .filter(|m| is_sid(m))
            .map(str::to_owned)
    })
    .clone()
}

/// No machine SID off Windows.
#[cfg(not(windows))]
pub fn machine_sid() -> Option<String> {
    None
}

/// Creates `path` holding `hex` with an owner-only descriptor: an empty temporary file
/// (a random name, created exclusively) is restricted and checked, then written, and
/// hard-linked into place (a link shares the file's descriptor; an existing key is never
/// overwritten). The seed is never in a file with the inherited ACL.
#[cfg(windows)]
fn create_owner_only(path: &Path, hex: &str) -> Result<(), String> {
    use std::io::Write as _;
    let fail = |e: String| format!("cannot create {}: {e}", path.display());
    let nonce = dos_ui::home::new_secret_hex().map_err(fail)?;
    let mut tmp = path.as_os_str().to_os_string();
    tmp.push(format!(".{}.acl.tmp", nonce.get(..16).unwrap_or(&nonce)));
    let tmp = PathBuf::from(tmp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(|e| fail(e.to_string()))?;
    let written = (|| {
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

/// The signed log as the PEP's sink: entries go to `dos_audit::FileSink` unchanged.
/// `dos-pep` writes the decision key id as `decision_kid` (DOS-TR-1), so no rename is
/// needed here. An entry that still carries `kid` (a field `FileSink` reserves for its own
/// signing key) is refused by `FileSink` and the PEP fails closed (`audit_unavailable`);
/// it is never rewritten.
pub struct PepSink(FileSink);

impl AuditSink for PepSink {
    fn append(&self, entry_jcs: &[u8]) -> Result<AuditReceipt, StoreError> {
        self.0.append(entry_jcs)
    }
}

/// Any spent store, boxed (the persistent sqlite one in production).
struct BoxedSpent(Box<dyn SpentStore + Send + Sync>);

impl SpentStore for BoxedSpent {
    fn try_spend(&self, token_id: &str, expires_at_unix_ms: i64) -> Result<Spend, StoreError> {
        self.0.try_spend(token_id, expires_at_unix_ms)
    }
    // Forward the durable-clock methods too (design/pep-durable-clock.md): the defaults
    // would drop the store's durable mark and reopen RT-4 through this wrapper.
    fn high_water(&self) -> Result<Option<i64>, StoreError> {
        self.0.high_water()
    }
    fn try_spend_at(
        &self,
        token_id: &str,
        expires_at_unix_ms: i64,
        now_unix_ms: i64,
    ) -> Result<SpendAt, StoreError> {
        self.0
            .try_spend_at(token_id, expires_at_unix_ms, now_unix_ms)
    }
    fn time_ceiling(&self) -> Result<Option<i64>, StoreError> {
        self.0.time_ceiling()
    }
    // RV46-1: the F1 round-6 mark (persisted before any check) and the E-A8 host-clock
    // floor; the trait defaults would silently drop both. Every trait method is forwarded
    // (`spent_wrapper_guard::wrappers_forward_every_spent_store_method` fails otherwise).
    fn raise_high_water(&self, now_unix_ms: i64) -> Result<i64, StoreError> {
        self.0.raise_high_water(now_unix_ms)
    }
    fn time_floor(&self) -> Result<Option<i64>, StoreError> {
        self.0.time_floor()
    }
}

/// The sqlite store shared between the PEP (spend) and the purge of expired entries.
struct SharedSqlite(Arc<SqliteSpentStore>);

impl SpentStore for SharedSqlite {
    fn try_spend(&self, token_id: &str, expires_at_unix_ms: i64) -> Result<Spend, StoreError> {
        self.0.try_spend(token_id, expires_at_unix_ms)
    }
    // Forward the durable-clock methods too (design/pep-durable-clock.md): the defaults
    // would drop the store's durable mark and reopen RT-4 through this wrapper.
    fn high_water(&self) -> Result<Option<i64>, StoreError> {
        self.0.high_water()
    }
    fn try_spend_at(
        &self,
        token_id: &str,
        expires_at_unix_ms: i64,
        now_unix_ms: i64,
    ) -> Result<SpendAt, StoreError> {
        self.0
            .try_spend_at(token_id, expires_at_unix_ms, now_unix_ms)
    }
    fn time_ceiling(&self) -> Result<Option<i64>, StoreError> {
        self.0.time_ceiling()
    }
    // RV46-1: the F1 round-6 mark (persisted before any check) and the E-A8 host-clock
    // floor; the trait defaults would silently drop both. Every trait method is forwarded
    // (`spent_wrapper_guard::wrappers_forward_every_spent_store_method` fails otherwise).
    fn raise_high_water(&self, now_unix_ms: i64) -> Result<i64, StoreError> {
        self.0.raise_high_water(now_unix_ms)
    }
    fn time_floor(&self) -> Result<Option<i64>, StoreError> {
        self.0.time_floor()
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
/// it is live: `now < created + ttl` in milliseconds (D-03: one expiry convention, valid iff
/// `now < expires_at`, exclusive, at the durable clock). The id itself binds the canonical
/// call and the client (`engine::call_fingerprint`), which the engine checks.
pub struct ApprovalLedger {
    pub dir: PathBuf,
    pub ttl: Duration,
}

/// How far in the future an approval record's creation time may be (clock skew), in ms.
const APPROVAL_FUTURE_SKEW_MS: i64 = 60_000;

impl ApprovalLedger {
    /// `now_ms` is the durable clock's reading (see [`TrustedPath::propose`]).
    fn approved(&self, req: &CallRequest, id: &str, now_ms: i64) -> bool {
        let Some(rec) = dos_ui::approvals::approved(&self.dir, id) else {
            return false;
        };
        approval_live(rec.created_unix, self.ttl, now_ms)
            && rec.server == req.server
            && rec.tool == req.tool
    }
}

/// D-03: an approval created at `created_unix` (seconds, as the record stores it) with a
/// lifetime of `ttl` is live iff `created_ms <= now_ms + skew` and `now_ms < created_ms +
/// ttl_ms`: exclusive at the expiry instant, in milliseconds, like the PEP's
/// `issued_at <= now < expires_at`. Anything that does not fit refuses.
pub fn approval_live(created_unix: u64, ttl: Duration, now_ms: i64) -> bool {
    let Some(created_ms) = i64::try_from(created_unix)
        .ok()
        .and_then(|s| s.checked_mul(1000))
    else {
        return false;
    };
    let Ok(ttl_ms) = i64::try_from(ttl.as_millis()) else {
        return false;
    };
    let Some(expires_ms) = created_ms.checked_add(ttl_ms) else {
        return false;
    };
    now_ms >= 0
        && created_ms <= now_ms.saturating_add(APPROVAL_FUTURE_SKEW_MS)
        && now_ms < expires_ms
}

/// The gateway policy engine as the minter's policy source. It is asked about the payload
/// that will be signed (converted back to the arguments that will be forwarded), never
/// about the caller's copy. Ask becomes DEFER; an engine error is no decision. An approval
/// id lifts an Ask only through the [`ApprovalLedger`]; without one, no approval counts.
pub struct EnginePolicy {
    engine: Arc<dyn DecisionEngine>,
    ledger: Option<ApprovalLedger>,
    /// High-water of the durable clock readings `propose` made (D-03): approvals are judged
    /// at this time, never at an older one, and never at the raw wall clock alone.
    clock: AtomicI64,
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
        let now = self.clock.load(Ordering::SeqCst).max(now_ms());
        if !ledger.approved(&req, id, now) {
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
                clock: AtomicI64::new(i64::MIN),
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
        // D-03: an approval is judged at the durable clock (the spent store's mark, #42),
        // never earlier. A mark that cannot be read makes every approval stale from then on
        // (fail-closed, until a restart); the PEP refuses the call itself for that reason.
        let durable = match self.spent.high_water() {
            Ok(mark) => mark.map_or(now_ms(), |m| m.max(now_ms())),
            Err(_) => i64::MAX,
        };
        self.minter
            .policy()
            .clock
            .fetch_max(durable, Ordering::SeqCst);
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
