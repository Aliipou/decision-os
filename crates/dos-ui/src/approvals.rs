//! The approval record format: `<home>/approvals/<id>.json`.
//!
//! `{"id", "server", "tool", "reason", "state": "pending" | "approved" | "denied",
//! "created_unix"}`. The proxy (`dos-cli`'s `FileApprovals`) writes a `pending` record and
//! waits for the state to change; `decision-os approve|deny` and the dashboard flip it with
//! [`resolve`]. Only a record that is `pending` can be resolved, so a planted or already
//! resolved record never changes. Ids are checked by [`valid_id`] before any path is built.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

/// A pending approval as listed by `decision-os approvals` and `GET /api/approvals`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pending {
    pub id: String,
    pub server: String,
    pub tool: String,
    pub reason: String,
    pub created_unix: u64,
}

/// Largest record read; a bigger file is not a record (bounded memory).
pub const MAX_RECORD_BYTES: u64 = 64 * 1024;
/// Directory entries looked at, and pending records returned, by one listing.
const MAX_SCAN: usize = 10_000;
const MAX_LISTED: usize = 500;

/// Ids are `ask-` plus hex; refuse anything that could name another file, including the
/// Windows device names (`CON.json` opens the console there, `NUL.json` the null device).
pub fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        && !is_windows_device(id)
}

fn is_windows_device(id: &str) -> bool {
    let u = id.to_ascii_uppercase();
    matches!(
        u.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || ((u.starts_with("COM") || u.starts_with("LPT"))
        && u.len() == 4
        && u.ends_with(|c: char| c.is_ascii_digit()))
}

/// The record file for `id`, `None` for an invalid id.
pub fn record_path(dir: &Path, id: &str) -> Option<PathBuf> {
    valid_id(id).then(|| dir.join(format!("{id}.json")))
}

/// The directory-wide lock file. Every change to a record (`write_pending`, `resolve`,
/// `remove`) holds an exclusive OS lock on it, so a check-then-write is atomic across
/// threads and processes (CLI, dashboard, proxy). The OS drops the lock when the holder
/// exits, so a crash never leaves the directory locked. The file itself is never deleted
/// (deleting a lock file would let two holders lock two different files).
const LOCK_FILE: &str = "approvals.lock";
/// How long a change waits for the lock before it gives up (fails closed).
const LOCK_WAIT: Duration = Duration::from_secs(5);

/// Holds the directory lock until dropped (closing the handle releases the lock).
struct DirLock(#[allow(dead_code)] std::fs::File);

fn lock_dir(dir: &Path) -> std::io::Result<DirLock> {
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join(LOCK_FILE))?;
    let deadline = Instant::now() + LOCK_WAIT;
    loop {
        match f.try_lock() {
            Ok(()) => return Ok(DirLock(f)),
            Err(std::fs::TryLockError::WouldBlock) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(std::fs::TryLockError::WouldBlock) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "approvals directory is locked",
                ));
            }
            Err(std::fs::TryLockError::Error(e)) => return Err(e),
        }
    }
}

/// A temp name no other writer (thread or process) uses at the same time. With one name per
/// process, two threads truncated and renamed each other's temp file, so a resolver could
/// report a decision that another resolver had stored.
fn temp_path(path: &Path) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let mut tmp = path.as_os_str().to_os_string();
    tmp.push(format!(
        ".{}.{}.tmp",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    PathBuf::from(tmp)
}

/// Windows refuses a rename for a moment while another program (a scanner, an indexer, a
/// reader without delete sharing) has the source or target open: ERROR_ACCESS_DENIED (5) or
/// ERROR_SHARING_VIOLATION (32). Retry those briefly; anything else, or still failing, is
/// an error (the caller fails closed).
fn rename_retrying(from: &Path, to: &Path) -> std::io::Result<()> {
    let mut tries = 0u32;
    loop {
        match std::fs::rename(from, to) {
            Ok(()) => return Ok(()),
            Err(e)
                if cfg!(windows)
                    && tries < 50
                    && (e.kind() == std::io::ErrorKind::PermissionDenied
                        || e.raw_os_error() == Some(32)) =>
            {
                tries += 1;
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => return Err(e),
        }
    }
}

fn write_atomic(path: &Path, v: &Value) -> std::io::Result<()> {
    use std::io::Write as _;
    let tmp = temp_path(path);
    let res = (|| {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        f.write_all(v.to_string().as_bytes())?;
        f.sync_all()?;
        drop(f);
        rename_retrying(&tmp, path)
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res
}

/// Reads a record: only a regular file (not a FIFO or device someone planted) of at most
/// `MAX_RECORD_BYTES`, as JSON. Anything else is no record.
fn read(path: &Path) -> Option<Value> {
    use std::io::Read as _;
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_RECORD_BYTES {
        return None;
    }
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .take(MAX_RECORD_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if u64::try_from(bytes.len()).map_or(true, |n| n > MAX_RECORD_BYTES) {
        return None;
    }
    serde_json::from_slice(&bytes).ok()
}

/// Writes (replacing any stale record) a `pending` record for `id` and returns its path.
pub fn write_pending(
    dir: &Path,
    id: &str,
    server: &str,
    tool: &str,
    reason: &str,
) -> std::io::Result<PathBuf> {
    let path = record_path(dir, id).ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid approval id")
    })?;
    std::fs::create_dir_all(dir)?;
    let created = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let record = json!({
        "id": id,
        "server": server,
        "tool": tool,
        "reason": reason,
        "state": "pending",
        "created_unix": created,
    });
    // Under the lock: a resolver that read the previous record cannot write its decision
    // over this new pending one.
    let _lock = lock_dir(dir)?;
    write_atomic(&path, &record)?;
    Ok(path)
}

/// Ends a wait: removes the record for `id` and returns the state it had at removal
/// (`None` if it was missing or unreadable). Done under the lock, so a `resolve` either
/// completes before (and its decision is returned here) or finds no record (and fails):
/// a resolver is never told "approved" for a call that was already given up.
pub fn finish(dir: &Path, id: &str) -> Option<String> {
    let path = record_path(dir, id)?;
    let lock = lock_dir(dir);
    let last = state(&path);
    let _ = std::fs::remove_file(&path);
    drop(lock);
    last
}

/// The `state` of the record at `path`; `None` if it is missing or unreadable.
pub fn state(path: &Path) -> Option<String> {
    read(path)?.get("state")?.as_str().map(str::to_owned)
}

/// Pending approvals in `dir`, oldest first. Bounded: at most `MAX_SCAN` entries are
/// looked at and `MAX_LISTED` returned.
pub fn pending(dir: &Path) -> Vec<Pending> {
    let mut out: Vec<Pending> = Vec::new();
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    for e in rd.flatten().take(MAX_SCAN) {
        let p = e.path();
        if p.extension().is_none_or(|x| x != "json") {
            continue;
        }
        let Some(v) = read(&p) else { continue };
        if v.get("state").and_then(Value::as_str) != Some("pending") {
            continue;
        }
        let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_owned();
        let id = s("id");
        // A record whose id does not match its file name cannot be resolved by that id.
        if !valid_id(&id) || p.file_stem().is_none_or(|stem| stem != id.as_str()) {
            continue;
        }
        out.push(Pending {
            id,
            server: s("server"),
            tool: s("tool"),
            reason: s("reason"),
            created_unix: v.get("created_unix").and_then(Value::as_u64).unwrap_or(0),
        });
    }
    out.sort_by(|a, b| (a.created_unix, &a.id).cmp(&(b.created_unix, &b.id)));
    out.truncate(MAX_LISTED);
    out
}

/// Sets a pending record to approved or denied and returns its `(server, tool)`; `None` if
/// there is no such pending approval. The read, the check and the write happen under the
/// directory lock, so of any number of racing resolvers (threads or processes) at most one
/// succeeds; if the lock cannot be taken the record is left unchanged (`None`).
pub fn resolve(dir: &Path, id: &str, approve: bool) -> Option<(String, String)> {
    let path = record_path(dir, id)?;
    if !dir.is_dir() {
        return None;
    }
    let _lock = lock_dir(dir).ok()?;
    let mut v = read(&path)?;
    if v.get("state").and_then(Value::as_str) != Some("pending") {
        return None;
    }
    let field = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_owned();
    let (server, tool) = (field("server"), field("tool"));
    let obj = v.as_object_mut()?;
    obj.insert(
        "state".into(),
        json!(if approve { "approved" } else { "denied" }),
    );
    write_atomic(&path, &v).ok()?;
    Some((server, tool))
}
