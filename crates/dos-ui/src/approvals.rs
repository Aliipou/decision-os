//! The approval record format: `<home>/approvals/<id>.json`.
//!
//! `{"id", "client", "server", "tool", "reason", "state": "pending" | "approved" | "denied",
//! "created_unix"}`. `client` (the agent that asked) is absent in records of older versions. The proxy (`dos-cli`'s `FileApprovals`) writes a `pending` record and
//! waits for the state to change; `decision-os approve|deny` and the dashboard flip it with
//! [`resolve`]. Only a record that is `pending` can be resolved, so a planted or already
//! resolved record never changes. Ids are checked by [`valid_id`] before any path is built.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

/// A pending approval as listed by `decision-os approvals` and `GET /api/approvals`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pending {
    pub id: String,
    /// The agent that asked; empty for a record written by an older gateway.
    pub client: String,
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

fn write_atomic(path: &Path, v: &Value) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut tmp = path.as_os_str().to_os_string();
    tmp.push(format!(".{}.tmp", std::process::id()));
    let tmp = PathBuf::from(tmp);
    let mut f = std::fs::File::create(&tmp)?;
    f.write_all(v.to_string().as_bytes())?;
    f.sync_all()?;
    drop(f);
    // On Windows, replacing a file that a waiting proxy has open for its poll fails with
    // PermissionDenied for that moment; retry briefly (bounded) instead of losing the answer.
    let mut tries = 0;
    loop {
        match std::fs::rename(&tmp, path) {
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied && tries < 40 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            Err(e) => {
                let _ = std::fs::remove_file(&tmp);
                return Err(e);
            }
            Ok(()) => return Ok(()),
        }
    }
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

/// The `format` a current gateway writes into every record. A record without it is legacy
/// (written by an older version, no client); only such a record keeps the all-agents path in
/// [`crate::learned::remember`] (ESCALATION.md E17).
pub const RECORD_FORMAT: u64 = 2;

/// Whether `client` names one agent: not blank and not `*` (every agent).
pub fn valid_client(client: &str) -> bool {
    !client.trim().is_empty() && client != "*"
}

/// A legacy record (no `format`, no `client`), the shape older gateways wrote.
pub fn write_pending(
    dir: &Path,
    id: &str,
    server: &str,
    tool: &str,
    reason: &str,
) -> std::io::Result<PathBuf> {
    write_record(dir, id, None, server, tool, reason)
}

/// Writes (replacing any stale record) a current-format `pending` record for `id` asked by
/// `client` and returns its path. The client is what an "always" choice is remembered for; a
/// record whose client is not [`valid_client`] is still written (the one approval can count)
/// but no "always" choice is ever remembered from it (RT-TIGHTEN-02).
pub fn write_pending_for(
    dir: &Path,
    id: &str,
    client: &str,
    server: &str,
    tool: &str,
    reason: &str,
) -> std::io::Result<PathBuf> {
    write_record(dir, id, Some(client), server, tool, reason)
}

fn write_record(
    dir: &Path,
    id: &str,
    client: Option<&str>,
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
    let mut record = json!({
        "id": id,
        "server": server,
        "tool": tool,
        "reason": reason,
        "state": "pending",
        "created_unix": created,
    });
    if let (Some(c), Some(o)) = (client, record.as_object_mut()) {
        o.insert("format".into(), json!(RECORD_FORMAT));
        o.insert("client".into(), json!(c));
    }
    write_atomic(&path, &record)?;
    Ok(path)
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
            client: s("client"),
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
/// there is no such pending approval.
pub fn resolve(dir: &Path, id: &str, approve: bool) -> Option<(String, String)> {
    resolve_for(dir, id, approve).map(|r| (r.server, r.tool))
}

/// What [`resolve_for`] resolved: the agent that asked (empty for an older record) and the tool.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resolved {
    pub client: String,
    /// The record has no `format`: written by an older gateway (see [`RECORD_FORMAT`]).
    pub legacy: bool,
    pub server: String,
    pub tool: String,
}

/// [`resolve`], also returning the client that asked.
pub fn resolve_for(dir: &Path, id: &str, approve: bool) -> Option<Resolved> {
    let path = record_path(dir, id)?;
    let mut v = read(&path)?;
    if v.get("state").and_then(Value::as_str) != Some("pending") {
        return None;
    }
    let field = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_owned();
    let (client, server, tool) = (field("client"), field("server"), field("tool"));
    let legacy = v.get("format").is_none();
    let obj = v.as_object_mut()?;
    obj.insert(
        "state".into(),
        json!(if approve { "approved" } else { "denied" }),
    );
    write_atomic(&path, &v).ok()?;
    Some(Resolved {
        client,
        legacy,
        server,
        tool,
    })
}
