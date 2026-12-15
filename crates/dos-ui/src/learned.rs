//! "Always allow" and "always deny": `<home>/learned.json`, `{"choices": {"client|server|tool": "allow"}}`.
//! The key is the policy engine's `learned_key(client, server, tool)`: it applies to that one
//! agent and to every argument of that tool (task/decide-tighten). Older versions wrote
//! `*|server|tool` for every agent; such entries are still read (ESCALATION.md E17). A matching deny rule in the policy still wins, as in
//! the oracle. An unreadable file means no learned choices (never more permissive), and
//! `record` refuses to overwrite it.

use std::path::Path;

use serde_json::{Value, json};

/// Largest learned file read; a bigger one (or a non-regular file) means no learned choices.
pub const MAX_LEARNED_BYTES: u64 = 1024 * 1024;

fn read_bounded(path: &Path) -> Option<Vec<u8>> {
    use std::io::Read as _;
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_LEARNED_BYTES {
        return None;
    }
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .take(MAX_LEARNED_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    u64::try_from(bytes.len())
        .is_ok_and(|n| n <= MAX_LEARNED_BYTES)
        .then_some(bytes)
}

/// The choices in the file; `Ok(empty)` if there is no file, `None` if it is unreadable,
/// oversize or not the expected shape.
fn parse(path: &Path) -> Option<Vec<(String, String)>> {
    if std::fs::symlink_metadata(path).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) {
        return Some(Vec::new());
    }
    let v = serde_json::from_slice::<Value>(&read_bounded(path)?).ok()?;
    Some(
        v.get("choices")?
            .as_object()?
            .iter()
            .filter_map(|(k, d)| Some((k.clone(), d.as_str()?.to_owned())))
            .collect(),
    )
}

/// Whether `record` can extend the file (missing, or readable and well-formed).
pub fn can_record(path: &Path) -> bool {
    parse(path).is_some()
}

/// Like [`load`] but an unreadable, oversize, BOM-prefixed or malformed file is `Err`, so a
/// caller that enforces choices can fail closed (a corrupt file must not lift an "always deny").
/// A missing file is `Ok` and empty.
pub fn load_checked(path: &Path) -> Result<Vec<(String, String)>, String> {
    parse(path).ok_or_else(|| format!("{} is unreadable, oversize or malformed", path.display()))
}

/// The recorded choices as `(key, "allow" | "deny")`; no choices if the file is unreadable (use
/// [`load_checked`] where that must not be fail-open).
pub fn load(path: &Path) -> Vec<(String, String)> {
    parse(path).unwrap_or_default()
}

/// Records `choice` ("allow" or "deny") for `server/tool` for every agent (the legacy
/// `*|server|tool` key), replacing an earlier choice. Only for an approval record that names no
/// agent (written by an older gateway); see [`remember`] and ESCALATION.md E17.
/// Refuses to replace a file it cannot read: that would silently drop earlier choices,
/// including "always deny".
pub fn record(path: &Path, server: &str, tool: &str, choice: &str) -> std::io::Result<()> {
    write_choice(path, "*", server, tool, choice)
}

/// Records `choice` for `server/tool` for one agent, `client` (task/decide-tighten): the
/// gateway looks it up for that agent only. An empty client, or `*` (every agent), is refused.
pub fn record_for(
    path: &Path,
    client: &str,
    server: &str,
    tool: &str,
    choice: &str,
) -> std::io::Result<()> {
    if !crate::approvals::valid_client(client) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "a learned choice is for one named agent",
        ));
    }
    write_choice(path, client, server, tool, choice)
}

/// Remembers `choice` for a resolved approval, for the agent that asked. A current-format
/// record without a valid client is refused (RT-TIGHTEN-02: never an all-agents choice); only a
/// legacy record (no `format`, written by an older gateway) still uses [`record`]
/// (ESCALATION.md E17).
pub fn remember(path: &Path, r: &crate::approvals::Resolved, choice: &str) -> std::io::Result<()> {
    if r.legacy {
        record(path, &r.server, &r.tool, choice)
    } else {
        record_for(path, &r.client, &r.server, &r.tool, choice)
    }
}

fn write_choice(
    path: &Path,
    client: &str,
    server: &str,
    tool: &str,
    choice: &str,
) -> std::io::Result<()> {
    use std::io::Write as _;
    if server.is_empty() || tool.is_empty() || !matches!(choice, "allow" | "deny") {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "a learned choice needs a server, a tool and allow or deny",
        ));
    }
    let existing = parse(path).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("{} is unreadable; not replaced", path.display()),
        )
    })?;
    let mut choices: serde_json::Map<String, Value> = existing
        .into_iter()
        .map(|(k, v)| (k, Value::String(v)))
        .collect();
    choices.insert(
        dos_decision::learned_key(client, server, tool),
        Value::String(choice.to_owned()),
    );
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut tmp = path.as_os_str().to_os_string();
    tmp.push(format!(".{}.tmp", std::process::id()));
    let tmp = std::path::PathBuf::from(tmp);
    let mut f = std::fs::File::create(&tmp)?;
    f.write_all(json!({ "choices": choices }).to_string().as_bytes())?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, path)
}
