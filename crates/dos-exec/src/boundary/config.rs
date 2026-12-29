//! JSON configuration of the OS boundary, as the CLI reads it (design/os-boundary.md, "Agent
//! mode and CLI"). Unknown keys, wrong types and missing required keys refuse: a typo must
//! not silently drop a restriction.
//!
//! Tool boundary (`decision-os mcp-proxy --os-boundary <file>`, or `<home>/os-boundary.json`):
//! ```json
//! {"uids": [61000, 61015], "gid": 61000, "workdir": "/var/lib/dos-tools/work",
//!  "read": [], "exec": [], "protect": [], "env": {"K": "V"}, "launcher": "/abs/path"}
//! ```
//! (`"uid": 61000` instead of `"uids"` for a single uid.)
//!
//! Agent boundary (`decision-os confine-agent --config <file>`):
//! ```json
//! {"uid": 61500, "gid": 61500, "workdir": "/home/u/project", "write": [], "read": [],
//!  "exec": [], "protect": [], "env": {}, "egress": {"8788": "127.0.0.1:8788"},
//!  "launcher": "/abs/path"}
//! ```

use super::{AgentBoundary, EgressTarget, OsBoundary};
use serde_json::{Map, Value};

fn obj(text: &str) -> Result<Map<String, Value>, String> {
    match serde_json::from_str::<Value>(text) {
        Ok(Value::Object(m)) => Ok(m),
        Ok(_) => Err("the OS boundary configuration must be a JSON object".into()),
        Err(e) => Err(format!(
            "the OS boundary configuration is not valid JSON: {e}"
        )),
    }
}

fn check_keys(m: &Map<String, Value>, allowed: &[&str]) -> Result<(), String> {
    match m.keys().find(|k| !allowed.contains(&k.as_str())) {
        Some(k) => Err(format!(
            "unknown key {k:?} in the OS boundary configuration"
        )),
        None => Ok(()),
    }
}

fn u32_of(m: &Map<String, Value>, k: &str) -> Result<Option<u32>, String> {
    match m.get(k) {
        None => Ok(None),
        Some(v) => v
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .map(Some)
            .ok_or_else(|| format!("{k:?} must be an unsigned 32-bit integer")),
    }
}

fn str_of(m: &Map<String, Value>, k: &str) -> Result<Option<String>, String> {
    match m.get(k) {
        None => Ok(None),
        Some(Value::String(s)) if !s.is_empty() => Ok(Some(s.clone())),
        Some(_) => Err(format!("{k:?} must be a non-empty string")),
    }
}

fn strs_of(m: &Map<String, Value>, k: &str) -> Result<Vec<String>, String> {
    match m.get(k) {
        None => Ok(Vec::new()),
        Some(Value::Array(a)) => a
            .iter()
            .map(|v| {
                v.as_str()
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .ok_or_else(|| format!("{k:?} must be a list of non-empty strings"))
            })
            .collect(),
        Some(_) => Err(format!("{k:?} must be a list of strings")),
    }
}

fn env_of(m: &Map<String, Value>) -> Result<Vec<(String, String)>, String> {
    match m.get("env") {
        None => Ok(Vec::new()),
        Some(Value::Object(e)) => e
            .iter()
            .map(|(k, v)| {
                v.as_str()
                    .map(|v| (k.clone(), v.to_owned()))
                    .ok_or_else(|| format!("env {k:?} must be a string"))
            })
            .collect(),
        Some(_) => Err("\"env\" must be an object of strings".into()),
    }
}

/// The tool boundary for `decision-os mcp-proxy` / `proxy`.
pub fn tool_boundary_from_json(text: &str) -> Result<OsBoundary, String> {
    let m = obj(text)?;
    check_keys(
        &m,
        &[
            "uids", "uid", "gid", "workdir", "read", "exec", "protect", "env", "launcher",
        ],
    )?;
    let (lo, hi) = match (m.get("uids"), u32_of(&m, "uid")?) {
        (Some(Value::Array(a)), None) if a.len() == 2 => {
            let n = |v: Option<&Value>| {
                v.and_then(Value::as_u64)
                    .and_then(|n| u32::try_from(n).ok())
                    .ok_or_else(|| "\"uids\" must be two unsigned 32-bit integers".to_owned())
            };
            (n(a.first())?, n(a.get(1))?)
        }
        (None, Some(u)) => (u, u),
        _ => return Err("give exactly one of \"uids\": [lo, hi] or \"uid\": n".into()),
    };
    let gid = u32_of(&m, "gid")?.ok_or("\"gid\" is required")?;
    let workdir = str_of(&m, "workdir")?.ok_or("\"workdir\" is required")?;
    let mut b = OsBoundary::new(workdir, lo, gid).uid_range(lo, hi);
    for p in strs_of(&m, "read")? {
        b = b.allow_read(p);
    }
    for p in strs_of(&m, "exec")? {
        b = b.allow_exec(p);
    }
    for p in strs_of(&m, "protect")? {
        b = b.protect(p);
    }
    for (k, v) in env_of(&m)? {
        b = b.env(k, v);
    }
    if let Some(l) = str_of(&m, "launcher")? {
        b = b.launcher(l);
    }
    Ok(b)
}

/// The agent boundary for `decision-os confine-agent --config`. `uid` and `gid` default to 0
/// here (refused on Linux at launch; unused on Windows).
pub fn agent_boundary_from_json(text: &str) -> Result<AgentBoundary, String> {
    let m = obj(text)?;
    check_keys(
        &m,
        &[
            "uid", "gid", "workdir", "write", "read", "exec", "protect", "env", "egress",
            "launcher",
        ],
    )?;
    let workdir = str_of(&m, "workdir")?.ok_or("\"workdir\" is required")?;
    let mut b = AgentBoundary::new(
        workdir,
        u32_of(&m, "uid")?.unwrap_or(0),
        u32_of(&m, "gid")?.unwrap_or(0),
    );
    for p in strs_of(&m, "write")? {
        b = b.allow_write(p);
    }
    for p in strs_of(&m, "read")? {
        b = b.allow_read(p);
    }
    for p in strs_of(&m, "exec")? {
        b = b.allow_exec(p);
    }
    for p in strs_of(&m, "protect")? {
        b = b.protect(p);
    }
    for (k, v) in env_of(&m)? {
        b = b.env(k, v);
    }
    match m.get("egress") {
        None => {}
        Some(Value::Object(e)) => {
            for (port, to) in e {
                let port: u16 = port
                    .parse()
                    .map_err(|_| format!("egress port {port:?} is not a port number"))?;
                let to = to
                    .as_str()
                    .ok_or_else(|| format!("egress {port} must map to a string"))?;
                b = b.egress(port, EgressTarget::parse(to)?);
            }
        }
        Some(_) => return Err("\"egress\" must be an object {\"port\": \"target\"}".into()),
    }
    if let Some(l) = str_of(&m, "launcher")? {
        b = b.launcher(l);
    }
    Ok(b)
}

/// Parses `PORT=TARGET` (the CLI's `--egress`).
pub fn parse_egress(s: &str) -> Result<(u16, EgressTarget), String> {
    let (p, t) = s
        .split_once('=')
        .ok_or_else(|| format!("--egress {s}: expected PORT=ip:port or PORT=unix:/path"))?;
    let port = p
        .parse()
        .map_err(|_| format!("--egress {s}: {p:?} is not a port number"))?;
    Ok((port, EgressTarget::parse(t)?))
}
