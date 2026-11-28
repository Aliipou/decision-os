//! The wrapped entry: how a stdio server is put behind `decision-os mcp-proxy`, and how
//! it is recognized and undone (spec/install.md, "Wrapped entry").

use serde_json::{Map, Value};

/// The Python gateway module named in entries written by the oracle.
pub const PY_MODULE: &str = "decision_os_min.gateway";

/// Remote transports: reported, never wrapped (oracle `REMOTE_TYPES`).
const REMOTE_TYPES: &[&str] = &[
    "http",
    "sse",
    "streamable-http",
    "streamablehttp",
    "streamable_http",
    "remote",
];

/// Who wrote a wrapped entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shape {
    /// `<bin> mcp-proxy --home H --client C --server S -- cmd args...`
    Rust,
    /// `<python> [-P] -m decision_os_min.gateway --home H mcp-proxy --client C --server S -- cmd ...`
    Python,
}

/// The args of a wrapped entry.
pub fn wrap_args(
    home: &str,
    client: &str,
    server: &str,
    command: &str,
    args: &[String],
) -> Vec<String> {
    let mut out: Vec<String> = [
        "mcp-proxy",
        "--home",
        home,
        "--client",
        client,
        "--server",
        server,
        "--",
        command,
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    out.extend(args.iter().cloned());
    out
}

fn is(v: Option<&Value>, s: &str) -> bool {
    v.and_then(Value::as_str) == Some(s)
}

fn is_str(v: Option<&Value>) -> bool {
    v.is_some_and(Value::is_string)
}

/// Index of the original command for the strict shapes.
fn strict(a: &[Value]) -> Option<(Shape, usize)> {
    if is(a.first(), "mcp-proxy")
        && is(a.get(1), "--home")
        && is_str(a.get(2))
        && is(a.get(3), "--client")
        && is_str(a.get(4))
        && is(a.get(5), "--server")
        && is_str(a.get(6))
        && is(a.get(7), "--")
    {
        return Some((Shape::Rust, 8));
    }
    let o = usize::from(is(a.first(), "-P"));
    if is(a.get(o), "-m")
        && is(a.get(o + 1), PY_MODULE)
        && is(a.get(o + 2), "--home")
        && is_str(a.get(o + 3))
        && is(a.get(o + 4), "mcp-proxy")
        && is(a.get(o + 5), "--client")
        && is_str(a.get(o + 6))
        && is(a.get(o + 7), "--server")
        && is_str(a.get(o + 8))
        && is(a.get(o + 9), "--")
    {
        return Some((Shape::Python, o + 10));
    }
    None
}

/// The file name of a command path, lowercased, without a trailing `.exe`; handles both
/// `/` and `\` separators on every platform.
fn stem(cmd: &str) -> String {
    let name = cmd.rsplit(['/', '\\']).next().unwrap_or(cmd).to_lowercase();
    name.strip_suffix(".exe").unwrap_or(&name).to_string()
}

/// A Python launcher: `python`, `pythonw`, `python3`, `python3.12`, `py`.
fn is_python_launcher(cmd: &str) -> bool {
    let s = stem(cmd);
    s == "py"
        || s.strip_prefix("python").is_some_and(|r| {
            r.chars()
                .all(|c| c.is_ascii_digit() || c == '.' || c == 'w')
        })
}

/// How strictly `command` must name our own launcher.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Match {
    /// Install and status: the Rust shape needs `command` to be exactly this binary.
    Exact,
    /// Uninstall: a binary moved since install is still recognized by its file name
    /// (`decision-os`), so the entry can be undone.
    ByName,
}

/// The shape of a wrapped entry, or `None` when `command` and `args` are not exactly
/// what `wrap_args` (or the Python gateway) writes. A foreign command with
/// wrapper-shaped args is NOT wrapped (RT-INSTALL-1, -2).
pub fn wrapped_shape(
    command: Option<&Value>,
    args: Option<&Value>,
    binary: &str,
    how: Match,
) -> Option<Shape> {
    let cmd = command?.as_str()?;
    let (shape, _) = strict(args?.as_array()?)?;
    let ours = match shape {
        Shape::Rust => cmd == binary || (how == Match::ByName && stem(cmd) == "decision-os"),
        Shape::Python => is_python_launcher(cmd),
    };
    ours.then_some(shape)
}

/// The wrapped entry has nothing after `--`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoOriginalCommand;

/// The original command and args of a wrapped args list (already checked by
/// [`wrapped_shape`]).
pub fn unwrap_args(a: &[Value]) -> Result<(Value, Vec<Value>), NoOriginalCommand> {
    let (_, start) = strict(a).ok_or(NoOriginalCommand)?;
    let rest = a.get(start..).unwrap_or(&[]);
    let (first, tail) = rest.split_first().ok_or(NoOriginalCommand)?;
    Ok((first.clone(), tail.to_vec()))
}

/// Python truthiness of a JSON value.
pub fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_str().parse::<f64>().map_or(true, |f| f != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(m) => !m.is_empty(),
    }
}

/// Only a non-empty string URL makes a server remote (RT-INSTALL-5): `"url": null`, `""`,
/// a number or an object does not exempt a stdio server from the gate.
pub fn has_url(entry: &Map<String, Value>) -> bool {
    ["url", "serverUrl", "httpUrl"].iter().any(|k| {
        entry
            .get(*k)
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty())
    })
}

/// The oracle's `is_remote`: `type or transport` names a remote transport, or a URL key
/// is present.
pub fn is_remote(entry: &Map<String, Value>) -> bool {
    let pick = entry
        .get("type")
        .filter(|v| truthy(v))
        .or_else(|| entry.get("transport").filter(|v| truthy(v)));
    // Only a string can print as one of REMOTE_TYPES (str() of a list, number or bool
    // never does), and no non-ASCII character lowercases into these words.
    let by_type = pick
        .and_then(Value::as_str)
        .is_some_and(|t| REMOTE_TYPES.contains(&t.to_lowercase().as_str()));
    by_type || has_url(entry)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn vals(v: &[&str]) -> Vec<Value> {
        v.iter().map(|s| json!(s)).collect()
    }

    #[test]
    fn python_shapes_unwrap_by_position() {
        let a = vals(&[
            "-P",
            "-m",
            PY_MODULE,
            "--home",
            "/h",
            "mcp-proxy",
            "--client",
            "c",
            "--server",
            "--",
            "--",
            "npx",
            "x",
        ]);
        assert_eq!(
            wrapped_shape(
                Some(&json!("python3")),
                Some(&Value::Array(a.clone())),
                "/b",
                Match::Exact
            ),
            Some(Shape::Python)
        );
        assert_eq!(unwrap_args(&a), Ok((json!("npx"), vals(&["x"]))));
        let old = vals(&[
            "-m",
            PY_MODULE,
            "--home",
            "/h",
            "mcp-proxy",
            "--client",
            "c",
            "--server",
            "s",
            "--",
            "u",
        ]);
        assert_eq!(unwrap_args(&old), Ok((json!("u"), vec![])));
    }

    #[test]
    fn lookalikes_are_not_wrapped() {
        let rust = json!([
            "mcp-proxy",
            "--home",
            "h",
            "--client",
            "c",
            "--server",
            "s",
            "--",
            "x"
        ]);
        let w = |c: &str, a: &Value, m| wrapped_shape(Some(&json!(c)), Some(a), "/b/dos", m);
        assert_eq!(w("/b/dos", &rust, Match::Exact), Some(Shape::Rust));
        assert_eq!(w("evil", &rust, Match::Exact), None);
        assert_eq!(w("/old/decision-os.exe", &rust, Match::Exact), None);
        assert_eq!(
            w("/old/decision-os.exe", &rust, Match::ByName),
            Some(Shape::Rust)
        );
        assert_eq!(w("evil", &rust, Match::ByName), None);
        let loose = json!(["srv.js", PY_MODULE, "mcp-proxy", "--"]);
        assert_eq!(w("node", &loose, Match::ByName), None);
        assert_eq!(
            unwrap_args(&vals(&["-m", PY_MODULE, "mcp-proxy", "--"])),
            Err(NoOriginalCommand)
        );
    }

    #[test]
    fn plain_args_are_not_wrapped() {
        let w = |a: Option<&Value>| wrapped_shape(Some(&json!("/b")), a, "/b", Match::Exact);
        assert!(w(Some(&json!(["mcp-proxy", "--"]))).is_none());
        assert!(w(Some(&json!("x"))).is_none());
        assert!(w(None).is_none());
    }
}
