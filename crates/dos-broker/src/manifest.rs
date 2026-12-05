//! Signed connector manifests (`design/broker.md` 3.1). Only an exact, owner-signed,
//! well-formed manifest is accepted; any unknown, missing or ill-typed field refuses the
//! whole manifest.

use std::collections::BTreeMap;
use std::path::PathBuf;

use dos_core::canon::{Value, parse_strict, to_jcs};
use dos_core::sign::{Domain, Kid, Signature, SigningKey, VerifyingKey};

use crate::BrokerError;
use crate::http::valid_host;

/// What a tool does. A closed set: anything else refuses the manifest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EffectKind {
    FsRead,
    FsWrite,
    FsDelete,
    HttpGet,
    HttpPost,
}

impl EffectKind {
    pub fn as_str(self) -> &'static str {
        match self {
            EffectKind::FsRead => "fs.read",
            EffectKind::FsWrite => "fs.write",
            EffectKind::FsDelete => "fs.delete",
            EffectKind::HttpGet => "http.get",
            EffectKind::HttpPost => "http.post",
        }
    }

    fn parse(s: &str) -> Option<EffectKind> {
        [
            EffectKind::FsRead,
            EffectKind::FsWrite,
            EffectKind::FsDelete,
            EffectKind::HttpGet,
            EffectKind::HttpPost,
        ]
        .into_iter()
        .find(|e| e.as_str() == s)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResourceType {
    File,
    Directory,
    Url,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tool {
    pub effect: EffectKind,
    pub resource_type: ResourceType,
    /// The argument the resource (path or URL) is taken from.
    pub resource_arg: String,
    /// `fs.write` only: the argument holding the UTF-8 content.
    pub content_arg: Option<String>,
    /// `http.post` only: the argument holding the UTF-8 request body.
    pub body_arg: Option<String>,
    pub owner: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FsGrant {
    /// Absolute path of the directory everything happens beneath.
    pub root: PathBuf,
    pub max_bytes: u64,
}

/// One exact origin: `http://host:port`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostGrant {
    /// Lower-case DNS name or dotted IPv4 literal. Never a pattern.
    pub host: String,
    pub port: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpGrant {
    pub hosts: Vec<HostGrant>,
    pub allow_loopback: bool,
    pub allow_private: bool,
    pub allow_link_local: bool,
    pub max_request_bytes: u64,
    pub max_response_bytes: u64,
    pub timeout_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Grant {
    Fs(FsGrant),
    Http(HttpGrant),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub connector: String,
    pub server: String,
    pub owner: String,
    pub grant: Grant,
    pub tools: BTreeMap<String, Tool>,
}

fn bad(detail: impl Into<String>) -> BrokerError {
    BrokerError::new("manifest", detail)
}

type Obj = [(String, Value)];

fn object<'v>(v: &'v Value, what: &str) -> Result<&'v Obj, BrokerError> {
    match v {
        Value::Object(o) => Ok(o),
        _ => Err(bad(format!("{what} is not an object"))),
    }
}

/// The object has exactly the `required` keys plus any of the `optional` ones.
fn keys(o: &Obj, required: &[&str], optional: &[&str], what: &str) -> Result<(), BrokerError> {
    for (k, _) in o {
        if !required.contains(&k.as_str()) && !optional.contains(&k.as_str()) {
            return Err(bad(format!("unknown field {k:?} in {what}")));
        }
    }
    for r in required {
        if !o.iter().any(|(k, _)| k == r) {
            return Err(bad(format!("missing field {r:?} in {what}")));
        }
    }
    Ok(())
}

fn field<'v>(o: &'v Obj, k: &str) -> Option<&'v Value> {
    o.iter().find(|(n, _)| n == k).map(|(_, v)| v)
}

fn string(o: &Obj, k: &str) -> Result<String, BrokerError> {
    match field(o, k) {
        Some(Value::String(s)) if !s.is_empty() => Ok(s.clone()),
        _ => Err(bad(format!("{k:?} must be a non-empty string"))),
    }
}

fn opt_string(o: &Obj, k: &str) -> Result<Option<String>, BrokerError> {
    match field(o, k) {
        None => Ok(None),
        Some(_) => string(o, k).map(Some),
    }
}

fn boolean(o: &Obj, k: &str) -> Result<bool, BrokerError> {
    match field(o, k) {
        Some(Value::Bool(b)) => Ok(*b),
        _ => Err(bad(format!("{k:?} must be a boolean"))),
    }
}

/// A positive integer no larger than 2^53 - 1 (the JSON safe range).
fn positive(o: &Obj, k: &str) -> Result<u64, BrokerError> {
    const MAX_SAFE: f64 = 9_007_199_254_740_991.0;
    match field(o, k) {
        Some(Value::Number(n)) => {
            let f = n.get();
            if f.fract() == 0.0 && (1.0..=MAX_SAFE).contains(&f) {
                // Exact: integral and inside the safe range.
                Ok(f as u64)
            } else {
                Err(bad(format!("{k:?} must be a positive integer")))
            }
        }
        _ => Err(bad(format!("{k:?} must be a positive integer"))),
    }
}

fn parse_grant(v: &Value) -> Result<Grant, BrokerError> {
    let o = object(v, "grant")?;
    match field(o, "kind") {
        Some(Value::String(k)) if k == "fs" => {
            keys(o, &["kind", "root", "max_bytes"], &[], "grant")?;
            let root = PathBuf::from(string(o, "root")?);
            if !root.is_absolute() {
                return Err(bad("grant root must be an absolute path"));
            }
            Ok(Grant::Fs(FsGrant {
                root,
                max_bytes: positive(o, "max_bytes")?,
            }))
        }
        Some(Value::String(k)) if k == "http" => {
            keys(
                o,
                &[
                    "kind",
                    "hosts",
                    "allow_loopback",
                    "allow_private",
                    "allow_link_local",
                    "max_request_bytes",
                    "max_response_bytes",
                    "timeout_ms",
                ],
                &[],
                "grant",
            )?;
            let Some(Value::Array(hs)) = field(o, "hosts") else {
                return Err(bad("hosts must be an array"));
            };
            if hs.is_empty() {
                return Err(bad("hosts is empty"));
            }
            let mut hosts = Vec::new();
            for h in hs {
                let ho = object(h, "host")?;
                keys(ho, &["host", "port"], &[], "host")?;
                let host = string(ho, "host")?.to_ascii_lowercase();
                if !valid_host(&host) {
                    return Err(bad(format!("host {host:?} is not an exact host name")));
                }
                let port =
                    u16::try_from(positive(ho, "port")?).map_err(|_| bad("port out of range"))?;
                hosts.push(HostGrant { host, port });
            }
            Ok(Grant::Http(HttpGrant {
                hosts,
                allow_loopback: boolean(o, "allow_loopback")?,
                allow_private: boolean(o, "allow_private")?,
                allow_link_local: boolean(o, "allow_link_local")?,
                max_request_bytes: positive(o, "max_request_bytes")?,
                max_response_bytes: positive(o, "max_response_bytes")?,
                timeout_ms: positive(o, "timeout_ms")?,
            }))
        }
        _ => Err(bad("unknown grant kind")),
    }
}

fn parse_tool(v: &Value, grant: &Grant) -> Result<Tool, BrokerError> {
    let o = object(v, "tool")?;
    keys(
        o,
        &["effect", "resource_type", "resource_arg", "owner"],
        &["content_arg", "body_arg"],
        "tool",
    )?;
    let effect = match field(o, "effect") {
        Some(Value::String(s)) => EffectKind::parse(s),
        _ => None,
    }
    .ok_or_else(|| bad("unknown effect"))?;
    let resource_type = match field(o, "resource_type") {
        Some(Value::String(s)) if s == "file" => ResourceType::File,
        Some(Value::String(s)) if s == "directory" => ResourceType::Directory,
        Some(Value::String(s)) if s == "url" => ResourceType::Url,
        _ => return Err(bad("unknown resource_type")),
    };
    let fits = matches!(
        (grant, effect, resource_type),
        (
            Grant::Fs(_),
            EffectKind::FsRead,
            ResourceType::File | ResourceType::Directory
        ) | (
            Grant::Fs(_),
            EffectKind::FsWrite | EffectKind::FsDelete,
            ResourceType::File
        ) | (
            Grant::Http(_),
            EffectKind::HttpGet | EffectKind::HttpPost,
            ResourceType::Url
        )
    );
    if !fits {
        return Err(bad(format!(
            "effect {} does not fit this grant and resource type",
            effect.as_str()
        )));
    }
    let content_arg = opt_string(o, "content_arg")?;
    let body_arg = opt_string(o, "body_arg")?;
    if content_arg.is_some() != (effect == EffectKind::FsWrite) {
        return Err(bad("content_arg is required for fs.write and only there"));
    }
    if body_arg.is_some() != (effect == EffectKind::HttpPost) {
        return Err(bad("body_arg is required for http.post and only there"));
    }
    Ok(Tool {
        effect,
        resource_type,
        resource_arg: string(o, "resource_arg")?,
        content_arg,
        body_arg,
        owner: string(o, "owner")?,
    })
}

fn parse_manifest(v: &Value) -> Result<Manifest, BrokerError> {
    let o = object(v, "manifest")?;
    keys(
        o,
        &["v", "connector", "server", "owner", "grant", "tools"],
        &[],
        "manifest",
    )?;
    match field(o, "v") {
        Some(Value::Number(n)) if n.get() == 1.0 => {}
        _ => return Err(bad("v must be 1")),
    }
    let grant = parse_grant(field(o, "grant").ok_or_else(|| bad("no grant"))?)?;
    let Some(Value::Object(ts)) = field(o, "tools") else {
        return Err(bad("tools must be an object"));
    };
    if ts.is_empty() {
        return Err(bad("no tools"));
    }
    let mut tools = BTreeMap::new();
    for (name, t) in ts {
        if name.is_empty() {
            return Err(bad("empty tool name"));
        }
        tools.insert(name.clone(), parse_tool(t, &grant)?);
    }
    Ok(Manifest {
        connector: string(o, "connector")?,
        server: string(o, "server")?,
        owner: string(o, "owner")?,
        grant,
        tools,
    })
}

/// Verifies `{"manifest", "kid", "sig"}` against the owner key in the `connector` domain
/// (strict Ed25519 over the JCS of the manifest) and parses it.
pub fn verify_manifest(bytes: &[u8], owner: &VerifyingKey) -> Result<Manifest, BrokerError> {
    let env = parse_strict(bytes)
        .map_err(|e| bad(format!("envelope is not strict JSON: {}", e.code())))?;
    let o = object(&env, "envelope")?;
    keys(o, &["manifest", "kid", "sig"], &[], "envelope")?;
    let kid_hex = match field(o, "kid") {
        Some(Value::String(s)) => s,
        _ => return Err(bad("kid must be a string")),
    };
    let kid = Kid::from_hex(kid_hex).map_err(|_| bad("kid is not valid hex"))?;
    if kid != owner.kid() {
        return Err(bad("kid is not the owner key"));
    }
    let sig = match field(o, "sig") {
        Some(Value::String(s)) => {
            Signature::from_hex(s).map_err(|_| bad("signature is not valid hex"))?
        }
        _ => return Err(bad("signature must be a string")),
    };
    let m = field(o, "manifest").ok_or_else(|| bad("no manifest"))?;
    object(m, "manifest")?;
    let jcs = to_jcs(m).map_err(|e| bad(format!("manifest not canonicalizable: {}", e.code())))?;
    owner
        .verify_with_kid(Domain::Connector, &jcs, &sig, &kid)
        .map_err(|_| bad("signature does not verify"))?;
    parse_manifest(m)
}

/// Signs `manifest_json` (strict JSON) with `key` in the `connector` domain and returns the
/// envelope bytes. For the owner's tooling and tests.
pub fn seal_manifest(manifest_json: &[u8], key: &SigningKey) -> Result<Vec<u8>, BrokerError> {
    let m = parse_strict(manifest_json)
        .map_err(|e| bad(format!("manifest is not strict JSON: {}", e.code())))?;
    let jcs = to_jcs(&m).map_err(|e| bad(format!("manifest not canonicalizable: {}", e.code())))?;
    let sig = key.sign(Domain::Connector, &jcs);
    let env = Value::Object(vec![
        ("manifest".into(), m),
        ("kid".into(), Value::String(key.kid().to_hex())),
        ("sig".into(), Value::String(sig.to_hex())),
    ]);
    to_jcs(&env).map_err(|e| bad(format!("envelope: {}", e.code())))
}
