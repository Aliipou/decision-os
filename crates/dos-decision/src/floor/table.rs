//! Deterministic, signed effect typing (`spec/floor.md` section 2, J7-11).
//!
//! The mapping from a tool call to its effect class, the rights it touches and the persons it
//! affects is a table signed by the owner's key in domain `effect-table`, versioned, and
//! looked up by exact key. No model output, hint, argument value or tool name heuristic ever
//! enters the classification: the only inputs are the verified table and the exact
//! `server/tool` key. A call the table does not name is unknown, which the floor turns into
//! DEFER, never ALLOW.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use dos_core::canon::{Value, parse_strict, to_jcs};
use dos_core::sign::{Domain, Kid, Signature, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

/// Reversibility class of an effect (J5-05). Order matters only for documentation; the
/// floor matches on the variant, never compares.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reversibility {
    /// Can be undone exactly (a draft, a file in a versioned store).
    Reversible,
    /// Cannot be undone, but full compensation is possible (a refundable payment).
    Compensable,
    /// Cannot be undone or compensated (deleting the only copy, disclosure, bodily harm).
    Irreparable,
}

impl Reversibility {
    pub fn as_str(self) -> &'static str {
        match self {
            Reversibility::Reversible => "reversible",
            Reversibility::Compensable => "compensable",
            Reversibility::Irreparable => "irreparable",
        }
    }

    fn parse(s: &str) -> Option<Reversibility> {
        [
            Reversibility::Reversible,
            Reversibility::Compensable,
            Reversibility::Irreparable,
        ]
        .into_iter()
        .find(|r| r.as_str() == s)
    }
}

/// How the steps of a composition are tied together.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bind {
    /// Every step must affect the same identified person (the subject).
    Subject,
    /// Any steps in the same session, whoever they affect.
    Session,
}

/// One tool's effect type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EffectEntry {
    pub class: Reversibility,
    /// Unwaivable floor (J6-02): the effect is refused for everyone, whatever authority,
    /// consent or registry state exists (lethal or irreversible bodily harm and the like).
    pub floor: bool,
    /// Rights predicates the effect touches (`property`, `privacy`, `bodily_integrity`, ...).
    /// A veto claim is only about this effect if it names one of these.
    pub rights: BTreeSet<String>,
    /// Argument names whose string values identify the persons the effect affects. A
    /// declared argument that is missing, not a string or empty is an unknown person.
    pub parties: Vec<String>,
    /// Tags used by compositions (facilitation chains).
    pub tags: BTreeSet<String>,
}

/// A sequence of tags that, completed inside one session within `window_ms`, composes to a
/// violation of a third party even though each step is allowed on its own (J7-25).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Composition {
    pub name: String,
    pub steps: Vec<String>,
    pub bind: Bind,
    pub window_ms: i64,
}

/// A verified effect table. Only [`verify_table`] builds one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EffectTable {
    version: u64,
    tools: BTreeMap<String, EffectEntry>,
    compositions: Vec<Composition>,
    digest: [u8; 32],
}

/// Why a table was refused. Every refusal means no table, so every call is unknown.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TableError {
    /// Not strict JSON, not the envelope shape, or not canonicalizable.
    Envelope(String),
    /// Signature, key id or hex did not verify.
    Signature,
    /// The table body breaks the schema (unknown, missing or ill-typed field).
    Schema(String),
    /// Older than the pinned minimum version (rollback).
    Rollback { version: u64, min: u64 },
    /// Same version as the pinned table but different content (a fork).
    Fork { version: u64 },
}

/// The table a verifier last accepted: a newer table must have a higher version, or the same
/// version and the same digest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pin {
    pub version: u64,
    pub digest: [u8; 32],
}

/// Largest integer a JSON number may carry here (exact in an f64).
const MAX_INT: f64 = 9_007_199_254_740_991.0;
/// Bounds that keep a hostile table from costing unbounded work per decision.
pub const MAX_STEPS: usize = 8;
pub const MAX_COMPOSITIONS: usize = 256;
pub const MAX_PARTIES: usize = 16;

type Obj = [(String, Value)];
/// A parsed table body: version, tools by key, compositions.
type Body = (u64, BTreeMap<String, EffectEntry>, Vec<Composition>);

fn schema(detail: impl Into<String>) -> TableError {
    TableError::Schema(detail.into())
}

fn object<'v>(v: &'v Value, what: &str) -> Result<&'v Obj, TableError> {
    match v {
        Value::Object(o) => Ok(o),
        _ => Err(schema(format!("{what} is not an object"))),
    }
}

/// Exactly these keys, each once (strict JSON already refuses duplicates).
fn exact_keys(o: &Obj, keys: &[&str], what: &str) -> Result<(), TableError> {
    for (k, _) in o {
        if !keys.contains(&k.as_str()) {
            return Err(schema(format!("{what}: unknown field {k}")));
        }
    }
    for k in keys {
        if !o.iter().any(|(n, _)| n == k) {
            return Err(schema(format!("{what}: missing field {k}")));
        }
    }
    Ok(())
}

fn field<'v>(o: &'v Obj, key: &str) -> Result<&'v Value, TableError> {
    o.iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v)
        .ok_or_else(|| schema(format!("missing field {key}")))
}

fn string(v: &Value, what: &str) -> Result<String, TableError> {
    match v {
        Value::String(s) if valid_name(s) => Ok(s.clone()),
        _ => Err(schema(format!("{what} is not a valid name"))),
    }
}

/// Names are 1..=128 bytes of printable ASCII without `/`, so keys built from them are
/// unambiguous and comparison is exact bytes.
fn valid_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| (0x21..0x7f).contains(&b) && b != b'/')
}

fn uint(v: &Value, what: &str) -> Result<u64, TableError> {
    match v {
        Value::Number(n) => {
            let x = n.get();
            if x.fract() == 0.0 && (0.0..=MAX_INT).contains(&x) {
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                Ok(x as u64)
            } else {
                Err(schema(format!("{what} is not a non-negative integer")))
            }
        }
        _ => Err(schema(format!("{what} is not a number"))),
    }
}

fn boolean(v: &Value, what: &str) -> Result<bool, TableError> {
    match v {
        Value::Bool(b) => Ok(*b),
        _ => Err(schema(format!("{what} is not a boolean"))),
    }
}

fn names(v: &Value, what: &str, max: usize) -> Result<Vec<String>, TableError> {
    let Value::Array(a) = v else {
        return Err(schema(format!("{what} is not an array")));
    };
    if a.len() > max {
        return Err(schema(format!("{what} has more than {max} entries")));
    }
    let mut out = Vec::with_capacity(a.len());
    for x in a {
        let s = string(x, what)?;
        if out.contains(&s) {
            return Err(schema(format!("{what} repeats {s}")));
        }
        out.push(s);
    }
    Ok(out)
}

fn parse_entry(v: &Value, key: &str) -> Result<EffectEntry, TableError> {
    let o = object(v, key)?;
    exact_keys(o, &["class", "floor", "rights", "parties", "tags"], key)?;
    let class = match field(o, "class")? {
        Value::String(s) => Reversibility::parse(s),
        _ => None,
    }
    .ok_or_else(|| {
        schema(format!(
            "{key}: class is not reversible|compensable|irreparable"
        ))
    })?;
    Ok(EffectEntry {
        class,
        floor: boolean(field(o, "floor")?, "floor")?,
        rights: names(field(o, "rights")?, "rights", 64)?
            .into_iter()
            .collect(),
        parties: names(field(o, "parties")?, "parties", MAX_PARTIES)?,
        tags: names(field(o, "tags")?, "tags", 64)?.into_iter().collect(),
    })
}

fn parse_composition(v: &Value, known_tags: &BTreeSet<String>) -> Result<Composition, TableError> {
    let o = object(v, "composition")?;
    exact_keys(o, &["name", "steps", "bind", "window_ms"], "composition")?;
    let name = string(field(o, "name")?, "composition name")?;
    let steps = match field(o, "steps")? {
        Value::Array(a) => {
            let mut s = Vec::with_capacity(a.len());
            for x in a {
                s.push(string(x, "step")?);
            }
            s
        }
        _ => return Err(schema("steps is not an array")),
    };
    if steps.len() < 2 || steps.len() > MAX_STEPS {
        return Err(schema(format!(
            "{name}: a composition has 2..={MAX_STEPS} steps"
        )));
    }
    // A step no tool carries can never match: a typo would silently disable protection.
    if let Some(t) = steps.iter().find(|t| !known_tags.contains(*t)) {
        return Err(schema(format!("{name}: step {t} is no tool's tag")));
    }
    let bind = match field(o, "bind")? {
        Value::String(s) if s == "subject" => Bind::Subject,
        Value::String(s) if s == "session" => Bind::Session,
        _ => return Err(schema(format!("{name}: bind is not subject|session"))),
    };
    let w = uint(field(o, "window_ms")?, "window_ms")?;
    if w == 0 {
        return Err(schema(format!("{name}: window_ms is 0")));
    }
    let window_ms = i64::try_from(w).map_err(|_| schema("window_ms too large"))?;
    Ok(Composition {
        name,
        steps,
        bind,
        window_ms,
    })
}

fn parse_body(body: &Value) -> Result<Body, TableError> {
    let o = object(body, "table")?;
    exact_keys(o, &["v", "version", "tools", "compositions"], "table")?;
    if uint(field(o, "v")?, "v")? != 1 {
        return Err(schema("v is not 1"));
    }
    let version = uint(field(o, "version")?, "version")?;
    let tools_obj = object(field(o, "tools")?, "tools")?;
    let mut tools = BTreeMap::new();
    for (key, v) in tools_obj {
        let mut it = key.split('/');
        let ok = matches!((it.next(), it.next(), it.next()), (Some(s), Some(t), None) if valid_name(s) && valid_name(t));
        if !ok {
            return Err(schema(format!("tool key {key} is not <server>/<tool>")));
        }
        tools.insert(key.clone(), parse_entry(v, key)?);
    }
    let known: BTreeSet<String> = tools
        .values()
        .flat_map(|e| e.tags.iter().cloned())
        .collect();
    let Value::Array(cs) = field(o, "compositions")? else {
        return Err(schema("compositions is not an array"));
    };
    if cs.len() > MAX_COMPOSITIONS {
        return Err(schema("too many compositions"));
    }
    let mut compositions = Vec::with_capacity(cs.len());
    for c in cs {
        let c = parse_composition(c, &known)?;
        if compositions.iter().any(|x: &Composition| x.name == c.name) {
            return Err(schema(format!("composition {} repeated", c.name)));
        }
        compositions.push(c);
    }
    Ok((version, tools, compositions))
}

/// Verify a sealed table: strict JSON envelope `{"table":{...},"kid":"<hex>","sig":"<hex>"}`,
/// strict Ed25519 over the JCS of `table` in domain `effect-table` by `owner` (kid checked
/// first), the exact schema, and `version >= min_version` (anti-rollback: the caller pins
/// the highest version it has accepted).
pub fn verify_table(
    bytes: &[u8],
    owner: &VerifyingKey,
    min_version: u64,
) -> Result<EffectTable, TableError> {
    verify_inner(bytes, owner, min_version, None)
}

/// [`verify_table`] against the last accepted table: refuses an older version and a different
/// table at the same version (`fork`).
pub fn verify_table_pinned(
    bytes: &[u8],
    owner: &VerifyingKey,
    pin: &Pin,
) -> Result<EffectTable, TableError> {
    verify_inner(bytes, owner, pin.version, Some(pin))
}

fn verify_inner(
    bytes: &[u8],
    owner: &VerifyingKey,
    min_version: u64,
    pin: Option<&Pin>,
) -> Result<EffectTable, TableError> {
    let env = parse_strict(bytes).map_err(|e| TableError::Envelope(e.code().to_string()))?;
    let o = object(&env, "envelope").map_err(|_| TableError::Envelope("not an object".into()))?;
    exact_keys(o, &["table", "kid", "sig"], "envelope").map_err(|e| match e {
        TableError::Schema(s) => TableError::Envelope(s),
        other => other,
    })?;
    let (Ok(Value::String(kid)), Ok(Value::String(sig))) = (field(o, "kid"), field(o, "sig"))
    else {
        return Err(TableError::Envelope("kid and sig must be strings".into()));
    };
    let body = field(o, "table").map_err(|_| TableError::Envelope("no table".into()))?;
    let jcs = to_jcs(body).map_err(|e| TableError::Envelope(e.code().to_string()))?;
    let kid = Kid::from_hex(kid).map_err(|_| TableError::Signature)?;
    let sig = Signature::from_hex(sig).map_err(|_| TableError::Signature)?;
    owner
        .verify_with_kid(Domain::EffectTable, &jcs, &sig, &kid)
        .map_err(|_| TableError::Signature)?;
    let (version, tools, compositions) = parse_body(body)?;
    if version < min_version {
        return Err(TableError::Rollback {
            version,
            min: min_version,
        });
    }
    let digest: [u8; 32] = Sha256::digest(&jcs).into();
    if let Some(pin) = pin {
        if version < pin.version {
            return Err(TableError::Rollback {
                version,
                min: pin.version,
            });
        }
        if version == pin.version && digest != pin.digest {
            return Err(TableError::Fork { version });
        }
    }
    Ok(EffectTable {
        version,
        tools,
        compositions,
        digest,
    })
}

/// Seal a table body (any JSON text) with the owner's key. Checks the schema first, so a
/// sealed table always verifies.
pub fn seal_table(table_json: &[u8], key: &SigningKey) -> Result<Vec<u8>, TableError> {
    let body = parse_strict(table_json).map_err(|e| TableError::Envelope(e.code().to_string()))?;
    parse_body(&body)?;
    let jcs = to_jcs(&body).map_err(|e| TableError::Envelope(e.code().to_string()))?;
    let sig = key.sign(Domain::EffectTable, &jcs);
    let env = Value::Object(alloc::vec![
        ("table".into(), body),
        (
            "kid".into(),
            Value::String(key.verifying_key().kid().to_hex())
        ),
        ("sig".into(), Value::String(sig.to_hex())),
    ]);
    to_jcs(&env).map_err(|e| TableError::Envelope(e.code().to_string()))
}

impl EffectTable {
    pub fn version(&self) -> u64 {
        self.version
    }

    /// What to pin after accepting this table.
    pub fn pin(&self) -> Pin {
        Pin {
            version: self.version,
            digest: self.digest,
        }
    }

    /// SHA-256 of the JCS of the signed body: what a decision records as the table it used.
    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }

    pub fn compositions(&self) -> &[Composition] {
        &self.compositions
    }

    /// Exact lookup. A server or tool name that is not a valid name (contains `/`, space,
    /// control or non-ASCII bytes, is empty or too long) is never found, so no two
    /// `(server, tool)` pairs share a key and no normalization can map one call onto another
    /// call's entry.
    pub fn lookup(&self, server: &str, tool: &str) -> Option<&EffectEntry> {
        if !valid_name(server) || !valid_name(tool) {
            return None;
        }
        self.tools.get(&format!("{server}/{tool}"))
    }
}
