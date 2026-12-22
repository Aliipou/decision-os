//! What the person sees: a text rendered deterministically from the canonical request, the
//! typed disclosure manifest and the consent terms. Nothing else is an input: no model output,
//! no requester prose, no locale, no clock. The kernel recomputes this rendering at decision
//! time and requires its SHA-256 to equal the digest in the signed record, so what the person
//! signed is what they saw (WYSIWYS).
//!
//! Every string that comes from the request (actor, capability, purpose, labels, reference,
//! payload keys and values) is shown as a quoted literal in which every character outside
//! printable ASCII is escaped (`\u{202E}`, `\u{000A}`), and so are the quote and backslash. So a request
//! cannot inject a line, hide text with a bidi override, or imitate the kernel's own
//! sentences. Legibility bound: if the rendering would exceed [`MAX_LINES`], [`MAX_BYTES`],
//! [`MAX_LITERAL_CHARS`] per literal or [`MAX_DEPTH`] of payload nesting, it is refused, never
//! truncated: nothing the person could not read can be consented to.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write;

use dos_core::canon::{Value, to_jcs};

use crate::disclosure::Disclosure;
use crate::error::Refusal;
use crate::record::{Binding, Consent};
use crate::request::{Canonical, sha256_hex};

pub const MAX_LINES: usize = 80;
pub const MAX_BYTES: usize = 8192;
pub const MAX_LITERAL_CHARS: usize = 200;
pub const MAX_DEPTH: usize = 4;

/// The rendered text and its digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rendering {
    pub text: String,
    /// Lowercase hex SHA-256 of `text` (UTF-8).
    pub digest: String,
}

/// The parts of a consent the person is shown (everything but the rendering digest itself,
/// the issue time and the nonce).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Terms<'a> {
    pub person: &'a str,
    pub standing: bool,
    pub right_class: &'static str,
    pub since_ms: i64,
    pub until_ms: i64,
    pub max_uses: u64,
    pub at_will: bool,
    pub settlement: &'static str,
    pub manifest_digest: &'a str,
}

impl<'a> Terms<'a> {
    pub fn of(c: &'a Consent) -> Terms<'a> {
        Terms {
            person: &c.person,
            standing: matches!(c.binding, Binding::Standing { .. }),
            right_class: c.right_class.code(),
            since_ms: c.since_ms,
            until_ms: c.until_ms,
            max_uses: c.max_uses,
            at_will: c.termination.at_will,
            settlement: c.termination.settlement.code(),
            manifest_digest: &c.manifest,
        }
    }
}

/// Quoted literal with every non-printable-ASCII character escaped. Refuses over-long input.
pub fn literal(s: &str) -> Result<String, Refusal> {
    if s.chars().count() > MAX_LITERAL_CHARS {
        return Err(Refusal::Illegible);
    }
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            ' '..='~' => out.push(ch),
            _ => {
                let _ = write!(out, "\\u{{{:04X}}}", u32::from(ch));
            }
        }
    }
    out.push('"');
    Ok(out)
}

/// UTC civil date and time of a Unix millisecond timestamp (proleptic Gregorian).
pub fn utc(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    alloc::format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC ({ms} ms)",
        sod / 3600,
        (sod % 3600) / 60,
        sod % 60
    )
}

/// Keys in JCS order (UTF-16 code units).
fn sorted(obj: &[(String, Value)]) -> Vec<&(String, Value)> {
    let mut v: Vec<&(String, Value)> = obj.iter().collect();
    v.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
    v
}

fn scalar(v: &Value) -> Result<String, Refusal> {
    match v {
        Value::Null => Ok("null".to_string()),
        Value::Bool(b) => Ok(if *b { "true" } else { "false" }.to_string()),
        Value::Number(_) => to_jcs(v)
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
            .ok_or(Refusal::MalformedRequest),
        Value::String(s) => literal(s),
        Value::Array(_) | Value::Object(_) => Err(Refusal::MalformedRequest),
    }
}

fn payload_lines(
    path: &str,
    v: &Value,
    depth: usize,
    out: &mut Vec<String>,
) -> Result<(), Refusal> {
    if out.len() > MAX_LINES {
        return Err(Refusal::Illegible);
    }
    match v {
        Value::Object(obj) if obj.is_empty() => out.push(alloc::format!("  {path} = {{}}")),
        Value::Array(a) if a.is_empty() => out.push(alloc::format!("  {path} = []")),
        Value::Object(obj) => {
            if depth >= MAX_DEPTH {
                return Err(Refusal::Illegible);
            }
            for (k, x) in sorted(obj) {
                let p = alloc::format!("{path}.{}", literal(k)?);
                payload_lines(&p, x, depth + 1, out)?;
            }
        }
        Value::Array(a) => {
            if depth >= MAX_DEPTH {
                return Err(Refusal::Illegible);
            }
            for (i, x) in a.iter().enumerate() {
                let p = alloc::format!("{path}[{i}]");
                payload_lines(&p, x, depth + 1, out)?;
            }
        }
        _ => out.push(alloc::format!("  {path} = {}", scalar(v)?)),
    }
    Ok(())
}

fn amount(minor: u64, currency: &str) -> String {
    alloc::format!("{minor} minor units of {currency}")
}

/// Renders the consent screen for `req` under `terms` with manifest `m`.
pub fn render(req: &Canonical, terms: &Terms<'_>, m: &Disclosure) -> Result<Rendering, Refusal> {
    if !m.well_formed() {
        return Err(Refusal::ManifestMismatch);
    }
    let mut l: Vec<String> = Vec::new();
    l.push("DECISION OS CONSENT v1".to_string());
    l.push(alloc::format!("You: {}", literal(terms.person)?));
    if terms.standing {
        l.push("Kind: STANDING consent: the same call, repeated, within the term below".into());
        l.push(alloc::format!("Scope fingerprint: {}", req.scope));
    } else {
        l.push("Kind: this one action only, once".into());
        l.push(alloc::format!("Action fingerprint: {}", req.fingerprint));
    }
    l.push(alloc::format!("Acting agent: {}", literal(&req.actor)?));
    l.push(alloc::format!("Capability: {}", literal(&req.capability)?));
    l.push(alloc::format!("Purpose: {}", literal(&req.purpose)?));
    if req.labels.is_empty() {
        l.push("Data labels: none".into());
    } else {
        let mut ls = Vec::new();
        for x in &req.labels {
            ls.push(literal(x)?);
        }
        l.push(alloc::format!("Data labels: {}", ls.join(", ")));
    }
    if terms.standing {
        l.push("Reference: any".into());
    } else {
        l.push(alloc::format!("Reference: {}", literal(&req.action_ref)?));
    }
    l.push("Payload:".into());
    payload_lines("payload", &req.payload, 0, &mut l)?;
    l.push(alloc::format!("Right class: {}", terms.right_class));
    l.push(alloc::format!("Valid from: {}", utc(terms.since_ms)));
    l.push(alloc::format!(
        "Valid until (exclusive): {}",
        utc(terms.until_ms)
    ));
    l.push(alloc::format!("Uses at most: {}", terms.max_uses));
    if terms.at_will {
        l.push(
            "Termination: you may revoke at any time; revocation applies to future uses only"
                .into(),
        );
    } else {
        l.push("Termination: NOT REVOCABLE (refused: the right to revoke is inalienable)".into());
    }
    l.push(alloc::format!(
        "Settlement on termination: {}",
        terms.settlement
    ));
    l.push(alloc::format!("Requester: {}", literal(&m.requester)?));
    l.push(alloc::format!(
        "Requester attests this disclosure is complete: {}",
        if m.complete { "yes" } else { "NO" }
    ));
    l.push("Material risks:".into());
    if m.risks.is_empty() {
        l.push("  none declared".into());
    }
    for r in &m.risks {
        let bound = match (&r.max_loss_minor, &r.currency) {
            (Some(n), Some(c)) => alloc::format!("worst case {}", amount(*n, c)),
            _ => "no stated bound".to_string(),
        };
        l.push(alloc::format!("  - {} ({bound})", r.code.code()));
    }
    l.push("Deferred costs:".into());
    if m.costs.is_empty() {
        l.push("  none declared".into());
    }
    for c in &m.costs {
        l.push(alloc::format!(
            "  - {} due {} to {}",
            amount(c.amount_minor, &c.currency),
            utc(c.due_ms),
            literal(&c.payee)?
        ));
    }
    l.push("Coupled obligations:".into());
    if m.obligations.is_empty() {
        l.push("  none declared".into());
    }
    for o in &m.obligations {
        let until = o.until_ms.map_or("NO END DATE".to_string(), |t| {
            alloc::format!("until {}", utc(t))
        });
        l.push(alloc::format!(
            "  - {} with {} {until}",
            o.code.code(),
            literal(&o.counterparty)?
        ));
    }
    l.push(alloc::format!(
        "Disclosure digest: {}",
        terms.manifest_digest
    ));
    if l.len() > MAX_LINES {
        return Err(Refusal::Illegible);
    }
    let mut text = l.join("\n");
    text.push('\n');
    if text.len() > MAX_BYTES {
        return Err(Refusal::Illegible);
    }
    let digest = sha256_hex(text.as_bytes());
    Ok(Rendering { text, digest })
}
