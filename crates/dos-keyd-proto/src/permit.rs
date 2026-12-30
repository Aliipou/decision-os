//! The one-shot permit keyd issues for an allowed TOOL_CALL (decision D-05) and the executor
//! runs. It is the JCS object
//!
//! ```text
//! {"action":<action object>,"decision":<decision object>,"hints":[<string>...],
//!  "signature":<128 lowercase hex>,"token_id":<32 lowercase hex>}
//! ```
//!
//! `action` and `decision` are the exact JCS objects the kernel produced (JCS is idempotent, so
//! re-encoding a member gives back the signed bytes). Nothing in it is trusted by the executor
//! except through the PEP: the signature under keyd's pinned key, the binding of the action to
//! the decision, the expiry, the context digest over `hints`, and the one-time spend at keyd.

use dos_core::canon::{Value, parse_strict, to_jcs};

/// Most hints a permit carries, and the longest one.
pub const MAX_HINTS: usize = 16;
pub const MAX_HINT: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Permit {
    /// JCS bytes of the action.
    pub action: Vec<u8>,
    /// JCS bytes of the signed decision.
    pub decision: Vec<u8>,
    pub hints: Vec<String>,
    pub signature: String,
    pub token_id: String,
}

fn lower_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn hint_ok(h: &str) -> bool {
    (1..=MAX_HINT).contains(&h.len()) && h.bytes().all(|b| b.is_ascii_graphic())
}

impl Permit {
    /// The permit's JCS bytes. `Err` if a member is malformed.
    pub fn to_jcs(&self) -> Result<Vec<u8>, String> {
        if !lower_hex(&self.signature, 128) || !lower_hex(&self.token_id, 32) {
            return Err("bad signature or token id".into());
        }
        if self.hints.len() > MAX_HINTS || !self.hints.iter().all(|h| hint_ok(h)) {
            return Err("bad hints".into());
        }
        let object = |b: &[u8]| match parse_strict(b) {
            Ok(v @ Value::Object(_)) => Ok(v),
            _ => Err("member is not an object".to_owned()),
        };
        let v = Value::Object(vec![
            ("action".into(), object(&self.action)?),
            ("decision".into(), object(&self.decision)?),
            (
                "hints".into(),
                Value::Array(
                    self.hints
                        .iter()
                        .map(|h| Value::String(h.clone()))
                        .collect(),
                ),
            ),
            ("signature".into(), Value::String(self.signature.clone())),
            ("token_id".into(), Value::String(self.token_id.clone())),
        ]);
        to_jcs(&v).map_err(|e| e.to_string())
    }

    /// Parses a permit: exactly the five members, each well-formed, and the bytes canonical.
    pub fn parse(bytes: &[u8]) -> Result<Permit, String> {
        let Ok(Value::Object(members)) = parse_strict(bytes) else {
            return Err("permit is not a JSON object".into());
        };
        let (mut action, mut decision, mut hints, mut signature, mut token_id) =
            (None, None, None, None, None);
        for (k, v) in members {
            match (k.as_str(), v) {
                ("action", v @ Value::Object(_)) if action.is_none() => {
                    action = Some(to_jcs(&v).map_err(|e| e.to_string())?);
                }
                ("decision", v @ Value::Object(_)) if decision.is_none() => {
                    decision = Some(to_jcs(&v).map_err(|e| e.to_string())?);
                }
                ("hints", Value::Array(a)) if hints.is_none() => {
                    let mut out = Vec::with_capacity(a.len());
                    for h in a {
                        match h {
                            Value::String(s) => out.push(s),
                            _ => return Err("hint is not a string".into()),
                        }
                    }
                    hints = Some(out);
                }
                ("signature", Value::String(s)) if signature.is_none() => signature = Some(s),
                ("token_id", Value::String(s)) if token_id.is_none() => token_id = Some(s),
                (k, _) => return Err(format!("unexpected or malformed member {k}")),
            }
        }
        let p = Permit {
            action: action.ok_or("no action")?,
            decision: decision.ok_or("no decision")?,
            hints: hints.ok_or("no hints")?,
            signature: signature.ok_or("no signature")?,
            token_id: token_id.ok_or("no token_id")?,
        };
        // Canonical: the same permit has one spelling.
        if p.to_jcs()? != bytes {
            return Err("permit is not canonical".into());
        }
        Ok(p)
    }

    /// The token id as 16 bytes (for SPEND).
    pub fn token_bytes(&self) -> Option<[u8; 16]> {
        token_bytes(&self.token_id)
    }
}

/// 32 lowercase hex digits to 16 bytes.
pub fn token_bytes(hex: &str) -> Option<[u8; 16]> {
    if !lower_hex(hex, 32) {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, slot) in out.iter_mut().enumerate() {
        let pair = hex.get(2 * i..2 * i + 2)?;
        *slot = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(out)
}

/// 16 bytes to 32 lowercase hex digits.
pub fn token_hex(b: &[u8; 16]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
