//! A signing kernel and trusted stores to drive the real `dos_pep::Pep` (crash matrix).
//! Same decision shape as crates/dos-pep/tests/common (copied, not imported: test code
//! of another crate cannot be linked).

use dos_core::canon::{Value, canonicalize, parse_strict};
use dos_core::sign::{Domain, SigningKey, hex_encode};
use dos_core::store::{KeyStore, RevocationSource, StoreError};
use sha2::{Digest, Sha256};

pub const ISSUED: i64 = 1_000;
pub const EXPIRES: i64 = 10_000;
pub const NOW: i64 = 5_000;
pub const ACTION: &str = r#"{"actor":"alice","tool":"send","action_purpose":"support","data_labels":["b","a"],"nonce":"n1","payload":{"to":"x","amt":5}}"#;

pub fn sha_hex(bytes: &[u8]) -> String {
    hex_encode(&Sha256::digest(bytes))
}

/// The PEP's audit `token_digest` of a token id.
pub fn token_digest(token: &str) -> String {
    sha_hex(token.as_bytes())
}

pub fn signing_key() -> SigningKey {
    SigningKey::from_bytes(&[7u8; 32])
}

fn std_binding() -> Result<String, String> {
    let s = r#"{"action_purpose":"support","action_ref":"n1","actor":"alice","capability":"tool:send","data_labels":["a","b"],"payload":{"amt":5,"to":"x"}}"#;
    Ok(sha_hex(
        &canonicalize(s.as_bytes()).map_err(|e| format!("{e:?}"))?,
    ))
}

/// An ALLOW decision for `token` expiring at `expires`, and its signature.
pub fn decision(token: &str, expires: i64) -> Result<(Vec<u8>, String), String> {
    let sk = signing_key();
    let json = format!(
        r#"{{"v":1,"kid":"{}","verdict":"ALLOW","action_ref":"n1","action_binding":"{}","issued_at_ms":{ISSUED},"capability":"tool:send","token_id":"{token}","token_expires_at_ms":{expires},"reason":"ok"}}"#,
        sk.kid().to_hex(),
        std_binding()?
    );
    let jcs = canonicalize(json.as_bytes()).map_err(|e| format!("{e:?}"))?;
    let sig = sk.sign(Domain::Decision, &jcs).to_hex();
    Ok((json.into_bytes(), sig))
}

/// Trusts exactly the fixture key.
pub struct TrustOne {
    kid: String,
    key: [u8; 32],
}

impl Default for TrustOne {
    fn default() -> Self {
        let sk = signing_key();
        TrustOne {
            kid: sk.kid().to_hex(),
            key: sk.verifying_key().to_bytes(),
        }
    }
}

impl KeyStore for TrustOne {
    fn verifying_key(&self, kid: &str, _now: i64) -> Result<Option<[u8; 32]>, StoreError> {
        Ok((kid == self.kid).then_some(self.key))
    }
}

/// Nothing is revoked.
pub struct NoRevocations;

impl RevocationSource for NoRevocations {
    fn any_revoked(&self, _ids: &[String], _now: i64) -> Result<bool, StoreError> {
        Ok(false)
    }
    fn min_epoch(&self, _root: &str) -> Result<u64, StoreError> {
        Ok(0)
    }
}

/// Parse an audit log file's bytes into entries (complete lines only; a torn last line
/// is ignored, as `FileSink::repair_torn_tail` would remove it).
pub fn audit_entries(bytes: &[u8]) -> Result<Vec<Value>, String> {
    let complete = match bytes.iter().rposition(|b| *b == b'\n') {
        Some(i) => bytes.get(..=i).unwrap_or(&[]),
        None => &[],
    };
    complete
        .split(|b| *b == b'\n')
        .filter(|l| !l.is_empty())
        .map(|l| parse_strict(l).map_err(|e| format!("audit line: {e:?}")))
        .collect()
}

/// A string field of an object entry.
pub fn field<'a>(e: &'a Value, k: &str) -> Option<&'a str> {
    match e {
        Value::Object(f) => f.iter().find(|(n, _)| n == k).and_then(|(_, v)| match v {
            Value::String(s) => Some(s.as_str()),
            _ => None,
        }),
        _ => None,
    }
}

/// A boolean field of an object entry.
pub fn bool_field(e: &Value, k: &str) -> Option<bool> {
    match e {
        Value::Object(f) => f.iter().find(|(n, _)| n == k).and_then(|(_, v)| match v {
            Value::Bool(b) => Some(*b),
            _ => None,
        }),
        _ => None,
    }
}
