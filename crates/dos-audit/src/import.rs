//! Signed import manifest and the one-time migration of an oracle (Python) log into a
//! signed Rust log (ESCALATION.md E10, E-A3; design/e10-audit.md).
//!
//! Manifest: one JCS line `{entries, kid, kind: "dos-audit-import", sig, source_head,
//! source_sha256}`, Ed25519 under `Domain::AuditHead` over the JCS without `sig`. As a trust
//! root for `--python-compat` it pins the oracle log's head `(entries - 1, source_head)`.

use std::fmt;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use dos_core::canon::{self, Value};
use dos_core::sign::{Domain, Kid, Signature, SigningKey, VerifyingKey, hex_encode};
use dos_core::store::{AuditSink as _, KeyStore};

use crate::anchor::{Head, own_key};
use crate::config::AnchorConfig;
use crate::entry::{RESERVED, field, seq_value, sha256_hex, str_field, without};
use crate::sink::FileSink;
use crate::verify::{VerifyError, VerifyErrorKind, VerifyOptions, verify_bytes};

const KIND: &str = "dos-audit-import";

/// What a migration vouches for: the oracle log's length, head hash and file hash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportManifest {
    pub entries: u64,
    pub source_head: String,
    pub source_sha256: String,
}

fn unsigned_members(
    kid: &str,
    m: &ImportManifest,
) -> Result<Vec<(String, Value)>, canon::CanonError> {
    Ok(vec![
        ("entries".into(), seq_value(m.entries)?),
        ("kid".into(), Value::String(kid.into())),
        ("kind".into(), Value::String(KIND.into())),
        ("source_head".into(), Value::String(m.source_head.clone())),
        (
            "source_sha256".into(),
            Value::String(m.source_sha256.clone()),
        ),
    ])
}

/// The signed manifest line (no trailing newline).
pub fn sign_import_manifest(key: &SigningKey, m: &ImportManifest) -> Option<Vec<u8>> {
    let kid = key.kid().to_hex();
    let mut members = unsigned_members(&kid, m).ok()?;
    let payload = canon::to_jcs(&Value::Object(members.clone())).ok()?;
    let sig = key.sign(Domain::AuditHead, &payload);
    members.push(("sig".into(), Value::String(hex_encode(&sig.to_bytes()))));
    canon::to_jcs(&Value::Object(members)).ok()
}

/// Reads and verifies a manifest file; returns the oracle head it pins.
pub fn read_import_manifest(
    path: &Path,
    keys: &dyn KeyStore,
    now_unix_ms: i64,
) -> Result<Head, VerifyError> {
    let e = |kind| VerifyError { line: None, kind };
    let bytes = fs::read(path).map_err(|_| e(VerifyErrorKind::AnchorMissing))?;
    let bad = || e(VerifyErrorKind::AnchorInvalid);
    let text = bytes.strip_suffix(b"\n").unwrap_or(&bytes);
    let Value::Object(m) = canon::parse_strict(text).map_err(|_| bad())? else {
        return Err(bad());
    };
    if m.len() != 6 || str_field(&m, "kind") != Some(KIND) {
        return Err(bad());
    }
    let entries = match field(&m, "entries") {
        Some(Value::Number(n)) if n.get() >= 1.0 && n.get().fract() == 0.0 => n.get() as u64,
        _ => return Err(bad()),
    };
    let manifest = ImportManifest {
        entries,
        source_head: str_field(&m, "source_head").ok_or_else(bad)?.to_string(),
        source_sha256: str_field(&m, "source_sha256").ok_or_else(bad)?.to_string(),
    };
    let kid_hex = str_field(&m, "kid").ok_or_else(bad)?;
    let sig = Signature::from_hex(str_field(&m, "sig").ok_or_else(bad)?).map_err(|_| bad())?;
    let key = keys
        .verifying_key(kid_hex, now_unix_ms)
        .map_err(|_| e(VerifyErrorKind::Io))?
        .ok_or_else(|| e(VerifyErrorKind::UnknownKey))?;
    let key = VerifyingKey::from_bytes(&key).map_err(|_| bad())?;
    let kid = Kid::from_hex(kid_hex).map_err(|_| bad())?;
    let payload = canon::to_jcs(&Value::Object(
        unsigned_members(kid_hex, &manifest).map_err(|_| bad())?,
    ))
    .map_err(|_| bad())?;
    key.verify_with_kid(Domain::AuditHead, &payload, &sig, &kid)
        .map_err(|_| e(VerifyErrorKind::BadSignature))?;
    Ok(Head {
        seq: manifest.entries - 1,
        entry_hash: manifest.source_head,
    })
}

#[derive(Debug)]
pub enum MigrateError {
    /// The oracle log does not verify (compat mode) or is empty.
    Source(String),
    /// `--out`, its anchor or its manifest already exists and is not empty.
    OutputExists,
    Config(String),
    /// Writing the new log failed; partial output was removed.
    Write(String),
}

impl fmt::Display for MigrateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MigrateError::Source(s) => write!(f, "the oracle log does not verify: {s}"),
            MigrateError::OutputExists => {
                f.write_str("the output log, its anchor or its manifest already exists")
            }
            MigrateError::Config(s) => write!(f, "anchor configuration: {s}"),
            MigrateError::Write(s) => write!(f, "writing the new log failed: {s}"),
        }
    }
}

impl std::error::Error for MigrateError {}

fn suffixed(p: &Path, s: &str) -> PathBuf {
    let mut o = p.as_os_str().to_os_string();
    o.push(s);
    PathBuf::from(o)
}

/// The manifest path for a migrated log: `<out>.import.json`.
pub fn manifest_path(out: &Path) -> PathBuf {
    suffixed(out, ".import.json")
}

/// Converts a verified oracle log into a signed, anchored Rust log at `out`: an `import`
/// record (source hash, length, head) followed by every oracle entry's own fields. Writes
/// the signed manifest to `<out>.import.json`. Refuses an oracle log that does not verify in
/// compat mode (unsigned allowed, chain and hashes checked; signed entries must be by this
/// key) and an existing output. On a write failure the partial output is removed.
pub fn migrate_oracle_log(
    src: &Path,
    out: &Path,
    secret: &[u8; 32],
    cfg: &AnchorConfig,
) -> Result<ImportManifest, MigrateError> {
    let key = SigningKey::from_bytes(secret);
    let bytes = fs::read(src).map_err(|e| MigrateError::Source(e.to_string()))?;
    let keys = own_key(&key);
    let opts = VerifyOptions {
        keys: &keys,
        now_unix_ms: 0,
        python_compat: true,
        anchor: None,
    };
    let v = verify_bytes(&bytes, &opts).map_err(|e| MigrateError::Source(e.to_string()))?;
    let head = v
        .head
        .ok_or_else(|| MigrateError::Source("empty log".into()))?;
    let manifest = ImportManifest {
        entries: v.entries,
        source_head: head.entry_hash,
        source_sha256: sha256_hex(&bytes),
    };
    let anchor = suffixed(out, ".anchor");
    let mpath = manifest_path(out);
    let nonempty = |p: &Path| fs::metadata(p).is_ok_and(|m| m.len() > 0);
    if nonempty(out) || anchor.exists() || mpath.exists() {
        return Err(MigrateError::OutputExists);
    }
    cfg.check()
        .map_err(|e| MigrateError::Config(e.to_string()))?;
    let line = sign_import_manifest(&key, &manifest)
        .ok_or_else(|| MigrateError::Write("manifest".into()))?;
    let result = (|| -> Result<(), String> {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&mpath)
            .map_err(|e| e.to_string())?;
        f.write_all(&line).map_err(|e| e.to_string())?;
        f.write_all(b"\n").map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
        let sink = FileSink::open_configured(out, secret, cfg).map_err(|e| e.code().to_string())?;
        let record = canon::to_jcs(&Value::Object(vec![
            ("kind".into(), Value::String(KIND.into())),
            (
                "source_entries".into(),
                seq_value(manifest.entries).map_err(|_| "entries")?,
            ),
            (
                "source_head".into(),
                Value::String(manifest.source_head.clone()),
            ),
            (
                "source_sha256".into(),
                Value::String(manifest.source_sha256.clone()),
            ),
        ]))
        .map_err(|_| "record")?;
        sink.append(&record).map_err(|e| e.code().to_string())?;
        for (i, l) in bytes.split(|b| *b == b'\n').enumerate() {
            if l.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            let Ok(Value::Object(m)) = canon::parse_strict(l) else {
                return Err(format!("line {i} is not an object"));
            };
            let content = canon::to_jcs(&Value::Object(without(&m, &RESERVED)))
                .map_err(|_| format!("line {i}"))?;
            sink.append(&content)
                .map_err(|e| format!("line {i}: {}", e.code()))?;
        }
        Ok(())
    })();
    if let Err(e) = result {
        for p in [out.to_path_buf(), anchor, mpath, out.with_extension("lock")] {
            let _ = fs::remove_file(p);
        }
        return Err(MigrateError::Write(e));
    }
    Ok(manifest)
}
