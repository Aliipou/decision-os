//! Replays every vector in `conformance/vectors/fingerprint/` through
//! `dos_core::fingerprint::view` (E13.2: the one fingerprint definition).
//! The vectors come from conformance/gen/fingerprint_from_oracle.py (oracle plus an
//! independent spec model). Rust is checked against `expected`, never `oracle_expected`.

use std::path::{Path, PathBuf};

use dos_core::canon::parse_strict;
use dos_core::fingerprint::{FingerprintError, view};
use serde_json::Value;

/// The suite must not pass by being empty or truncated.
const MIN_VECTORS: usize = 64;

fn vector_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../conformance/vectors/fingerprint")
}

fn str_field<'a>(v: &'a Value, key: &str) -> Result<&'a str, String> {
    v.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing string field {key}"))
}

/// The same mapping as the PEP (rows 11 and 12 of design/pep.md) and the adapter.
fn answer(action_json: &str) -> (&'static str, String) {
    let Ok(action) = parse_strict(action_json.as_bytes()) else {
        return ("error", "malformed_action".into());
    };
    match view(&action) {
        Ok(v) => ("ok", v.binding),
        Err(FingerprintError::Malformed) => ("error", "malformed_action".into()),
        Err(FingerprintError::Ambiguous) => ("error", "ambiguous_action".into()),
    }
}

fn check(path: &Path) -> Result<(), String> {
    let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    let case: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .ok_or("bad file name")?;
    if case.get("v").and_then(Value::as_u64) != Some(1) {
        return Err("v must be 1".into());
    }
    if str_field(&case, "area")? != "fingerprint" {
        return Err("area must be fingerprint".into());
    }
    if str_field(&case, "name")? != stem {
        return Err("name must equal the file name".into());
    }
    let input = case.get("input").ok_or("missing input")?;
    if str_field(input, "op")? != "fingerprint" {
        return Err("op must be fingerprint".into());
    }
    let expected = case
        .get("expected")
        .and_then(Value::as_object)
        .ok_or("expected must be an object")?;
    if expected.len() != 1 {
        return Err("expected must have exactly one key".into());
    }
    let (want_key, want) = expected
        .iter()
        .next()
        .and_then(|(k, v)| v.as_str().map(|s| (k.as_str(), s)))
        .ok_or("expected value must be a string")?;
    let (got_key, got) = answer(str_field(input, "action_json")?);
    if got_key != want_key || got != want {
        return Err(format!("got {got_key}:{got}, expected {want_key}:{want}"));
    }
    Ok(())
}

#[test]
fn every_fingerprint_vector_passes() -> Result<(), String> {
    let mut paths: Vec<PathBuf> = std::fs::read_dir(vector_dir())
        .map_err(|e| format!("{}: {e}", vector_dir().display()))?
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    paths.sort();
    let mut failures = Vec::new();
    for p in &paths {
        if let Err(e) = check(p) {
            failures.push(format!("{}: {e}", p.display()));
        }
    }
    assert!(
        failures.is_empty(),
        "failing vectors:\n{}",
        failures.join("\n")
    );
    assert!(
        paths.len() >= MIN_VECTORS,
        "only {} vectors found, expected at least {MIN_VECTORS}",
        paths.len()
    );
    Ok(())
}
