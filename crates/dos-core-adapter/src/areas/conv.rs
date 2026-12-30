//! Shared helpers for the areas that run crates built on `serde_json`: conversion
//! between the runner's [`Json`] and `serde_json::Value` through text (numbers keep
//! their lexeme), and panic-free base64.

use base64::Engine;
use base64::alphabet::STANDARD as ALPHABET;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use dos_conformance::json::{self, Json};
use serde_json::Value;

pub fn invalid() -> dos_conformance::protocol::Output {
    dos_conformance::protocol::Output::Error("invalid_input".into())
}

/// The runner's value as a `serde_json` value; `None` when it has no such form
/// (for example a lone surrogate in a string).
pub fn to_serde(j: &Json) -> Option<Value> {
    serde_json::from_str(&json::write(j)).ok()
}

/// A `serde_json` value as the runner's value.
pub fn from_serde(v: &Value) -> Option<Json> {
    json::parse(&serde_json::to_string(v).ok()?).ok()
}

fn engine() -> GeneralPurpose {
    GeneralPurpose::new(
        &ALPHABET,
        GeneralPurposeConfig::new()
            .with_decode_padding_mode(DecodePaddingMode::Indifferent)
            .with_decode_allow_trailing_bits(true),
    )
}

pub fn b64_decode(s: &str) -> Option<Vec<u8>> {
    engine().decode(s).ok()
}

pub fn b64_encode(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}
