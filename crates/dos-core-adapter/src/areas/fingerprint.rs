//! The `fingerprint` area (E13.2, design/e13-pep.md): `{"op":"fingerprint","action_json": s}`
//! -> `{"ok": "<64 hex>"}` from `dos_core::fingerprint::view`, or the PEP's refusal codes
//! `malformed_action` / `ambiguous_action`. The action travels as text so the runner's
//! re-serialization cannot change it (`1.0` stays `1.0`, a duplicate key reaches the parser).

use dos_conformance::json::Json;
use dos_conformance::protocol::{Output, exact_keys};
use dos_core::canon::parse_strict;
use dos_core::fingerprint::{FingerprintError, view};

fn invalid() -> Output {
    Output::Error("invalid_input".into())
}

pub fn handle(input: &Json) -> Output {
    if exact_keys(input, &["op", "action_json"]).is_err() {
        return invalid();
    }
    match input.get("op").and_then(Json::as_string) {
        Some(op) if op == "fingerprint" => {}
        Some(_) => return Output::Error("unknown_op".into()),
        None => return invalid(),
    }
    let Some(text) = input.get("action_json").and_then(Json::as_string) else {
        return invalid();
    };
    let Ok(action) = parse_strict(text.as_bytes()) else {
        return Output::Error("malformed_action".into());
    };
    match view(&action) {
        Ok(v) => Output::Ok(Json::str(&v.binding)),
        Err(FingerprintError::Malformed) => Output::Error("malformed_action".into()),
        Err(FingerprintError::Ambiguous) => Output::Error("ambiguous_action".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::handle;
    use dos_conformance::json::{Json, parse};
    use dos_conformance::protocol::Output;

    fn run(s: &str) -> Output {
        handle(&parse(s).unwrap_or(Json::Null))
    }

    #[test]
    fn fingerprints_and_refuses() {
        // pep-test-action vector (also the dos-pep test ACTION)
        assert_eq!(
            run(
                r#"{"op":"fingerprint","action_json":"{\"actor\":\"alice\",\"tool\":\"send\",\"action_purpose\":\"support\",\"data_labels\":[\"b\",\"a\"],\"nonce\":\"n1\",\"payload\":{\"to\":\"x\",\"amt\":5}}"}"#
            ),
            Output::Ok(Json::str(
                "35d03363a776a36f3ae8c0ca7d90178f51f48bd876d733a7081c4e3b70b45a15"
            ))
        );
        assert_eq!(
            run(r#"{"op":"fingerprint","action_json":"{"}"#),
            Output::Error("malformed_action".into())
        );
        assert_eq!(
            run(r#"{"op":"fingerprint","action_json":"{\"a\":1,\"a\":2}"}"#),
            Output::Error("malformed_action".into())
        );
        assert_eq!(
            run(
                r#"{"op":"fingerprint","action_json":"{\"capability\":\"tool:x\",\"tool\":\"y\"}"}"#
            ),
            Output::Error("ambiguous_action".into())
        );
    }

    #[test]
    fn wrong_shape_is_invalid_input() {
        for bad in [
            r#"{}"#,
            r#"{"op":"fingerprint"}"#,
            r#"{"action_json":"{}"}"#,
            r#"{"op":"fingerprint","action_json":{}}"#,
            r#"{"op":1,"action_json":"{}"}"#,
            r#"{"op":"fingerprint","action_json":"{}","x":1}"#,
        ] {
            assert_eq!(run(bad), Output::Error("invalid_input".into()), "{bad}");
        }
        assert_eq!(
            run(r#"{"op":"hash","action_json":"{}"}"#),
            Output::Error("unknown_op".into())
        );
    }
}
