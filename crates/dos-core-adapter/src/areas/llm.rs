//! The `llm` area: rewrite one model response (`dos-llm`) under scripted decisions.
//!
//! Input `{"shape","stream","body" | "body_b64","content_encoding"?,"decisions"}`;
//! output `{"body","calls"}` or the refusal code.

use dos_conformance::json::Json;
use dos_conformance::protocol::Output;
use dos_llm::{Gate, Outcome, Refusal, Shape, check_encoding, rewrite_body, rewrite_stream};
use serde_json::{Map, Value, json};

use super::conv::{b64_decode, from_serde, invalid, to_serde};

/// A gate with fixed decisions per tool name, recording every call.
struct Scripted {
    decisions: Map<String, Value>,
    calls: Vec<Value>,
    n: u64,
}

impl Gate for Scripted {
    fn govern(&mut self, tool: &str, args: &Map<String, Value>) -> Outcome {
        self.calls.push(json!([tool, args]));
        let d = self
            .decisions
            .get(tool)
            .or_else(|| self.decisions.get("*"))
            .cloned()
            .unwrap_or_else(|| json!({"deny": "no decision in vector"}));
        if let Some(r) = d.get("deny") {
            return Outcome::Deny(r.as_str().unwrap_or_default().to_owned());
        }
        if let Some(o) = d.get("output").and_then(Value::as_object) {
            return Outcome::Allow(o.clone());
        }
        Outcome::Allow(args.clone())
    }

    fn refused(&mut self, _tool: Option<&str>, _reason: &str) {}

    fn note_id(&mut self) -> String {
        self.n += 1;
        format!("msg_dos_{:020x}", self.n)
    }
}

fn run(input: &Value) -> Option<Result<Value, Refusal>> {
    let body = match (input.get("body"), input.get("body_b64")) {
        (Some(b), _) => b.as_str()?.as_bytes().to_vec(),
        (None, Some(b)) => b64_decode(b.as_str()?)?,
        _ => return None,
    };
    let shape = Shape::parse(input.get("shape")?.as_str()?)?;
    let stream = input.get("stream")?.as_bool()?;
    let encoding = input.get("content_encoding").and_then(Value::as_str);
    let decisions = input.get("decisions")?.as_object()?.clone();
    let mut gate = Scripted {
        decisions,
        calls: Vec::new(),
        n: 0,
    };
    let res = check_encoding(encoding).and_then(|()| {
        if stream {
            rewrite_stream(shape, &body, &mut gate)
        } else {
            rewrite_body(shape, &body, &mut gate)
        }
    });
    Some(res.and_then(|out| {
        String::from_utf8(out)
            .map(|b| json!({"body": b, "calls": gate.calls}))
            .map_err(|_| Refusal::MalformedStream("response body is not UTF-8".into()))
    }))
}

pub fn handle(input: &Json) -> Output {
    let Some(v) = to_serde(input) else {
        return invalid();
    };
    match run(&v) {
        None => invalid(),
        Some(Err(r)) => Output::Error(r.code().into()),
        Some(Ok(v)) => match from_serde(&v) {
            Some(j) => Output::Ok(j),
            None => invalid(),
        },
    }
}
