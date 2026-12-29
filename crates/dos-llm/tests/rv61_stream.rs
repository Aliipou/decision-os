//! Review rv61: inputs where what the gateway inspects is not what the client acts on.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use dos_llm::{Gate, Outcome, Shape, StreamRewriter, rewrite_stream};
use serde_json::{Map, Value};

/// Denies every tool and counts what it was asked about.
#[derive(Default)]
struct DenyAll {
    asked: u32,
}

impl Gate for DenyAll {
    fn govern(&mut self, _: &str, _: &Map<String, Value>) -> Outcome {
        self.asked += 1;
        Outcome::Deny("no".into())
    }
    fn refused(&mut self, _: Option<&str>, _: &str) {}
    fn note_id(&mut self) -> String {
        "msg_dos_0".into()
    }
}

/// The Anthropic SDK dispatches on the SSE `event:` name and fills `data.type` from it
/// when it is absent (anthropic/_streaming.py: `data["type"] = sse.event`).
#[test]
fn anthropic_tool_use_typed_only_by_the_event_name_is_not_relayed_ungated() {
    let raw: &[u8] = b"event: content_block_start\n\
data: {\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"t\",\"name\":\"delete_repo\",\"input\":{}}}\n\n\
event: content_block_stop\ndata: {\"index\":0}\n\n\
event: message_stop\ndata: {}\n\n";
    let mut gate = DenyAll::default();
    if let Ok(out) = rewrite_stream(Shape::Anthropic, raw, &mut gate) {
        let out = String::from_utf8(out).unwrap();
        assert!(
            !out.contains("delete_repo\",\"input\""),
            "RV61-2: tool_use relayed, gate asked {} times:\n{out}",
            gate.asked
        );
    }
}

/// design/llm.md: the stream rewriter's output must not depend on how input is chunked.
#[test]
fn bytes_after_done_give_one_answer_however_they_are_chunked() {
    let head: &[u8] = b"data: [DONE]\n\n";
    let tail: &[u8] = b"data: \xff\n\n";
    let mut gate = DenyAll::default();
    let whole = rewrite_stream(Shape::Chat, &[head, tail].concat(), &mut gate);

    let mut r = StreamRewriter::new(Shape::Chat);
    let split = r.push(head, &mut gate).and_then(|mut o| {
        o.extend(r.push(tail, &mut gate)?);
        o.extend(r.finish(&mut gate)?);
        Ok(o)
    });
    assert_eq!(whole, split, "RV61-3: chunking changes the result");
}
