//! `dos-relay`: the untrusted side of the keyd split (`design/keyd-split.md`).
//!
//! It speaks MCP (newline-delimited JSON-RPC) on stdio to the agent and turns exactly two
//! methods into frames: `tools/list` -> LIST_TOOLS to keyd, and `tools/call` -> TOOL_CALL to
//! keyd, whose one-shot permit it hands unchanged to the executor as EXECUTE (decision D-05).
//! It holds no key, no credential and no upstream pipe; it cannot mint, verify, spend or audit.
//! If the whole process is taken over, the most it can do is send frames keyd and the executor
//! decide on: a permit it alters fails the executor's PEP, a permit it replays is spent.
#![forbid(unsafe_code)]

use std::io::{BufRead, BufReader, Read, Write};

pub use dos_keyd_proto::net::Client;
use dos_keyd_proto::{CellConsent, Request, Response, Status};
use serde_json::{Map, Value, json};

/// JSON-RPC error code for a call keyd refused (same as `dos_exec::REFUSED_CODE`).
pub const REFUSED_CODE: i64 = -32001;
/// Longest line accepted from the agent.
pub const MAX_CLIENT_LINE: usize = 1024 * 1024;

/// The two servers the relay talks to: keyd (LIST_TOOLS, TOOL_CALL -> permit) and the
/// executor (EXECUTE permit -> result). The relay only carries the permit between them.
pub struct Peers {
    pub keyd: Client,
    pub executor: Client,
}

fn rpc_error(id: &Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

fn rpc_result(id: &Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

/// The arguments as the JCS bytes keyd requires. `Err` for non-I-JSON input.
pub fn args_jcs(args: &Map<String, Value>) -> Result<Vec<u8>, String> {
    let raw = serde_json::to_vec(args).map_err(|e| e.to_string())?;
    let v = dos_core::canon::parse_strict(&raw).map_err(|e| e.to_string())?;
    dos_core::canon::to_jcs(&v).map_err(|e| e.to_string())
}

/// `_meta.dosCellConsent` on a `tools/call`: `{thing, seq, exp, sigs: [hex...]}`. Passed to
/// keyd as is; keyd verifies it (or, in this version, refuses the irreversible call).
fn consent_of(params: &Map<String, Value>) -> Result<Option<CellConsent>, String> {
    let Some(c) = params.get("_meta").and_then(|m| m.get("dosCellConsent")) else {
        return Ok(None);
    };
    let bad = || "bad dosCellConsent".to_owned();
    let thing = c.get("thing").and_then(Value::as_str).ok_or_else(bad)?;
    let seq = c.get("seq").and_then(Value::as_u64).ok_or_else(bad)?;
    let exp = c.get("exp").and_then(Value::as_u64).ok_or_else(bad)?;
    let sigs = c.get("sigs").and_then(Value::as_array).ok_or_else(bad)?;
    let mut out = Vec::new();
    for s in sigs {
        let hex = s.as_str().ok_or_else(bad)?;
        out.push(dos_core::sign::hex_decode_array::<64>(hex).map_err(|_| bad())?);
    }
    Ok(Some(CellConsent {
        thing: thing.to_owned(),
        seq,
        exp,
        sigs: out,
    }))
}

fn answer(resp: Result<Response, String>, id: &Value) -> Value {
    match resp {
        Ok(Response::Ok(body)) => match serde_json::from_slice::<Value>(&body) {
            Ok(v) => rpc_result(id, v),
            Err(_) => rpc_error(id, -32603, "decision-os returned an unreadable result"),
        },
        Ok(Response::Refused {
            status,
            code,
            message,
        }) => {
            let kind = match status {
                Status::Deferred => "deferred",
                Status::Indeterminate => "indeterminate",
                Status::BadRequest => "bad request",
                _ => "denied",
            };
            rpc_error(
                id,
                REFUSED_CODE,
                &format!("{kind} by decision-os ({code}): {message}"),
            )
        }
        Err(e) => rpc_error(id, REFUSED_CODE, &format!("refused: {e}")),
    }
}

/// Handles one message from the agent; `None` for a notification or a dropped message.
pub fn on_message(peers: &Peers, msg: &Value) -> Option<Value> {
    let id = msg.get("id")?.clone();
    let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
    let empty = Map::new();
    let params = msg
        .get("params")
        .and_then(Value::as_object)
        .unwrap_or(&empty);
    Some(match method {
        "initialize" => {
            let version = params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or("2025-06-18");
            rpc_result(
                &id,
                json!({"protocolVersion": version, "capabilities": {"tools": {}},
                       "serverInfo": {"name": "decision-os-relay",
                                      "version": env!("CARGO_PKG_VERSION")}}),
            )
        }
        "ping" => rpc_result(&id, json!({})),
        "tools/list" => answer(peers.keyd.call(&Request::ListTools), &id),
        "tools/call" => {
            let Some(tool) = params.get("name").and_then(Value::as_str) else {
                return Some(rpc_error(&id, -32602, "tools/call needs a string name"));
            };
            let args = match params.get("arguments") {
                None => Map::new(),
                Some(Value::Object(m)) => m.clone(),
                Some(_) => return Some(rpc_error(&id, -32602, "arguments must be an object")),
            };
            let args_jcs = match args_jcs(&args) {
                Ok(b) => b,
                Err(e) => return Some(rpc_error(&id, -32602, &format!("arguments: {e}"))),
            };
            let consent = match consent_of(params) {
                Ok(c) => c,
                Err(e) => return Some(rpc_error(&id, -32602, &e)),
            };
            let req = Request::ToolCall {
                tool: tool.to_owned(),
                args_jcs,
                consent,
            };
            // keyd decides; only an OK answer is a permit, and only a permit reaches the
            // executor. A refusal is passed back as is.
            match peers.keyd.call(&req) {
                Ok(Response::Ok(permit_jcs)) => answer(
                    peers.executor.call(&Request::Execute { permit_jcs }),
                    &id,
                ),
                other => answer(other, &id),
            }
        }
        _ => rpc_error(&id, -32601, "method not supported by the decision-os relay"),
    })
}

/// Serves the agent on `input`/`output` until `input` closes.
pub fn run<R: Read, W: Write>(peers: &Peers, input: R, mut output: W) {
    let mut r = BufReader::new(input);
    let mut line = Vec::new();
    loop {
        line.clear();
        match (&mut r)
            .take(MAX_CLIENT_LINE as u64 + 1)
            .read_until(b'\n', &mut line)
        {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        if line.len() > MAX_CLIENT_LINE {
            let e = rpc_error(&Value::Null, -32600, "line too long");
            let _ = writeln!(output, "{e}");
            return;
        }
        if line.trim_ascii().is_empty() {
            continue;
        }
        let reply = match serde_json::from_slice::<Value>(&line) {
            Ok(msg) if msg.is_object() => on_message(peers, &msg),
            _ => Some(rpc_error(&Value::Null, -32700, "parse error")),
        };
        if let Some(rep) = reply
            && writeln!(output, "{rep}")
                .and_then(|()| output.flush())
                .is_err()
        {
            return;
        }
    }
}
