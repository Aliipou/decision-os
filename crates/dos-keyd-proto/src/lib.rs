//! The keyd wire format, version 1 (`design/keyd-split.md` section 3).
//!
//! The untrusted gateway process can reach the key-holding process (`dos-keyd`) only with
//! these frames. There is no free text, no JSON-RPC, no SQL or shell: a request is one of four
//! fixed kinds, every field has a length prefix and a bound, and every meaning has exactly one
//! encoding. [`decode_request`] accepts a frame only if re-encoding the result gives back the
//! same bytes, so a non-canonical frame (extra bytes, a longer length prefix, a different
//! spelling of the arguments) is refused by construction.
//!
//! Request frame (all integers big-endian):
//!
//! ```text
//! 0..4   magic "DKYD"
//! 4      version 0x01
//! 5      kind    0x01 LIST_TOOLS | 0x02 TOOL_CALL | 0x03 EXECUTE | 0x04 SPEND
//! 6..10  body length, u32, <= MAX_REQUEST_BODY
//! body   LIST_TOOLS: empty
//!        TOOL_CALL : u8 tool_len (1..=128) | tool (A-Z a-z 0-9 _ - .)
//!                    u32 args_len (2..=MAX_ARGS) | args (the JCS bytes of a JSON object)
//!                    u8 consent_tag: 0x00 none
//!                                  | 0x01 cell: u8 thing_len (1..=64) | thing (dos-cell id)
//!                                               u64 seq | u64 exp | u8 n (1..=8) | n x 64 sig
//!        EXECUTE   : u32 permit_len (2..=MAX_PERMIT) | permit (JCS bytes of a JSON object:
//!                    the one-shot permit keyd issued; sent to the executor, never to keyd)
//!        SPEND     : 16-byte token id | u64 expires_at_ms (executor -> keyd; keyd spends once)
//! ```
//!
//! Decision D-05: keyd decides, signs and spends; the executor runs the effect for a permit;
//! the gateway (relay) holds no key and only carries the permit from one to the other.
//!
//! Response frame:
//!
//! ```text
//! 0..4   magic "DKYR"
//! 4      version 0x01
//! 5      status 0x00 OK | 0x01 DENIED | 0x02 DEFERRED | 0x03 INDETERMINATE | 0x04 BAD_REQUEST
//! 6..10  body length, u32, <= MAX_RESPONSE_BODY
//! body   OK      : JCS bytes of a JSON object (the result)
//!        refusals: u8 code_len (1..=64) | code (a-z 0-9 _) | u16 msg_len (0..=1024) | msg
//!                  (UTF-8, no control characters)
//! ```
#![forbid(unsafe_code)]

use std::io::Read;

pub mod net;
pub mod permit;

pub const REQUEST_MAGIC: [u8; 4] = *b"DKYD";
pub const RESPONSE_MAGIC: [u8; 4] = *b"DKYR";
pub const VERSION: u8 = 1;
pub const HEADER_LEN: usize = 10;

pub const KIND_LIST_TOOLS: u8 = 0x01;
pub const KIND_TOOL_CALL: u8 = 0x02;
pub const KIND_EXECUTE: u8 = 0x03;
pub const KIND_SPEND: u8 = 0x04;

pub const MAX_TOOL: usize = 128;
pub const MAX_ARGS: usize = 256 * 1024;
pub const MAX_THING: usize = 64;
pub const MAX_SIGS: usize = 8;
pub const MAX_CODE: usize = 64;
pub const MAX_MESSAGE: usize = 1024;
/// Largest permit: the action (arguments plus fixed members), the decision, the hints.
pub const MAX_PERMIT: usize = MAX_ARGS + 16 * 1024;
/// Largest body: an EXECUTE frame (a TOOL_CALL body is smaller:
/// `1 + MAX_TOOL + 4 + MAX_ARGS + 1 + 1 + MAX_THING + 8 + 8 + 1 + MAX_SIGS * 64`).
pub const MAX_REQUEST_BODY: usize = 4 + MAX_PERMIT;
pub const MAX_RESPONSE_BODY: usize = 4 * 1024 * 1024;

/// A dos-cell owner-consent block: every holder of `thing` signed "delete `thing` as decision
/// number `seq`, before `exp`" (`dos_cell::delete_message`). Checked by keyd, never trusted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CellConsent {
    pub thing: String,
    pub seq: u64,
    pub exp: u64,
    pub sigs: Vec<[u8; 64]>,
}

/// Everything the gateway can ask. There is no server name, no hint, no reason and no verdict
/// to send: keyd serves one upstream it launched itself and learns hints from it directly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    ListTools,
    ToolCall {
        tool: String,
        /// The JCS bytes of the arguments object (`dos_core::canon::to_jcs`).
        args_jcs: Vec<u8>,
        consent: Option<CellConsent>,
    },
    /// To the executor: run the effect of this permit (JCS bytes of the permit object).
    Execute {
        permit_jcs: Vec<u8>,
    },
    /// To keyd, from the executor: spend this token id once (keyd's durable store and clock).
    Spend {
        token: [u8; 16],
        expires_at_ms: u64,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Ok = 0,
    Denied = 1,
    Deferred = 2,
    Indeterminate = 3,
    BadRequest = 4,
}

impl Status {
    fn from_byte(b: u8) -> Option<Status> {
        Some(match b {
            0 => Status::Ok,
            1 => Status::Denied,
            2 => Status::Deferred,
            3 => Status::Indeterminate,
            4 => Status::BadRequest,
            _ => return None,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Response {
    /// JCS bytes of a JSON object.
    Ok(Vec<u8>),
    /// Any status but `Ok`, with a stable code and a short message.
    Refused {
        status: Status,
        code: String,
        message: String,
    },
}

/// Why a frame was refused. Every variant means: nothing is done.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    Short,
    BadMagic,
    BadVersion,
    BadKind,
    TooLong,
    LengthMismatch,
    BadTool,
    BadArgs,
    BadConsent,
    BadStatus,
    BadCode,
    BadMessage,
    Trailing,
    NotCanonical,
}

impl DecodeError {
    /// Stable code, sent back in a BAD_REQUEST response.
    pub fn code(self) -> &'static str {
        match self {
            DecodeError::Short => "frame_short",
            DecodeError::BadMagic => "bad_magic",
            DecodeError::BadVersion => "bad_version",
            DecodeError::BadKind => "bad_kind",
            DecodeError::TooLong => "frame_too_long",
            DecodeError::LengthMismatch => "length_mismatch",
            DecodeError::BadTool => "bad_tool",
            DecodeError::BadArgs => "bad_args",
            DecodeError::BadConsent => "bad_consent",
            DecodeError::BadStatus => "bad_status",
            DecodeError::BadCode => "bad_code",
            DecodeError::BadMessage => "bad_message",
            DecodeError::Trailing => "trailing_bytes",
            DecodeError::NotCanonical => "not_canonical",
        }
    }
}

/// MCP tool names: 1 to 128 of `A-Z a-z 0-9 _ - .`.
pub fn valid_tool(s: &str) -> bool {
    (1..=MAX_TOOL).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// dos-cell ids: 1 to 64 of `a-z 0-9 _ - .`, not starting with a dot (`dos_cell::valid_id`).
pub fn valid_thing(s: &str) -> bool {
    !s.starts_with('.')
        && (1..=MAX_THING).contains(&s.len())
        && s.bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-' | b'.'))
}

/// Refusal codes: 1 to 64 of `a-z 0-9 _`.
pub fn valid_code(s: &str) -> bool {
    (1..=MAX_CODE).contains(&s.len())
        && s.bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_'))
}

/// Messages: at most 1024 bytes of UTF-8 without control characters.
pub fn valid_message(s: &str) -> bool {
    s.len() <= MAX_MESSAGE && !s.chars().any(char::is_control)
}

/// The arguments are the JCS bytes of a JSON object: strict I-JSON parse, and re-encoding
/// gives back exactly these bytes.
/// (Used for arguments and permits; each field's own length bound is checked by the codec.)
pub fn args_are_jcs_object(b: &[u8]) -> bool {
    if !(2..=MAX_PERMIT).contains(&b.len()) {
        return false;
    }
    match dos_core::canon::parse_strict(b) {
        Ok(v @ dos_core::canon::Value::Object(_)) => {
            dos_core::canon::to_jcs(&v).is_ok_and(|j| j == b)
        }
        _ => false,
    }
}

/// A result object: same rule as the arguments, with the response bound.
pub fn result_is_jcs_object(b: &[u8]) -> bool {
    if !(2..=MAX_RESPONSE_BODY).contains(&b.len()) {
        return false;
    }
    match dos_core::canon::parse_strict(b) {
        Ok(v @ dos_core::canon::Value::Object(_)) => {
            dos_core::canon::to_jcs(&v).is_ok_and(|j| j == b)
        }
        _ => false,
    }
}

// ------------------------------------------------------------------ cursor

struct Cur<'a>(&'a [u8]);

impl<'a> Cur<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (a, b) = self.0.split_at_checked(n)?;
        self.0 = b;
        Some(a)
    }
    fn u8(&mut self) -> Option<u8> {
        self.take(1)?.first().copied()
    }
    fn u16(&mut self) -> Option<u16> {
        let b: [u8; 2] = self.take(2)?.try_into().ok()?;
        Some(u16::from_be_bytes(b))
    }
    fn u32(&mut self) -> Option<u32> {
        let b: [u8; 4] = self.take(4)?.try_into().ok()?;
        Some(u32::from_be_bytes(b))
    }
    fn u64(&mut self) -> Option<u64> {
        let b: [u8; 8] = self.take(8)?.try_into().ok()?;
        Some(u64::from_be_bytes(b))
    }
}

/// Header: magic, version, kind byte, body length (checked against `max`).
fn header(frame: &[u8], magic: [u8; 4], max: usize) -> Result<(u8, &[u8]), DecodeError> {
    let mut c = Cur(frame);
    let m = c.take(4).ok_or(DecodeError::Short)?;
    if m != magic {
        return Err(DecodeError::BadMagic);
    }
    if c.u8().ok_or(DecodeError::Short)? != VERSION {
        return Err(DecodeError::BadVersion);
    }
    let kind = c.u8().ok_or(DecodeError::Short)?;
    let len = c.u32().ok_or(DecodeError::Short)? as usize;
    if len > max {
        return Err(DecodeError::TooLong);
    }
    if c.0.len() != len {
        return Err(DecodeError::LengthMismatch);
    }
    Ok((kind, c.0))
}

/// The body length a header announces, so a reader can refuse an oversized frame before
/// reading or allocating its body. Checks magic, version and the bound only.
pub fn request_body_len(h: &[u8; HEADER_LEN]) -> Result<usize, DecodeError> {
    body_len(h, REQUEST_MAGIC, MAX_REQUEST_BODY)
}

pub fn response_body_len(h: &[u8; HEADER_LEN]) -> Result<usize, DecodeError> {
    body_len(h, RESPONSE_MAGIC, MAX_RESPONSE_BODY)
}

fn body_len(h: &[u8; HEADER_LEN], magic: [u8; 4], max: usize) -> Result<usize, DecodeError> {
    let [m0, m1, m2, m3, v, _, l0, l1, l2, l3] = *h;
    if [m0, m1, m2, m3] != magic {
        return Err(DecodeError::BadMagic);
    }
    if v != VERSION {
        return Err(DecodeError::BadVersion);
    }
    let len = u32::from_be_bytes([l0, l1, l2, l3]) as usize;
    if len > max {
        return Err(DecodeError::TooLong);
    }
    Ok(len)
}

// ------------------------------------------------------------------ request

/// Decodes a request with the real argument check ([`args_are_jcs_object`]).
pub fn decode_request(frame: &[u8]) -> Result<Request, DecodeError> {
    decode_request_with(frame, args_are_jcs_object)
}

/// As [`decode_request`] with `args_ok` deciding whether argument bytes are acceptable (the
/// Kani harnesses use a cheap predicate; everything else uses [`args_are_jcs_object`]).
pub fn decode_request_with(
    frame: &[u8],
    args_ok: fn(&[u8]) -> bool,
) -> Result<Request, DecodeError> {
    let (kind, body) = header(frame, REQUEST_MAGIC, MAX_REQUEST_BODY)?;
    let req = match kind {
        KIND_LIST_TOOLS => {
            if !body.is_empty() {
                return Err(DecodeError::Trailing);
            }
            Request::ListTools
        }
        KIND_TOOL_CALL => {
            let mut c = Cur(body);
            let tl = c.u8().ok_or(DecodeError::Short)? as usize;
            let tool = c.take(tl).ok_or(DecodeError::Short)?;
            let tool = std::str::from_utf8(tool).map_err(|_| DecodeError::BadTool)?;
            if !valid_tool(tool) {
                return Err(DecodeError::BadTool);
            }
            let al = c.u32().ok_or(DecodeError::Short)? as usize;
            if !(2..=MAX_ARGS).contains(&al) {
                return Err(DecodeError::BadArgs);
            }
            let args = c.take(al).ok_or(DecodeError::Short)?;
            if !args_ok(args) {
                return Err(DecodeError::BadArgs);
            }
            let consent = match c.u8().ok_or(DecodeError::Short)? {
                0 => None,
                1 => Some(decode_consent(&mut c)?),
                _ => return Err(DecodeError::BadConsent),
            };
            if !c.0.is_empty() {
                return Err(DecodeError::Trailing);
            }
            Request::ToolCall {
                tool: tool.to_owned(),
                args_jcs: args.to_vec(),
                consent,
            }
        }
        KIND_EXECUTE => {
            let mut c = Cur(body);
            let pl = c.u32().ok_or(DecodeError::Short)? as usize;
            if !(2..=MAX_PERMIT).contains(&pl) {
                return Err(DecodeError::BadArgs);
            }
            let permit = c.take(pl).ok_or(DecodeError::Short)?;
            if !args_ok(permit) {
                return Err(DecodeError::BadArgs);
            }
            if !c.0.is_empty() {
                return Err(DecodeError::Trailing);
            }
            Request::Execute {
                permit_jcs: permit.to_vec(),
            }
        }
        KIND_SPEND => {
            let mut c = Cur(body);
            let token: [u8; 16] = c
                .take(16)
                .ok_or(DecodeError::Short)?
                .try_into()
                .map_err(|_| DecodeError::Short)?;
            let expires_at_ms = c.u64().ok_or(DecodeError::Short)?;
            if !c.0.is_empty() {
                return Err(DecodeError::Trailing);
            }
            Request::Spend {
                token,
                expires_at_ms,
            }
        }
        _ => return Err(DecodeError::BadKind),
    };
    // One meaning, one spelling: the frame must be exactly what `encode_request` writes.
    match encode_request_with(&req, args_ok) {
        Ok(again) if again == frame => Ok(req),
        _ => Err(DecodeError::NotCanonical),
    }
}

fn decode_consent(c: &mut Cur<'_>) -> Result<CellConsent, DecodeError> {
    let bad = DecodeError::BadConsent;
    let tl = c.u8().ok_or(bad)? as usize;
    let thing = std::str::from_utf8(c.take(tl).ok_or(bad)?).map_err(|_| bad)?;
    if !valid_thing(thing) {
        return Err(bad);
    }
    let seq = c.u64().ok_or(bad)?;
    let exp = c.u64().ok_or(bad)?;
    let n = c.u8().ok_or(bad)? as usize;
    if !(1..=MAX_SIGS).contains(&n) {
        return Err(bad);
    }
    let mut sigs = Vec::with_capacity(n);
    for _ in 0..n {
        let s: [u8; 64] = c.take(64).ok_or(bad)?.try_into().map_err(|_| bad)?;
        sigs.push(s);
    }
    Ok(CellConsent {
        thing: thing.to_owned(),
        seq,
        exp,
        sigs,
    })
}

/// Why a value could not be encoded (a field out of its bound). Nothing is sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EncodeError(pub DecodeError);

fn frame(magic: [u8; 4], kind: u8, body: &[u8], max: usize) -> Result<Vec<u8>, EncodeError> {
    if body.len() > max {
        return Err(EncodeError(DecodeError::TooLong));
    }
    let len = u32::try_from(body.len()).map_err(|_| EncodeError(DecodeError::TooLong))?;
    let mut out = Vec::with_capacity(HEADER_LEN + body.len());
    out.extend_from_slice(&magic);
    out.push(VERSION);
    out.push(kind);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(body);
    Ok(out)
}

pub fn encode_request(r: &Request) -> Result<Vec<u8>, EncodeError> {
    encode_request_with(r, args_are_jcs_object)
}

pub fn encode_request_with(
    r: &Request,
    args_ok: fn(&[u8]) -> bool,
) -> Result<Vec<u8>, EncodeError> {
    match r {
        Request::ListTools => frame(REQUEST_MAGIC, KIND_LIST_TOOLS, &[], MAX_REQUEST_BODY),
        Request::ToolCall {
            tool,
            args_jcs,
            consent,
        } => {
            if !valid_tool(tool) {
                return Err(EncodeError(DecodeError::BadTool));
            }
            if !(2..=MAX_ARGS).contains(&args_jcs.len()) || !args_ok(args_jcs) {
                return Err(EncodeError(DecodeError::BadArgs));
            }
            let mut b = Vec::with_capacity(6 + tool.len() + args_jcs.len());
            b.push(tool.len() as u8);
            b.extend_from_slice(tool.as_bytes());
            b.extend_from_slice(&(args_jcs.len() as u32).to_be_bytes());
            b.extend_from_slice(args_jcs);
            match consent {
                None => b.push(0),
                Some(c) => {
                    if !valid_thing(&c.thing) || !(1..=MAX_SIGS).contains(&c.sigs.len()) {
                        return Err(EncodeError(DecodeError::BadConsent));
                    }
                    b.push(1);
                    b.push(c.thing.len() as u8);
                    b.extend_from_slice(c.thing.as_bytes());
                    b.extend_from_slice(&c.seq.to_be_bytes());
                    b.extend_from_slice(&c.exp.to_be_bytes());
                    b.push(c.sigs.len() as u8);
                    for s in &c.sigs {
                        b.extend_from_slice(s);
                    }
                }
            }
            frame(REQUEST_MAGIC, KIND_TOOL_CALL, &b, MAX_REQUEST_BODY)
        }
        Request::Execute { permit_jcs } => {
            if !(2..=MAX_PERMIT).contains(&permit_jcs.len()) || !args_ok(permit_jcs) {
                return Err(EncodeError(DecodeError::BadArgs));
            }
            let mut b = Vec::with_capacity(4 + permit_jcs.len());
            b.extend_from_slice(&(permit_jcs.len() as u32).to_be_bytes());
            b.extend_from_slice(permit_jcs);
            frame(REQUEST_MAGIC, KIND_EXECUTE, &b, MAX_REQUEST_BODY)
        }
        Request::Spend {
            token,
            expires_at_ms,
        } => {
            let mut b = Vec::with_capacity(24);
            b.extend_from_slice(token);
            b.extend_from_slice(&expires_at_ms.to_be_bytes());
            frame(REQUEST_MAGIC, KIND_SPEND, &b, MAX_REQUEST_BODY)
        }
    }
}

// ------------------------------------------------------------------ response

pub fn decode_response(frame: &[u8]) -> Result<Response, DecodeError> {
    decode_response_with(frame, result_is_jcs_object)
}

pub fn decode_response_with(
    frame: &[u8],
    result_ok: fn(&[u8]) -> bool,
) -> Result<Response, DecodeError> {
    let (status, body) = header(frame, RESPONSE_MAGIC, MAX_RESPONSE_BODY)?;
    let status = Status::from_byte(status).ok_or(DecodeError::BadStatus)?;
    let resp = if status == Status::Ok {
        if !result_ok(body) {
            return Err(DecodeError::BadArgs);
        }
        Response::Ok(body.to_vec())
    } else {
        let mut c = Cur(body);
        let cl = c.u8().ok_or(DecodeError::Short)? as usize;
        let code = std::str::from_utf8(c.take(cl).ok_or(DecodeError::Short)?)
            .map_err(|_| DecodeError::BadCode)?;
        if !valid_code(code) {
            return Err(DecodeError::BadCode);
        }
        let ml = c.u16().ok_or(DecodeError::Short)? as usize;
        let msg = std::str::from_utf8(c.take(ml).ok_or(DecodeError::Short)?)
            .map_err(|_| DecodeError::BadMessage)?;
        if !valid_message(msg) {
            return Err(DecodeError::BadMessage);
        }
        if !c.0.is_empty() {
            return Err(DecodeError::Trailing);
        }
        Response::Refused {
            status,
            code: code.to_owned(),
            message: msg.to_owned(),
        }
    };
    match encode_response_with(&resp, result_ok) {
        Ok(again) if again == frame => Ok(resp),
        _ => Err(DecodeError::NotCanonical),
    }
}

pub fn encode_response(r: &Response) -> Result<Vec<u8>, EncodeError> {
    encode_response_with(r, result_is_jcs_object)
}

pub fn encode_response_with(
    r: &Response,
    result_ok: fn(&[u8]) -> bool,
) -> Result<Vec<u8>, EncodeError> {
    match r {
        Response::Ok(body) => {
            if !result_ok(body) {
                return Err(EncodeError(DecodeError::BadArgs));
            }
            frame(RESPONSE_MAGIC, Status::Ok as u8, body, MAX_RESPONSE_BODY)
        }
        Response::Refused {
            status,
            code,
            message,
        } => {
            if *status == Status::Ok {
                return Err(EncodeError(DecodeError::BadStatus));
            }
            if !valid_code(code) {
                return Err(EncodeError(DecodeError::BadCode));
            }
            if !valid_message(message) {
                return Err(EncodeError(DecodeError::BadMessage));
            }
            let mut b = Vec::with_capacity(3 + code.len() + message.len());
            b.push(code.len() as u8);
            b.extend_from_slice(code.as_bytes());
            b.extend_from_slice(&(message.len() as u16).to_be_bytes());
            b.extend_from_slice(message.as_bytes());
            frame(RESPONSE_MAGIC, *status as u8, &b, MAX_RESPONSE_BODY)
        }
    }
}

/// A refusal response; an out-of-bound code or message is replaced, never sent as is.
pub fn refusal(status: Status, code: &str, message: &str) -> Response {
    let status = if status == Status::Ok {
        Status::Indeterminate
    } else {
        status
    };
    let code = if valid_code(code) { code } else { "refused" };
    let mut msg: String = message.chars().filter(|c| !c.is_control()).collect();
    while msg.len() > MAX_MESSAGE {
        msg.pop();
    }
    Response::Refused {
        status,
        code: code.to_owned(),
        message: msg,
    }
}

// ------------------------------------------------------------------ framed reads

/// Why a framed read stopped.
#[derive(Debug)]
pub enum ReadError {
    /// The peer closed before the first header byte: a clean end.
    Closed,
    Io(std::io::Error),
    /// The header was refused; the body was not read.
    Header(DecodeError),
}

/// Reads one frame: the header, its bound check, then exactly the body. Never allocates more
/// than `HEADER_LEN + max` bytes.
fn read_frame<R: Read>(
    r: &mut R,
    len_of: fn(&[u8; HEADER_LEN]) -> Result<usize, DecodeError>,
) -> Result<Vec<u8>, ReadError> {
    let mut h = [0u8; HEADER_LEN];
    let mut got = 0;
    while got < HEADER_LEN {
        let slot = h.get_mut(got..).unwrap_or(&mut []);
        match r.read(slot) {
            Ok(0) if got == 0 => return Err(ReadError::Closed),
            Ok(0) => return Err(ReadError::Header(DecodeError::Short)),
            Ok(n) => got += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(ReadError::Io(e)),
        }
    }
    let len = len_of(&h).map_err(ReadError::Header)?;
    let mut out = Vec::with_capacity(HEADER_LEN + len);
    out.extend_from_slice(&h);
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).map_err(ReadError::Io)?;
    out.extend_from_slice(&body);
    Ok(out)
}

pub fn read_request_frame<R: Read>(r: &mut R) -> Result<Vec<u8>, ReadError> {
    read_frame(r, request_body_len)
}

pub fn read_response_frame<R: Read>(r: &mut R) -> Result<Vec<u8>, ReadError> {
    read_frame(r, response_body_len)
}

// ------------------------------------------------------------------ Kani

#[cfg(kani)]
mod proofs {
    use super::*;

    /// Cheap stand-in for the JCS check: Kani cannot afford the JSON parser, and the
    /// canonicality argument below does not depend on which predicate is used.
    fn args_brace(b: &[u8]) -> bool {
        b.first() == Some(&b'{') && b.last() == Some(&b'}')
    }

    /// For every frame up to 36 bytes: no panic, and an accepted frame is exactly the
    /// encoding of what it decodes to (so every non-canonical frame is refused). 36 bytes
    /// covers every kind: LIST_TOOLS (10), EXECUTE (16+), TOOL_CALL (19+), SPEND (34).
    /// (Bounds lowered from 40 after CI job 162890553566 hit the 60-minute limit.)
    #[kani::proof]
    #[kani::unwind(40)]
    fn request_decoder_total_and_canonical() {
        let len: usize = kani::any();
        kani::assume(len <= 36);
        let buf: [u8; 36] = kani::any();
        let frame = &buf[..len];
        if let Ok(r) = decode_request_with(frame, args_brace) {
            let again = encode_request_with(&r, args_brace);
            assert!(matches!(again, Ok(ref b) if b.as_slice() == frame));
        }
    }

    /// Header bound: a header announcing more than the maximum is refused before any body.
    #[kani::proof]
    fn header_bound() {
        let h: [u8; HEADER_LEN] = kani::any();
        if let Ok(n) = request_body_len(&h) {
            assert!(n <= MAX_REQUEST_BODY);
        }
        if let Ok(n) = response_body_len(&h) {
            assert!(n <= MAX_RESPONSE_BODY);
        }
    }

    /// As above for responses, up to 24 bytes: OK frames with a small object and refusals
    /// (14+ bytes) with short codes and messages. 40 bytes did not finish within the
    /// 60-minute CI limit (job 162890553566).
    #[kani::proof]
    #[kani::unwind(28)]
    fn response_decoder_total_and_canonical() {
        let len: usize = kani::any();
        kani::assume(len <= 24);
        let buf: [u8; 24] = kani::any();
        let frame = &buf[..len];
        if let Ok(r) = decode_response_with(frame, args_brace) {
            let again = encode_response_with(&r, args_brace);
            assert!(matches!(again, Ok(ref b) if b.as_slice() == frame));
        }
    }
}
