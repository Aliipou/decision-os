//! `decision-os model-proxy`: an HTTP relay in front of a model API. Every response on a
//! gated route (OpenAI chat completions, OpenAI Responses, Anthropic Messages; JSON or SSE)
//! is parsed by `dos-llm`, and every client-executed tool call in it goes through the
//! policy, then `TrustedPath` (kernel decision, PEP spend, signed log). A refused call is
//! removed with a note; when nothing is refused the upstream bytes pass unchanged.
//!
//! Scope of this first version (design `design/trusted-path-1.md`): plain HTTP upstream
//! only (an `https://` upstream is refused at start: there is no TLS client yet), one
//! request per connection, the whole response buffered before it is gated, listening on
//! 127.0.0.1 only. Anything it cannot read or gate is a 502 and nothing is delivered.

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use dos_audit::FileSink;
use dos_exec::{AuditEvent, AuditSink, CoreAudit, MediationRefusal};
use dos_kernel::Target;
use dos_llm::{Gate, Outcome, Shape};
use serde_json::{Map, Value};

use crate::trusted::TrustedPath;

const MAX_HEAD: usize = 64 * 1024;
const MAX_CONNECTIONS: usize = 64;
const HOP: [&str; 10] = [
    "connection",
    "keep-alive",
    "transfer-encoding",
    "te",
    "upgrade",
    "proxy-connection",
    "proxy-authorization",
    "host",
    "content-length",
    "accept-encoding",
];

/// `http://host:port[/base]`, parsed once at start.
#[derive(Clone, Debug)]
pub struct Upstream {
    authority: String,
    base: String,
}

impl Upstream {
    pub fn parse(url: &str) -> Result<Upstream, String> {
        let Some(rest) = url.strip_prefix("http://") else {
            return Err(format!(
                "upstream {url}: only http:// is supported (no TLS client yet)"
            ));
        };
        let (authority, base) = rest.split_once('/').map_or((rest, ""), |(a, b)| (a, b));
        if authority.is_empty() || authority.contains(['@', ' ']) {
            return Err(format!("upstream {url}: bad host"));
        }
        let base = base.trim_end_matches('/');
        Ok(Upstream {
            authority: authority.to_owned(),
            base: if base.is_empty() {
                String::new()
            } else {
                format!("/{base}")
            },
        })
    }
}

/// The gate for one response. The model only proposes: every tool call goes to the
/// trusted path, whose minter asks the policy itself and signs only a policy ALLOW.
pub struct TrustedGate<'a> {
    path: &'a TrustedPath,
    audit: &'a dyn AuditSink,
}

impl<'a> TrustedGate<'a> {
    pub fn new(path: &'a TrustedPath, audit: &'a dyn AuditSink) -> Self {
        TrustedGate { path, audit }
    }

    fn deny(&self, tool: &str, reason: String) -> Outcome {
        let ev = AuditEvent {
            tool: format!("llm/{tool}"),
            verdict: "DENY",
            reason: reason.clone(),
            executed: false,
        };
        if let Err(e) = self.audit.record(&ev) {
            eprintln!("decision-os: audit write failed for a refusal: {e}");
        }
        Outcome::Deny(reason)
    }
}

impl Gate for TrustedGate<'_> {
    fn govern(&mut self, tool: &str, args: &Map<String, Value>) -> Outcome {
        // The effect delivers the call: it returns the signed arguments, spent once. The
        // trusted path audits the refusal or the intent and outcome itself.
        let mut deliver = |signed: &Map<String, Value>| Ok(Value::Object(signed.clone()));
        let out = self.path.submit(
            Target::ModelTool { name: tool },
            args,
            &[],
            None,
            &mut deliver,
        );
        match out {
            Ok(Value::Object(m)) => Outcome::Allow(m),
            Ok(_) => Outcome::Deny("the enforcement point returned no arguments".into()),
            Err(MediationRefusal::Deferred { code, .. }) => Outcome::Deny(format!(
                "needs your approval, which the model gateway cannot ask for ({code})"
            )),
            Err(
                MediationRefusal::Denied { code, .. }
                | MediationRefusal::Indeterminate { code, .. },
            ) => Outcome::Deny(format!("refused by Decision OS ({code})")),
        }
    }

    fn refused(&mut self, tool: Option<&str>, reason: &str) {
        let _ = self.deny(tool.unwrap_or("(unnamed)"), reason.to_owned());
    }

    fn note_id(&mut self) -> String {
        let mut b = [0u8; 10];
        if getrandom::fill(&mut b).is_err() {
            b = [0u8; 10];
        }
        format!("msg_dos_{}", dos_core::sign::hex_encode(&b))
    }
}

/// Everything a model proxy needs.
pub struct ModelProxy {
    pub upstream: Upstream,
    pub path: TrustedPath,
    pub audit: Arc<CoreAudit<FileSink>>,
}

impl ModelProxy {
    /// Serves `listener` until the process ends.
    pub fn serve(self: Arc<Self>, listener: TcpListener) {
        let live = Arc::new(AtomicUsize::new(0));
        for conn in listener.incoming() {
            let Ok(mut s) = conn else { continue };
            if live.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
                live.fetch_sub(1, Ordering::SeqCst);
                let _ = s.shutdown(Shutdown::Both);
                continue;
            }
            let (me, live2) = (Arc::clone(&self), Arc::clone(&live));
            let spawned = std::thread::Builder::new()
                .name("dos-model".into())
                .spawn(move || {
                    me.handle(&mut s);
                    live2.fetch_sub(1, Ordering::SeqCst);
                });
            if spawned.is_err() {
                live.fetch_sub(1, Ordering::SeqCst);
            }
        }
    }

    fn handle(&self, s: &mut TcpStream) {
        let _ = s.set_read_timeout(Some(Duration::from_secs(60)));
        let (status, headers, body) = match self.exchange(s) {
            Ok(r) => r,
            Err((code, why)) => {
                let msg = serde_json::json!({"error": {"type": "decision_os", "code": code, "message": why}});
                let status = match code {
                    "bad_request" => "400 Bad Request",
                    "unsupported_route" => "404 Not Found",
                    _ => "502 Bad Gateway",
                };
                (
                    status.into(),
                    vec![("content-type".into(), "application/json".into())],
                    msg.to_string().into_bytes(),
                )
            }
        };
        let mut head = format!("HTTP/1.1 {status}\r\n");
        for (k, v) in &headers {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        head.push_str(&format!(
            "content-length: {}\r\nconnection: close\r\n\r\n",
            body.len()
        ));
        let _ = s
            .write_all(head.as_bytes())
            .and_then(|()| s.write_all(&body));
        let _ = s.flush();
        let _ = s.shutdown(Shutdown::Write);
    }

    /// One request upstream and its gated response: (status line, headers, body).
    #[allow(clippy::type_complexity)]
    fn exchange(
        &self,
        s: &mut TcpStream,
    ) -> Result<(String, Vec<(String, String)>, Vec<u8>), (&'static str, String)> {
        let bad = |w: &str| ("bad_request", w.to_owned());
        let (head, body) = read_message(s, false).map_err(|e| bad(&e))?;
        let mut lines = head.split("\r\n");
        let start: Vec<&str> = lines.next().unwrap_or_default().split(' ').collect();
        let [method, target, _version] = start.as_slice() else {
            return Err(bad("bad request line"));
        };
        if !target.starts_with('/') || !method.bytes().all(|b| b.is_ascii_uppercase()) {
            return Err(bad("bad request line"));
        }
        let headers = parse_headers(lines).map_err(|e| bad(&e))?;
        if headers.iter().any(|(k, _)| k == "transfer-encoding") {
            return Err(bad("transfer-encoding is not supported"));
        }
        // Fail closed on the route: a recognised model API shape is gated, anything else is
        // refused here and never reaches the upstream. The upstream gets the normalised path,
        // so it sees exactly the route that was gated.
        let (path, query) = normalise_route(target).map_err(bad)?;
        let Some(shape) = Shape::detect(&path) else {
            return Err((
                "unsupported_route",
                format!("{path} is not a model API route Decision OS can gate"),
            ));
        };
        let forwarded = match query {
            Some(q) => format!("{path}?{q}"),
            None => path.clone(),
        };
        // Upstream: HTTP/1.0 so the reply is never chunked; identity encoding only.
        let up_err = |e: std::io::Error| ("upstream_unreachable", e.to_string());
        let mut up = TcpStream::connect(&self.upstream.authority).map_err(up_err)?;
        up.set_read_timeout(Some(Duration::from_secs(600)))
            .map_err(up_err)?;
        let mut req = format!(
            "{method} {}{forwarded} HTTP/1.0\r\nhost: {}\r\n",
            self.upstream.base, self.upstream.authority
        );
        for (k, v) in headers.iter().filter(|(k, _)| !HOP.contains(&k.as_str())) {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str(&format!(
            "accept-encoding: identity\r\nconnection: close\r\ncontent-length: {}\r\n\r\n",
            body.len()
        ));
        up.write_all(req.as_bytes())
            .and_then(|()| up.write_all(&body))
            .and_then(|()| up.flush())
            .map_err(up_err)?;
        let (rhead, rbody) = read_message(&mut up, true).map_err(|e| ("unparseable_body", e))?;
        let mut rlines = rhead.split("\r\n");
        let status = rlines
            .next()
            .and_then(|l| l.split_once(' '))
            .map(|(_, st)| st.to_owned())
            .ok_or(("unparseable_body", "no status line".to_owned()))?;
        let rheaders = parse_headers(rlines).map_err(|e| ("unparseable_body", e))?;
        if rheaders.iter().any(|(k, _)| k == "transfer-encoding") {
            return Err(("unsupported_encoding", "a chunked upstream reply".into()));
        }
        let get = |n: &str| {
            rheaders
                .iter()
                .find(|(k, _)| k == n)
                .map(|(_, v)| v.as_str())
        };
        let out_headers: Vec<(String, String)> = rheaders
            .iter()
            .filter(|(k, _)| !HOP.contains(&k.as_str()) && k != "content-encoding")
            .cloned()
            .collect();
        let code = status
            .get(..3)
            .filter(|d| d.bytes().all(|b| b.is_ascii_digit()))
            .ok_or(("unparseable_body", "bad status line".to_owned()))?;
        // Every success body is gated. An error status (no completion in it for a client to
        // run) is relayed unchanged.
        if !code.starts_with('2') {
            let passthrough: Vec<(String, String)> = rheaders
                .iter()
                .filter(|(k, _)| !HOP.contains(&k.as_str()))
                .cloned()
                .collect();
            return Ok((status, passthrough, rbody));
        }
        let refuse = |r: dos_llm::Refusal| (r.code(), r.to_string());
        dos_llm::check_encoding(get("content-encoding")).map_err(refuse)?;
        let mut gate = TrustedGate::new(&self.path, self.audit.as_ref());
        let sse = get("content-type").is_some_and(|c| c.contains("text/event-stream"));
        let gated = if sse {
            dos_llm::rewrite_stream(shape, &rbody, &mut gate)
        } else {
            dos_llm::rewrite_body(shape, &rbody, &mut gate)
        }
        .map_err(refuse)?;
        Ok((status, out_headers, gated))
    }
}

/// The route of a request target, normalised before it is matched or forwarded: query and
/// fragment split off, percent-decoding, ASCII lowercase, `;params` dropped from every
/// segment, empty segments (duplicate or trailing slashes) dropped. Refused: bad
/// percent-encoding, non-ASCII or control characters, `.` or `..` segments.
pub fn normalise_route(target: &str) -> Result<(String, Option<String>), &'static str> {
    let target = target.split('#').next().unwrap_or_default();
    let (raw, query) = match target.split_once('?') {
        Some((p, q)) => (p, Some(q.to_owned())),
        None => (target, None),
    };
    let bytes = raw.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        if b == b'%' {
            let hex = bytes
                .get(i + 1..i + 3)
                .and_then(|h| std::str::from_utf8(h).ok())
                .and_then(|h| u8::from_str_radix(h, 16).ok())
                .ok_or("bad percent-encoding in the path")?;
            decoded.push(hex);
            i += 3;
        } else {
            decoded.push(b);
            i += 1;
        }
    }
    if decoded
        .iter()
        .any(|b| !b.is_ascii() || b.is_ascii_control() || *b == b'\\')
    {
        return Err("the path has non-ASCII or control characters");
    }
    let lower = String::from_utf8(decoded)
        .map_err(|_| "the path is not UTF-8")?
        .to_ascii_lowercase();
    let mut segments = Vec::new();
    for seg in lower.split('/') {
        let seg = seg.split(';').next().unwrap_or_default();
        match seg {
            "" => {}
            "." | ".." => return Err("dot segments in the path"),
            s => segments.push(s),
        }
    }
    Ok((format!("/{}", segments.join("/")), query))
}
fn parse_headers<'a>(
    lines: impl Iterator<Item = &'a str>,
) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    for line in lines {
        let (k, v) = line.split_once(':').ok_or("bad header")?;
        if k.is_empty() || k.contains([' ', '\t']) || v.chars().any(|c| c.is_control() && c != '\t')
        {
            return Err("bad header".into());
        }
        out.push((k.to_ascii_lowercase(), v.trim().to_owned()));
    }
    Ok(out)
}

/// Reads a head and a body. A request needs `content-length` (or no body); a response
/// (`to_eof`) is read to the end of the stream. Bodies over `dos_llm::MAX_BODY_BYTES` refuse.
fn read_message(s: &mut TcpStream, to_eof: bool) -> Result<(String, Vec<u8>), String> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 16 * 1024];
    let end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i;
        }
        if buf.len() > MAX_HEAD {
            return Err("head too large".into());
        }
        let n = s.read(&mut chunk).map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("connection closed before the head ended".into());
        }
        buf.extend_from_slice(chunk.get(..n).unwrap_or_default());
    };
    let head = std::str::from_utf8(buf.get(..end).unwrap_or_default())
        .map_err(|_| "head is not UTF-8".to_owned())?
        .to_owned();
    let mut body = buf.get(end + 4..).unwrap_or_default().to_vec();
    let length = head
        .split("\r\n")
        .skip(1)
        .filter_map(|l| l.split_once(':'))
        .filter(|(k, _)| k.trim().eq_ignore_ascii_case("content-length"))
        .map(|(_, v)| {
            v.trim()
                .parse::<usize>()
                .map_err(|_| "bad content-length".to_owned())
        })
        .collect::<Result<Vec<_>, _>>()?;
    let limit = dos_llm::MAX_BODY_BYTES;
    match (length.as_slice(), to_eof) {
        ([], false) => body.clear(),
        ([n], _) if *n <= limit => {
            while body.len() < *n {
                let k = s.read(&mut chunk).map_err(|e| e.to_string())?;
                if k == 0 {
                    return Err("body shorter than content-length".into());
                }
                body.extend_from_slice(chunk.get(..k).unwrap_or_default());
            }
            body.truncate(*n);
        }
        ([], true) => loop {
            if body.len() > limit {
                return Err("body too large".into());
            }
            let k = s.read(&mut chunk).map_err(|e| e.to_string())?;
            if k == 0 {
                break;
            }
            body.extend_from_slice(chunk.get(..k).unwrap_or_default());
        },
        _ => return Err("bad or too large content-length".into()),
    }
    Ok((head, body))
}
