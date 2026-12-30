//! A strict, minimal HTTP/1.x reader and writer on `std::net`: one request per connection,
//! hard limits on the head, the header count and the body, one deadline for the whole
//! request (progress does not extend it). Anything unusual is refused, never interpreted.

use std::io::{Read as _, Write as _};
use std::net::{Shutdown, TcpStream};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug)]
pub(crate) struct Limits {
    /// Bytes of request line plus headers.
    pub head: usize,
    pub headers: usize,
    pub body: usize,
    /// For the whole request, from accept to the last body byte.
    pub timeout: Duration,
}

pub(crate) struct Request {
    pub method: String,
    pub path: String,
    pub query: String,
    /// Lowercase names, trimmed values, in order.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// A header that may appear at most once.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum One<'a> {
    Absent,
    Once(&'a str),
    Repeated,
}

impl Request {
    pub fn header(&self, name: &str) -> One<'_> {
        let mut it = self
            .headers
            .iter()
            .filter(|(k, _)| k == name)
            .map(|(_, v)| v.as_str());
        match (it.next(), it.next()) {
            (None, _) => One::Absent,
            (Some(v), None) => One::Once(v),
            (Some(_), Some(_)) => One::Repeated,
        }
    }
}

/// Why no request came out of the connection.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ReadError {
    /// Answer with this status and message, then close.
    Status(u16, &'static str),
    /// The peer went away or the socket failed: close without answering.
    Closed,
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Reads into `chunk` before `deadline`.
fn read_some(s: &mut TcpStream, chunk: &mut [u8], deadline: Instant) -> Result<usize, ReadError> {
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(ReadError::Status(408, "request timeout"));
        }
        s.set_read_timeout(Some(left.max(Duration::from_millis(1))))
            .map_err(|_| ReadError::Closed)?;
        match s.read(chunk) {
            Ok(0) => return Err(ReadError::Closed),
            Ok(n) => return Ok(n),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return Err(ReadError::Status(408, "request timeout"));
            }
            Err(_) => return Err(ReadError::Closed),
        }
    }
}

fn is_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c)
}

/// Reads and parses one request within `lim`.
pub(crate) fn read_request(s: &mut TcpStream, lim: &Limits) -> Result<Request, ReadError> {
    let deadline = Instant::now() + lim.timeout;
    let mut buf: Vec<u8> = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    let head_end = loop {
        if let Some(i) = find(&buf, b"\r\n\r\n") {
            break i;
        }
        if buf.len() > lim.head {
            return Err(ReadError::Status(431, "request head too large"));
        }
        let n = read_some(s, &mut chunk, deadline)?;
        buf.extend_from_slice(chunk.get(..n).unwrap_or_default());
    };
    if head_end > lim.head {
        return Err(ReadError::Status(431, "request head too large"));
    }
    let bad = ReadError::Status(400, "bad request");
    let head = std::str::from_utf8(buf.get(..head_end).unwrap_or_default())
        .map_err(|_| ReadError::Status(400, "bad request"))?;
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or_default();
    let parts: Vec<&str> = request_line.split(' ').collect();
    let [method, target, version] = parts.as_slice() else {
        return Err(bad);
    };
    if *version != "HTTP/1.1" && *version != "HTTP/1.0" {
        return Err(if version.starts_with("HTTP/") {
            ReadError::Status(505, "http version not supported")
        } else {
            bad
        });
    }
    if *method != "GET" && *method != "POST" {
        return Err(ReadError::Status(405, "method not allowed"));
    }
    if !target.starts_with('/') {
        return Err(bad);
    }
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let mut headers = Vec::new();
    for line in lines {
        if line.starts_with([' ', '\t']) {
            return Err(bad); // obsolete line folding
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(bad);
        };
        if name.is_empty() || !name.chars().all(is_token_char) {
            return Err(bad);
        }
        if value.chars().any(|c| c.is_control() && c != '\t') {
            return Err(bad);
        }
        headers.push((name.to_ascii_lowercase(), value.trim().to_owned()));
        if headers.len() > lim.headers {
            return Err(ReadError::Status(431, "too many headers"));
        }
    }
    let mut req = Request {
        method: (*method).to_owned(),
        path: path.to_owned(),
        query: query.to_owned(),
        headers,
        body: Vec::new(),
    };
    if req.header("transfer-encoding") != One::Absent {
        return Err(ReadError::Status(501, "transfer-encoding not supported"));
    }
    let length = match req.header("content-length") {
        One::Absent => 0,
        One::Repeated => return Err(bad),
        One::Once(v) => {
            if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
                return Err(bad);
            }
            match v.parse::<usize>() {
                Ok(n) if n <= lim.body => n,
                _ => return Err(ReadError::Status(413, "request body too large")),
            }
        }
    };
    let mut body: Vec<u8> = buf.get(head_end + 4..).unwrap_or_default().to_vec();
    while body.len() < length {
        let n = read_some(s, &mut chunk, deadline)?;
        body.extend_from_slice(chunk.get(..n).unwrap_or_default());
    }
    body.truncate(length);
    req.body = body;
    Ok(req)
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        413 => "Content Too Large",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        505 => "HTTP Version Not Supported",
        _ => "Error",
    }
}

/// Writes the response, then closes gracefully: half-close and drain what the client still
/// sends (briefly), so an early refusal is not lost to a connection reset.
pub(crate) fn respond(s: &mut TcpStream, status: u16, content_type: &str, body: &[u8]) {
    let head = format!(
        "HTTP/1.1 {status} {}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\
         Connection: close\r\nCache-Control: no-store\r\nX-Frame-Options: DENY\r\n\
         X-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\n\
         Content-Security-Policy: default-src 'none'; script-src 'unsafe-inline'; \
         style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; \
         frame-ancestors 'none'\r\n\r\n",
        reason(status),
        body.len()
    );
    if s.write_all(head.as_bytes()).is_err() || s.write_all(body).is_err() {
        return;
    }
    let _ = s.flush();
    let _ = s.shutdown(Shutdown::Write);
    let deadline = Instant::now() + Duration::from_millis(500);
    let mut sink = [0u8; 4096];
    let mut drained = 0usize;
    while drained < (1 << 20) {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() || s.set_read_timeout(Some(left)).is_err() {
            break;
        }
        match s.read(&mut sink) {
            Ok(0) | Err(_) => break,
            Ok(n) => drained += n,
        }
    }
}
