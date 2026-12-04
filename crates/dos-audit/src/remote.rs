//! Remote anchor: the signed head in an HTTP object store (PUT to publish, GET to read).
//! Feature `remote-anchor`. ESCALATION.md E10, E-A1; design/e10-audit.md.
//!
//! No vetted HTTP or TLS client is in the workspace, so the built-in transport is a minimal
//! plain HTTP/1.1 client over `std::net` (loopback unless explicitly allowed, see
//! `AnchorUrl::parse`). The store must keep the head out of the log writer's reach (S3 Object
//! Lock behind a TLS sidecar, another host) and should refuse a lower seq than it holds; the
//! signature binds the head to the key and the log id.

use std::io::{Read as _, Write as _};
use std::net::{TcpStream, ToSocketAddrs as _};
use std::time::Duration;

use dos_core::sign::SigningKey;
use dos_core::store::{KeyStore, StoreError};

use crate::anchor::{AnchorSink, Head, own_key, parse_named_head, signed_named_head};
use crate::config::AnchorUrl;
use crate::verify::{VerifyError, VerifyErrorKind};

const TIMEOUT: Duration = Duration::from_secs(5);
/// Largest response accepted (headers and body); a head line is under 400 bytes.
const MAX_RESPONSE: u64 = 64 * 1024;

/// One HTTP exchange: `(status, body)`. Any transport, protocol or size error is `Err`.
fn exchange(
    url: &AnchorUrl,
    method: &str,
    body: Option<&[u8]>,
    token: Option<&str>,
) -> Result<(u16, Vec<u8>), StoreError> {
    let unavailable = |_| StoreError::Unavailable;
    let host = url.host.trim_start_matches('[').trim_end_matches(']');
    let addrs = (host, url.port).to_socket_addrs().map_err(unavailable)?;
    let mut stream = None;
    for a in addrs {
        if let Ok(s) = TcpStream::connect_timeout(&a, TIMEOUT) {
            stream = Some(s);
            break;
        }
    }
    let mut s = stream.ok_or(StoreError::Unavailable)?;
    s.set_read_timeout(Some(TIMEOUT)).map_err(unavailable)?;
    s.set_write_timeout(Some(TIMEOUT)).map_err(unavailable)?;
    let mut req = format!(
        "{method} {} HTTP/1.1\r\nHost: {}:{}\r\nConnection: close\r\nAccept: application/json\r\n",
        url.path, url.host, url.port
    );
    if let Some(t) = token {
        if t.bytes().any(|b| b < b' ' || b == 0x7f) {
            return Err(StoreError::InvalidInput);
        }
        req.push_str(&format!("Authorization: Bearer {t}\r\n"));
    }
    let body = body.unwrap_or_default();
    if method == "PUT" {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        ));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).map_err(unavailable)?;
    s.write_all(body).map_err(unavailable)?;
    s.flush().map_err(unavailable)?;
    let mut resp = Vec::new();
    s.take(MAX_RESPONSE + 1)
        .read_to_end(&mut resp)
        .map_err(unavailable)?;
    if resp.len() as u64 > MAX_RESPONSE {
        return Err(StoreError::Unavailable);
    }
    parse_response(&resp)
}

/// Parses a complete `Connection: close` response. Chunked encoding, a body shorter or
/// longer than `Content-Length`, or a malformed status line is an error.
fn parse_response(resp: &[u8]) -> Result<(u16, Vec<u8>), StoreError> {
    let bad = StoreError::Unavailable;
    let end = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or(bad.clone())?;
    let head = std::str::from_utf8(resp.get(..end).ok_or(bad.clone())?).map_err(|_| bad.clone())?;
    let body = resp.get(end + 4..).ok_or(bad.clone())?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().ok_or(bad.clone())?;
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().unwrap_or_default();
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(bad);
    }
    let status: u16 = parts
        .next()
        .and_then(|c| (c.len() == 3).then_some(c))
        .and_then(|c| c.parse().ok())
        .ok_or(bad.clone())?;
    let mut length: Option<usize> = None;
    for l in lines {
        let (k, v) = l.split_once(':').ok_or(bad.clone())?;
        let k = k.trim();
        if k.eq_ignore_ascii_case("transfer-encoding") {
            return Err(bad);
        }
        if k.eq_ignore_ascii_case("content-length") {
            let n: usize = v.trim().parse().map_err(|_| bad.clone())?;
            if length.is_some_and(|m| m != n) {
                return Err(bad);
            }
            length = Some(n);
        }
    }
    if length.is_some_and(|n| n != body.len()) {
        return Err(bad);
    }
    Ok((status, body.to_vec()))
}

/// Reads and verifies the head at `url` for `log_id`. 404: `Ok(None)`.
pub(crate) fn read_head(
    url: &AnchorUrl,
    token: Option<&str>,
    keys: &dyn KeyStore,
    now_unix_ms: i64,
    log_id: &str,
) -> Result<Option<Head>, VerifyError> {
    let io = || VerifyError {
        line: None,
        kind: VerifyErrorKind::Io,
    };
    let (status, body) = exchange(url, "GET", None, token).map_err(|_| io())?;
    match status {
        404 => Ok(None),
        200..=299 => parse_named_head(&body, keys, now_unix_ms, log_id).map(Some),
        _ => Err(io()),
    }
}

/// The head of one log in an HTTP object store.
pub struct RemoteAnchor {
    url: AnchorUrl,
    log_id: String,
    key: SigningKey,
    token: Option<String>,
}

impl RemoteAnchor {
    pub fn new(url: AnchorUrl, log_id: String, key: SigningKey, token: Option<String>) -> Self {
        RemoteAnchor {
            url,
            log_id,
            key,
            token,
        }
    }
}

impl AnchorSink for RemoteAnchor {
    fn publish(&self, head: &Head) -> Result<(), StoreError> {
        let body = signed_named_head(&self.key, &self.log_id, head)?;
        match exchange(&self.url, "PUT", Some(&body), self.token.as_deref())? {
            (200..=299, _) => Ok(()),
            _ => Err(StoreError::Unavailable),
        }
    }

    fn latest(&self) -> Result<Option<Head>, StoreError> {
        let keys = own_key(&self.key);
        read_head(&self.url, self.token.as_deref(), &keys, 0, &self.log_id)
            .map_err(|_| StoreError::Unavailable)
    }
}

#[cfg(test)]
mod tests {
    use super::parse_response;

    #[test]
    fn responses_are_parsed_strictly() {
        let ok = parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi");
        assert_eq!(ok, Ok((200, b"hi".to_vec())));
        for bad in [
            &b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nhi"[..],
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\n",
            b"HTTP/1.1 20 OK\r\n\r\n",
            b"HTTP/2 200 OK\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nbroken header\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nhi",
            b"HTTP/1.1 200 OK",
        ] {
            assert!(
                parse_response(bad).is_err(),
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }
    }
}
