//! Minimal HTTP/1.1 connector. Only `http://host[:port]/path` URLs whose `(host, port)` is
//! exactly an origin in the grant. The host is resolved once by the broker, every address is
//! checked, and the connection goes only to those addresses (no re-resolution, so no DNS
//! rebinding). No redirects are followed, no environment proxy is used, no TLS (`https` is
//! refused until the licence question in ESCALATION E17 is settled), sizes and time bounded.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use crate::manifest::HttpGrant;
use crate::{BrokerError, Output};

const MAX_URL_BYTES: usize = 2048;
const MAX_HEAD_BYTES: u64 = 16 * 1024;

/// Name resolution, injectable for tests. The broker checks every address it returns.
pub trait Resolver: Send + Sync {
    fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<IpAddr>>;
}

/// The operating system resolver.
pub struct SystemResolver;

impl Resolver for SystemResolver {
    fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<IpAddr>> {
        Ok((host, port).to_socket_addrs()?.map(|a| a.ip()).collect())
    }
}

/// A parsed, granted request target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Target {
    pub host: String,
    pub port: u16,
    /// Origin-form request target, starts with `/`.
    pub path: String,
}

impl Target {
    pub(crate) fn resource(&self) -> String {
        format!("http://{}:{}{}", self.host, self.port, self.path)
    }
}

fn bad_url(detail: &str) -> BrokerError {
    BrokerError::new("bad_url", detail)
}

/// An exact host: a lower-case DNS name or a dotted-quad IPv4 literal. No patterns, ports,
/// paths, IPv6 literals, trailing dots, or numeric forms like `127.1` or `2130706433`.
pub(crate) fn valid_host(h: &str) -> bool {
    if h.is_empty() || h.len() > 253 {
        return false;
    }
    if !h
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
    {
        return false;
    }
    let labels: Vec<&str> = h.split('.').collect();
    if labels
        .iter()
        .any(|l| l.is_empty() || l.len() > 63 || l.starts_with('-') || l.ends_with('-'))
    {
        return false;
    }
    // A name whose last label is numeric is an address: only the canonical dotted quad.
    let last_numeric = labels
        .last()
        .is_some_and(|l| l.bytes().all(|b| b.is_ascii_digit()));
    if last_numeric {
        return match h.parse::<Ipv4Addr>() {
            Ok(ip) => ip.to_string() == h,
            Err(_) => false,
        };
    }
    true
}

pub(crate) fn parse_url(u: &str) -> Result<Target, BrokerError> {
    if u.len() > MAX_URL_BYTES {
        return Err(bad_url("url too long"));
    }
    if !u.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(bad_url("url has spaces, controls or non-ASCII"));
    }
    let rest = u
        .strip_prefix("http://")
        .ok_or_else(|| bad_url("only http:// URLs"))?;
    if rest.contains('#') || rest.contains('\\') {
        return Err(bad_url("fragment or backslash"));
    }
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    if authority.contains(['@', '[', ']', '%']) {
        return Err(bad_url("userinfo, IPv6 literal or escape in the authority"));
    }
    let (host, port) = match authority.rsplit_once(':') {
        None => (authority, 80u16),
        Some((h, p)) => {
            if p.is_empty()
                || p.len() > 5
                || p.starts_with('0')
                || !p.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(bad_url("bad port"));
            }
            let port: u16 = p.parse().map_err(|_| bad_url("bad port"))?;
            (h, port)
        }
    };
    let host = host.to_ascii_lowercase();
    if !valid_host(&host) {
        return Err(bad_url("bad host"));
    }
    let path = if tail.is_empty() {
        "/".to_owned()
    } else if tail.starts_with('?') {
        format!("/{tail}")
    } else {
        tail.to_owned()
    };
    Ok(Target { host, port, path })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Class {
    Global,
    Loopback,
    Private,
    LinkLocal,
    Forbidden,
}

fn classify_v4(ip: Ipv4Addr) -> Class {
    let [a, b, c, _] = ip.octets();
    match (a, b, c) {
        (127, _, _) => Class::Loopback,
        (10, _, _) | (192, 168, _) => Class::Private,
        (172, 16..=31, _) => Class::Private,
        (169, 254, _) => Class::LinkLocal,
        (0, _, _)
        | (100, 64..=127, _)
        | (192, 0, 0)
        | (192, 0, 2)
        | (192, 88, 99)
        | (198, 18..=19, _)
        | (198, 51, 100)
        | (203, 0, 113)
        | (224..=255, _, _) => Class::Forbidden,
        _ => Class::Global,
    }
}

fn v4_of(hi: u16, lo: u16) -> Ipv4Addr {
    let [a, b] = hi.to_be_bytes();
    let [c, d] = lo.to_be_bytes();
    Ipv4Addr::new(a, b, c, d)
}

fn classify_v6(ip: Ipv6Addr) -> Class {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return classify_v4(v4);
    }
    let [s0, s1, s2, s3, s4, s5, s6, s7] = ip.segments();
    if ip == Ipv6Addr::LOCALHOST {
        return Class::Loopback;
    }
    // Unspecified and the deprecated IPv4-compatible ::a.b.c.d.
    if s0 == 0 && s1 == 0 && s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0 {
        return Class::Forbidden;
    }
    // NAT64 well-known prefix: judged by the embedded IPv4.
    if s0 == 0x64 && s1 == 0xff9b && s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0 {
        return classify_v4(v4_of(s6, s7));
    }
    // 6to4: judged by the embedded IPv4.
    if s0 == 0x2002 {
        return classify_v4(v4_of(s1, s2));
    }
    match s0 {
        0xfc00..=0xfdff => Class::Private,
        0xfe80..=0xfebf => Class::LinkLocal,
        // site-local, multicast
        0xfec0..=0xffff => Class::Forbidden,
        // 64:ff9b:1::/48 local NAT64, 100::/64 discard, 2001::/23 protocol assignments
        // (Teredo, benchmarking, ORCHID), 2001:db8::/32 and 3fff::/20 documentation,
        // 5f00::/16 SRv6.
        0x64 if s1 == 0xff9b => Class::Forbidden,
        0x100 => Class::Forbidden,
        0x2001 if s1 < 0x200 || s1 == 0xdb8 => Class::Forbidden,
        0x3fff if s1 < 0x1000 => Class::Forbidden,
        0x5f00 => Class::Forbidden,
        // Everything outside 2000::/3 is unassigned or special.
        0x0000..=0x1fff | 0x4000..=0xfbff => Class::Forbidden,
        _ => Class::Global,
    }
}

fn allowed(ip: IpAddr, g: &HttpGrant) -> bool {
    let class = match ip {
        IpAddr::V4(v4) => classify_v4(v4),
        IpAddr::V6(v6) => classify_v6(v6),
    };
    match class {
        Class::Global => true,
        Class::Loopback => g.allow_loopback,
        Class::Private => g.allow_private,
        Class::LinkLocal => g.allow_link_local,
        Class::Forbidden => false,
    }
}

fn outside(detail: &str) -> BrokerError {
    BrokerError::new("outside_grant", detail)
}

fn http_err(detail: &str) -> BrokerError {
    BrokerError::new("http", detail)
}

/// The target is exactly one of the granted origins.
pub(crate) fn check_origin(t: &Target, g: &HttpGrant) -> Result<(), BrokerError> {
    if g.hosts.iter().any(|h| h.host == t.host && h.port == t.port) {
        Ok(())
    } else {
        Err(outside("origin not in the grant"))
    }
}

fn remaining(deadline: Instant) -> Result<Duration, BrokerError> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        Err(http_err("timeout"))
    } else {
        Ok(left)
    }
}

/// Performs the request. `body` is `Some` for POST.
pub(crate) fn request(
    t: &Target,
    body: Option<&[u8]>,
    g: &HttpGrant,
    resolver: &Arc<dyn Resolver>,
) -> Result<Output, BrokerError> {
    check_origin(t, g)?;
    if let Some(b) = body
        && b.len() as u64 > g.max_request_bytes
    {
        return Err(BrokerError::new("too_large", "request body over the grant"));
    }
    // The deadline covers name resolution too.
    let deadline = Instant::now() + Duration::from_millis(g.timeout_ms);
    let addrs = match t.host.parse::<Ipv4Addr>() {
        Ok(ip) => vec![IpAddr::V4(ip)],
        Err(_) => resolve_within(resolver, &t.host, t.port, deadline)?,
    };
    if addrs.is_empty() {
        return Err(outside("host resolves to no address"));
    }
    if !addrs.iter().all(|ip| allowed(*ip, g)) {
        return Err(outside(
            "a resolved address is in a class the grant does not allow",
        ));
    }
    let mut stream = None;
    for ip in &addrs {
        let left = remaining(deadline)?;
        if let Ok(s) = TcpStream::connect_timeout(&SocketAddr::new(*ip, t.port), left) {
            stream = Some(s);
            break;
        }
    }
    let mut s = stream.ok_or_else(|| http_err("connect failed"))?;
    let host_header = if t.port == 80 {
        t.host.clone()
    } else {
        format!("{}:{}", t.host, t.port)
    };
    let method = if body.is_some() { "POST" } else { "GET" };
    let mut req = format!(
        "{method} {} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: decision-os-broker\r\nAccept-Encoding: identity\r\nConnection: close\r\n",
        t.path
    )
    .into_bytes();
    if let Some(b) = body {
        req.extend_from_slice(
            format!(
                "Content-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
                b.len()
            )
            .as_bytes(),
        );
        req.extend_from_slice(b);
    } else {
        req.extend_from_slice(b"\r\n");
    }
    s.set_write_timeout(Some(remaining(deadline)?))
        .map_err(|_| http_err("socket"))?;
    s.write_all(&req).map_err(|_| http_err("send failed"))?;
    let limit = MAX_HEAD_BYTES.saturating_add(g.max_response_bytes);
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        s.set_read_timeout(Some(remaining(deadline)?))
            .map_err(|_| http_err("socket"))?;
        let n = match s.read(&mut chunk) {
            Ok(n) => n,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return Err(http_err("timeout"));
            }
            Err(_) => return Err(http_err("receive failed")),
        };
        if n == 0 {
            break;
        }
        buf.extend_from_slice(chunk.get(..n).unwrap_or_default());
        if buf.len() as u64 > limit {
            return Err(BrokerError::new("too_large", "response over the grant"));
        }
    }
    parse_response(&buf, g.max_response_bytes)
}

/// Most resolver threads that may be running at once, across all brokers in the process. A
/// lookup abandoned at its deadline keeps its slot until its thread really ends, so lookups
/// that hang cannot pile up threads (RT2-1); at the cap a call refuses at once.
const MAX_RESOLVER_THREADS: usize = 16;
static RESOLVER_THREADS: AtomicUsize = AtomicUsize::new(0);

/// Gives the slot back when the resolver thread ends (also on panic).
struct Slot;
impl Drop for Slot {
    fn drop(&mut self) {
        RESOLVER_THREADS.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Runs the resolver on its own thread and waits at most until `deadline`. The system
/// resolver has no timeout of its own; a lookup still running at the deadline is abandoned
/// (its thread finishes on its own) and the call refuses.
fn resolve_within(
    resolver: &Arc<dyn Resolver>,
    host: &str,
    port: u16,
    deadline: Instant,
) -> Result<Vec<IpAddr>, BrokerError> {
    let left = remaining(deadline)?;
    RESOLVER_THREADS
        .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
            (n < MAX_RESOLVER_THREADS).then_some(n + 1)
        })
        .map_err(|_| http_err("too many name resolutions in flight"))?;
    let slot = Slot;
    let (tx, rx) = mpsc::channel();
    let r = Arc::clone(resolver);
    let h = host.to_owned();
    std::thread::Builder::new()
        .name("dos-broker-resolve".into())
        .spawn(move || {
            let _slot = slot;
            let _ = tx.send(r.resolve(&h, port));
        })
        .map_err(|_| http_err("cannot start resolver"))?;
    match rx.recv_timeout(left) {
        Ok(Ok(addrs)) => Ok(addrs),
        Ok(Err(_)) => Err(http_err("name resolution failed")),
        Err(mpsc::RecvTimeoutError::Timeout) => Err(http_err("timeout (name resolution)")),
        Err(mpsc::RecvTimeoutError::Disconnected) => Err(http_err("name resolution failed")),
    }
}

fn parse_response(buf: &[u8], max_body: u64) -> Result<Output, BrokerError> {
    let end = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| http_err("incomplete response head"))?;
    let head = std::str::from_utf8(buf.get(..end).unwrap_or_default())
        .map_err(|_| http_err("response head is not UTF-8"))?;
    let rest = buf.get(end + 4..).unwrap_or_default();
    // Every line of the head is visible ASCII, space or tab only: a bare CR or LF (which
    // another parser would treat as a line end, RT2-2), controls, and obs-fold continuation
    // lines refuse, so no header can hide inside another.
    let mut lines = head.split("\r\n");
    for line in head.split("\r\n") {
        if !line
            .bytes()
            .all(|b| b == b'\t' || (0x20..=0x7e).contains(&b))
        {
            return Err(http_err("control byte or bare CR/LF in the response head"));
        }
        if line.starts_with([' ', '\t']) {
            return Err(http_err("obsolete line folding in the response head"));
        }
    }
    let status_line = lines.next().unwrap_or_default();
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().unwrap_or_default();
    let code = parts.next().unwrap_or_default();
    if !(version == "HTTP/1.1" || version == "HTTP/1.0")
        || code.len() != 3
        || !code.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(http_err("bad status line"));
    }
    let status: u16 = code.parse().map_err(|_| http_err("bad status"))?;
    if !(200..=599).contains(&status) {
        return Err(http_err("unsupported status"));
    }
    let mut content_length: Option<u64> = None;
    for line in lines {
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| http_err("bad header line"))?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
        {
            return Err(http_err("bad header name"));
        }
        let value = value.trim();
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(http_err("transfer-encoding is not supported"));
        }
        if name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some()
                || value.is_empty()
                || !value.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(http_err("bad content-length"));
            }
            let n: u64 = value.parse().map_err(|_| http_err("bad content-length"))?;
            if n > max_body {
                return Err(BrokerError::new("too_large", "response over the grant"));
            }
            content_length = Some(n);
        }
    }
    let body = match content_length {
        Some(n) => {
            let n = usize::try_from(n).map_err(|_| http_err("bad content-length"))?;
            rest.get(..n)
                .ok_or_else(|| http_err("response shorter than content-length"))?
        }
        None => rest,
    };
    if body.len() as u64 > max_body {
        return Err(BrokerError::new("too_large", "response over the grant"));
    }
    Ok(Output::Http {
        status,
        body: body.to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts() {
        for ok in ["a.com", "api.example.com", "127.0.0.1", "x-y.z"] {
            assert!(valid_host(ok), "{ok}");
        }
        for bad in [
            "",
            "*.a.com",
            "a..b",
            ".a",
            "a.",
            "-a.com",
            "127.1",
            "2130706433",
            "0177.0.0.1",
            "a.com:80",
            "A.com",
            "a_b.com",
            "::1",
        ] {
            assert!(!valid_host(bad), "{bad}");
        }
    }

    #[test]
    fn classes() {
        let c = |s: &str| match s
            .parse::<IpAddr>()
            .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
        {
            IpAddr::V4(v) => classify_v4(v),
            IpAddr::V6(v) => classify_v6(v),
        };
        assert_eq!(c("8.8.8.8"), Class::Global);
        assert_eq!(c("2606:4700::1111"), Class::Global);
        assert_eq!(c("::ffff:8.8.8.8"), Class::Global);
        assert_eq!(c("172.15.0.1"), Class::Global);
        assert_eq!(c("172.32.0.1"), Class::Global);
        assert_eq!(c("172.31.0.1"), Class::Private);
        assert_eq!(c("2002:0808:0808::1"), Class::Global);
        assert_eq!(c("2001:4860::1"), Class::Global);
        assert_eq!(c("2001:0:1::1"), Class::Forbidden);
    }
}
