//! Framed transport shared by dos-keyd, the executor and the relay. No keys, no policy: a
//! server answers each request frame with the response frame its handler returns; a client
//! sends one request and reads one response. Linux uses unix sockets, and the server learns
//! each peer's uid from the kernel (`SO_PEERCRED`, decision D-44) and hands it to the handler,
//! which decides per frame kind. Loopback TCP exists for development and tests only (any local
//! user can connect to it; the peer uid is unknown).

use std::io::{Read, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use crate::{
    DecodeError, ReadError, Request, Response, Status, decode_response, encode_request,
    encode_response, read_request_frame, read_response_frame, refusal,
};

/// Most connections served at once; more are closed at accept.
pub const MAX_CONNECTIONS: usize = 16;
/// A connection that sends nothing for this long is closed.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// After a refused header, at most this many unread bytes are drained before closing (so the
/// peer receives the answer instead of a reset on Windows).
pub const DRAIN_LIMIT: u64 = 64 * 1024;

/// Who is on the other end of a connection, as the kernel reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Peer {
    /// The peer's uid from `SO_PEERCRED` (Linux unix sockets). `None` on TCP and on other
    /// platforms: a handler that requires a uid must then refuse.
    pub uid: Option<u32>,
}

/// Turns one request frame from `Peer` into one response frame. Must not panic (the server
/// catches a panic anyway and answers INDETERMINATE).
pub type Handler = Arc<dyn Fn(Peer, &[u8]) -> Vec<u8> + Send + Sync>;

/// The response frame for `r`; never fails (an out-of-bound response becomes INDETERMINATE).
pub fn encode(r: &Response) -> Vec<u8> {
    match encode_response(r) {
        Ok(b) => b,
        Err(_) => {
            encode_response(&refusal(Status::Indeterminate, "internal", "")).unwrap_or_default()
        }
    }
}

/// BAD_REQUEST for a frame that failed to decode.
pub fn bad_request(e: DecodeError) -> Response {
    refusal(
        Status::BadRequest,
        e.code(),
        "the frame is not a canonical keyd v1 request",
    )
}

fn answer(handler: &Handler, peer: Peer, frame: &[u8]) -> Vec<u8> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| handler(peer, frame))).unwrap_or_else(
        |_| {
            encode(&refusal(
                Status::Indeterminate,
                "internal",
                "internal error",
            ))
        },
    )
}

/// Serves one connection: frames in order until the peer closes. A refused header gets one
/// BAD_REQUEST answer, a bounded drain of what the peer already sent, and the connection is
/// closed (no resynchronisation).
pub fn serve_conn<S: Read + Write>(handler: &Handler, peer: Peer, s: &mut S) {
    loop {
        match read_request_frame(s) {
            Ok(frame) => {
                let out = answer(handler, peer, &frame);
                if s.write_all(&out).and_then(|()| s.flush()).is_err() {
                    return;
                }
            }
            Err(ReadError::Closed) | Err(ReadError::Io(_)) => return,
            Err(ReadError::Header(e)) => {
                let _ = s.write_all(&encode(&bad_request(e)));
                let _ = s.flush();
                let mut rest = (&mut *s).take(DRAIN_LIMIT);
                let _ = std::io::copy(&mut rest, &mut std::io::sink());
                return;
            }
        }
    }
}

struct Slot(Arc<AtomicUsize>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn take_slot(n: &Arc<AtomicUsize>) -> Option<Slot> {
    if n.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
        n.fetch_sub(1, Ordering::SeqCst);
        None
    } else {
        Some(Slot(Arc::clone(n)))
    }
}

/// Development transport: loopback TCP only. Not a security boundary.
pub fn serve_tcp(handler: Handler, listener: std::net::TcpListener) -> Result<(), String> {
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    if !addr.ip().is_loopback() {
        return Err(format!("{addr} is not a loopback address; refusing"));
    }
    let busy = Arc::new(AtomicUsize::new(0));
    for conn in listener.incoming() {
        let Ok(mut s) = conn else { continue };
        let Some(slot) = take_slot(&busy) else {
            continue;
        };
        let _ = s.set_read_timeout(Some(IDLE_TIMEOUT));
        let h = Arc::clone(&handler);
        let _ = std::thread::Builder::new()
            .name("keyd-conn".into())
            .spawn(move || {
                let _slot = slot;
                serve_conn(&h, Peer { uid: None }, &mut s);
            });
    }
    Ok(())
}

/// The peer's uid of a unix socket connection (`SO_PEERCRED`). `Err` if the kernel does not
/// answer: the caller closes the connection.
#[cfg(target_os = "linux")]
pub fn peer_uid(s: &std::os::unix::net::UnixStream) -> std::io::Result<Option<u32>> {
    let cred = rustix::net::sockopt::socket_peercred(s)?;
    Ok(Some(cred.uid.as_raw()))
}

/// Other Unix platforms: unknown, so a handler that requires a uid refuses every frame.
#[cfg(all(unix, not(target_os = "linux")))]
pub fn peer_uid(_s: &std::os::unix::net::UnixStream) -> std::io::Result<Option<u32>> {
    Ok(None)
}

/// Production transport on Unix: a socket file chmod'ed to `mode` after bind, inside a
/// directory that limits who can reach it (deployment). Each connection's peer uid is read
/// from the kernel and passed to the handler (E-KEYD-1, D-44).
#[cfg(unix)]
pub fn serve_unix(handler: Handler, path: &std::path::Path, mode: u32) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt as _;
    let _ = std::fs::remove_file(path);
    let listener = std::os::unix::net::UnixListener::bind(path)
        .map_err(|e| format!("cannot bind {}: {e}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .map_err(|e| format!("cannot chmod {}: {e}", path.display()))?;
    let busy = Arc::new(AtomicUsize::new(0));
    for conn in listener.incoming() {
        let Ok(mut s) = conn else { continue };
        let Ok(uid) = peer_uid(&s) else { continue };
        let Some(slot) = take_slot(&busy) else {
            continue;
        };
        let _ = s.set_read_timeout(Some(IDLE_TIMEOUT));
        let h = Arc::clone(&handler);
        let _ = std::thread::Builder::new()
            .name("keyd-conn".into())
            .spawn(move || {
                let _slot = slot;
                serve_conn(&h, Peer { uid }, &mut s);
            });
    }
    Ok(())
}

/// A byte stream to a server.
pub trait Conn: Read + Write + Send {}
impl<T: Read + Write + Send> Conn for T {}

type Connect = Box<dyn Fn() -> std::io::Result<Box<dyn Conn>> + Send + Sync>;

/// One connection, opened on first use and again after any error.
pub struct Client {
    connect: Connect,
    conn: std::sync::Mutex<Option<Box<dyn Conn>>>,
}

impl Client {
    pub fn new(connect: Connect) -> Client {
        Client {
            connect,
            conn: std::sync::Mutex::new(None),
        }
    }

    /// Loopback TCP (development and tests).
    pub fn tcp(addr: String) -> Client {
        Client::new(Box::new(move || {
            let s = std::net::TcpStream::connect(&addr)?;
            if !s.peer_addr()?.ip().is_loopback() {
                return Err(std::io::Error::other("server is not on a loopback address"));
            }
            s.set_read_timeout(Some(Duration::from_secs(120)))?;
            Ok(Box::new(s) as Box<dyn Conn>)
        }))
    }

    #[cfg(unix)]
    pub fn unix(path: std::path::PathBuf) -> Client {
        Client::new(Box::new(move || {
            let s = std::os::unix::net::UnixStream::connect(&path)?;
            s.set_read_timeout(Some(Duration::from_secs(120)))?;
            Ok(Box::new(s) as Box<dyn Conn>)
        }))
    }

    /// `--tcp ADDR` or `--unix PATH`.
    pub fn from_flag(flag: &str, addr: &str) -> Result<Client, String> {
        match flag {
            "tcp" => Ok(Client::tcp(addr.to_owned())),
            #[cfg(unix)]
            "unix" => Ok(Client::unix(addr.into())),
            _ => Err(format!("unknown transport {flag}")),
        }
    }

    /// One round trip. `Err` means the server could not be asked: the caller refuses.
    pub fn call(&self, r: &Request) -> Result<Response, String> {
        let frame = encode_request(r).map_err(|e| format!("cannot encode ({})", e.0.code()))?;
        let mut guard = self.conn.lock().map_err(|_| "client lock poisoned")?;
        if guard.is_none() {
            *guard = Some((self.connect)().map_err(|e| format!("unreachable: {e}"))?);
        }
        let Some(c) = guard.as_mut() else {
            return Err("unreachable".into());
        };
        let out = c
            .write_all(&frame)
            .and_then(|()| c.flush())
            .map_err(|e| e.to_string())
            .and_then(|()| read_response_frame(c).map_err(|e| format!("{e:?}")))
            .and_then(|b| decode_response(&b).map_err(|e| e.code().to_owned()));
        if out.is_err() {
            *guard = None;
        }
        out.map_err(|e| format!("round trip failed: {e}"))
    }
}
