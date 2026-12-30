//! Decision OS local dashboard (design: `design/ui.md`), plus the gateway-home file formats it
//! shares with `dos-cli` (`home`, `approvals`, `learned`).
//!
//! The server binds `127.0.0.1` only and answers one request per connection. Every request
//! needs the per-run random token (`X-DOS-Token` header, or `t=` in the query for the page),
//! compared in constant time, and a `Host` of `127.0.0.1:<port>` or `localhost:<port>`
//! (DNS-rebinding defense). A present `Origin` or `Sec-Fetch-Site` must say same origin.
//! Head, header count, body and total request time are bounded; nothing is served from disk.
//!
//! Routes: `GET /` (the page), `GET /api/approvals`, `POST /api/approvals/<id>/approve|deny`
//! (`always` in the query or `{"always": true}` in the body), `GET /api/audit/status`.
//! The dashboard holds no authority: approving flips the pending record the proxy waits on,
//! and the proxy still decides, audits and forwards.
#![forbid(unsafe_code)]

pub mod approvals;
pub mod home;
mod http;
pub mod learned;
mod server;

use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use home::{Home, new_secret_hex};
use http::Limits;
use server::Ctx;

pub struct Config {
    pub home: PathBuf,
    /// 0 picks a free port.
    pub port: u16,
    /// For each whole request.
    pub request_timeout: Duration,
    /// Connections served at once; more are closed at accept.
    pub max_connections: usize,
}

impl Config {
    pub fn new(home: PathBuf) -> Config {
        Config {
            home,
            port: 0,
            request_timeout: Duration::from_secs(5),
            max_connections: 32,
        }
    }
}

pub struct Server {
    listener: TcpListener,
    addr: SocketAddr,
    ctx: Arc<Ctx>,
    max_connections: usize,
}

/// One of the `max_connections` slots; released on drop.
struct Slot(Arc<AtomicUsize>);

impl Slot {
    fn take(active: &Arc<AtomicUsize>, max: usize) -> Option<Slot> {
        let prev = active.fetch_add(1, Ordering::SeqCst);
        let slot = Slot(Arc::clone(active));
        (prev < max).then_some(slot)
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Server {
    /// Binds `127.0.0.1:<port>` and draws a fresh token.
    pub fn bind(cfg: Config) -> std::io::Result<Server> {
        let token = new_secret_hex().map_err(std::io::Error::other)?;
        let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], cfg.port)))?;
        let addr = listener.local_addr()?;
        let ctx = Ctx {
            home: Home(cfg.home),
            token,
            port: addr.port(),
            limits: Limits {
                head: 8 * 1024,
                headers: 64,
                body: 4 * 1024,
                timeout: cfg.request_timeout,
            },
            resolving: std::sync::Mutex::new(()),
        };
        Ok(Server {
            listener,
            addr,
            ctx: Arc::new(ctx),
            max_connections: cfg.max_connections,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    pub fn token(&self) -> &str {
        &self.ctx.token
    }

    /// The page URL with the token, for the user to open.
    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}/?t={}", self.port(), self.ctx.token)
    }

    /// Serves until the process ends; each connection on its own thread.
    pub fn run(self) -> std::io::Result<()> {
        let active = Arc::new(AtomicUsize::new(0));
        for conn in self.listener.incoming() {
            let Ok(stream) = conn else {
                // e.g. out of descriptors: back off instead of spinning
                std::thread::sleep(Duration::from_millis(20));
                continue;
            };
            let Some(slot) = Slot::take(&active, self.max_connections) else {
                continue; // dropping the stream closes it
            };
            let ctx = Arc::clone(&self.ctx);
            // If the thread cannot start, the closure (stream and slot) is dropped.
            let _ = std::thread::Builder::new()
                .name("dos-ui-conn".into())
                .spawn(move || {
                    let _slot = slot;
                    server::serve_conn(&ctx, stream);
                });
        }
        Ok(())
    }
}
