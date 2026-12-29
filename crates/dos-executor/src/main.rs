//! `dos-executor serve --home DIR --server NAME --keyd-pub HEX (--keyd-tcp ADDR | --keyd-unix PATH)
//!     (--unix PATH [--mode OCTAL] --relay-uid UID | --tcp 127.0.0.1:PORT) [--pass-env NAME]...
//!     -- UPSTREAM...`
//!
//! On a unix socket only the relay's uid may send EXECUTE (E-KEYD-1, D-44). TCP is
//! development-only and loopback only.
//!
//! Run it as its own OS user, with the upstream's credentials in its environment (passed to
//! the upstream only if named by `--pass-env`). Ready line on stderr:
//! `dos-executor: listening on <addr>`.
#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use dos_executor::{Config, Executor};
use dos_keyd_proto::net::{Client, Handler};

fn run() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    if args.next().as_deref() != Some("serve") {
        return Err("expected `serve`".into());
    }
    let (mut home, mut server, mut keyd_pub, mut keyd) = (None, None, None, None);
    let (mut unix, mut tcp, mut mode) = (None::<PathBuf>, None::<String>, 0o600u32);
    let (mut pass_env, mut upstream) = (Vec::new(), Vec::new());
    let mut relay_uid = None::<u32>;
    while let Some(a) = args.next() {
        let mut val = || args.next().ok_or(format!("{a} needs a value"));
        match a.as_str() {
            "--home" => home = Some(PathBuf::from(val()?)),
            "--server" => server = Some(val()?),
            "--keyd-pub" => {
                let hex = val()?;
                keyd_pub = Some(
                    dos_core::sign::hex_decode_array::<32>(hex.trim())
                        .map_err(|_| "--keyd-pub is 64 hex digits")?,
                );
            }
            "--keyd-tcp" => keyd = Some(Client::from_flag("tcp", &val()?)?),
            "--keyd-unix" => keyd = Some(Client::from_flag("unix", &val()?)?),
            "--unix" => unix = Some(PathBuf::from(val()?)),
            "--tcp" => tcp = Some(val()?),
            "--mode" => {
                mode = u32::from_str_radix(&val()?, 8).map_err(|_| "--mode is octal")?;
            }
            "--pass-env" => pass_env.push(val()?),
            "--relay-uid" => {
                relay_uid = Some(val()?.parse().map_err(|_| "--relay-uid is a number")?);
            }
            "--" => upstream.extend(args.by_ref()),
            other => return Err(format!("unknown argument {other}")),
        }
    }
    match (&unix, relay_uid) {
        (Some(_), None) => return Err("--unix needs --relay-uid".into()),
        (None, Some(_)) => return Err("peer uids cannot be checked on TCP; use --unix".into()),
        _ => {}
    }
    let exec = Executor::open(Config {
        relay_uid,
        home: home.ok_or("--home is required")?,
        server: server.ok_or("--server is required")?,
        keyd_pub: keyd_pub.ok_or("--keyd-pub is required")?,
        keyd: keyd.ok_or("--keyd-tcp or --keyd-unix is required")?,
        upstream,
        upstream_timeout: Duration::from_secs(60),
        pass_env,
    })?;
    let exec = Arc::new(exec);
    let handler: Handler =
        Arc::new(move |p: dos_keyd_proto::net::Peer, f: &[u8]| exec.handle_frame(p, f));
    match (unix, tcp) {
        (Some(path), None) => {
            #[cfg(unix)]
            {
                eprintln!("dos-executor: listening on {}", path.display());
                dos_keyd_proto::net::serve_unix(handler, &path, mode)
            }
            #[cfg(not(unix))]
            {
                let _ = (path, mode, handler);
                Err("--unix is not available on this platform".into())
            }
        }
        (None, Some(addr)) => {
            let l = std::net::TcpListener::bind(&addr).map_err(|e| format!("bind {addr}: {e}"))?;
            let local = l.local_addr().map_err(|e| e.to_string())?;
            let _ = mode;
            eprintln!("dos-executor: listening on {local}");
            dos_keyd_proto::net::serve_tcp(handler, l)
        }
        _ => Err("exactly one of --unix or --tcp".into()),
    }
}

fn main() {
    if let Err(e) = run() {
        eprintln!("dos-executor: {e}");
        std::process::exit(2);
    }
}
