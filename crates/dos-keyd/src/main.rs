//! `dos-keyd serve --home DIR --policy FILE --client NAME --server NAME
//!     (--unix PATH [--mode OCTAL] | --tcp 127.0.0.1:PORT) [--irreversible TOOL]... -- UPSTREAM...`
//!
//! Run it as its own OS user (`deploy/keyd/`). It prints one line to stderr when it listens:
//! `dos-keyd: listening on <addr> kid <decision kid>`.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use dos_keyd::{Config, Keyd};

fn usage() -> i32 {
    eprintln!(
        "usage: dos-keyd serve --home DIR --policy FILE --client NAME --server NAME \
         (--unix PATH [--mode OCTAL] | --tcp 127.0.0.1:PORT) [--irreversible TOOL]... -- UPSTREAM..."
    );
    2
}

fn run() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    if args.next().as_deref() != Some("serve") {
        return Err("expected `serve`".into());
    }
    let (mut home, mut policy, mut client, mut server) = (None, None, None, None);
    let (mut unix, mut tcp, mut mode) = (None::<PathBuf>, None::<String>, 0o600u32);
    let mut irreversible = BTreeSet::new();
    let mut upstream = Vec::new();
    while let Some(a) = args.next() {
        let mut val = || args.next().ok_or(format!("{a} needs a value"));
        match a.as_str() {
            "--home" => home = Some(PathBuf::from(val()?)),
            "--policy" => policy = Some(PathBuf::from(val()?)),
            "--client" => client = Some(val()?),
            "--server" => server = Some(val()?),
            "--unix" => unix = Some(PathBuf::from(val()?)),
            "--tcp" => tcp = Some(val()?),
            "--mode" => {
                mode = u32::from_str_radix(&val()?, 8).map_err(|_| "--mode is octal")?;
            }
            "--irreversible" => {
                irreversible.insert(val()?);
            }
            "--" => {
                upstream.extend(args.by_ref());
            }
            other => return Err(format!("unknown argument {other}")),
        }
    }
    let policy = policy.ok_or("--policy is required")?;
    let policy_text = std::fs::read_to_string(&policy)
        .map_err(|e| format!("cannot read {}: {e}", policy.display()))?;
    let keyd = Keyd::open(Config {
        home: home.ok_or("--home is required")?,
        policy_text,
        policy_origin: policy.display().to_string(),
        client: client.ok_or("--client is required")?,
        server: server.ok_or("--server is required")?,
        irreversible,
        upstream,
        upstream_timeout: Duration::from_secs(60),
    })?;
    let kid = keyd.kid_hex();
    let keyd = Arc::new(keyd);
    match (unix, tcp) {
        (Some(_p), None) => {
            #[cfg(unix)]
            {
                eprintln!("dos-keyd: listening on {} kid {kid}", _p.display());
                dos_keyd::serve_unix(keyd, &_p, mode)
            }
            #[cfg(not(unix))]
            {
                let _ = (mode, keyd);
                Err("--unix is not available on this platform".into())
            }
        }
        (None, Some(addr)) => {
            let l = std::net::TcpListener::bind(&addr).map_err(|e| format!("bind {addr}: {e}"))?;
            let local = l.local_addr().map_err(|e| e.to_string())?;
            if !local.ip().is_loopback() {
                return Err(format!("{local} is not loopback; refusing"));
            }
            let _ = mode;
            eprintln!("dos-keyd: listening on {local} kid {kid}");
            dos_keyd::serve_tcp(keyd, l)
        }
        _ => Err("exactly one of --unix or --tcp".into()),
    }
}

fn main() {
    if std::env::args().len() < 2 {
        std::process::exit(usage());
    }
    if let Err(e) = run() {
        eprintln!("dos-keyd: {e}");
        std::process::exit(2);
    }
}
