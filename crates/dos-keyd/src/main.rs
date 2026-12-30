//! `dos-keyd serve --home DIR --policy FILE --tools FILE --client NAME --server NAME
//!     (--unix PATH [--mode OCTAL] --relay-uid UID --executor-uid UID | --tcp 127.0.0.1:PORT)
//!     [--reversible TOOL]...`
//!
//! Every tool not named by `--reversible` is irreversible and refused until the dos-cell lock is
//! wired (D-44); a tool marked `destructiveHint` in the manifest is irreversible regardless.
//!
//! On a unix socket the peer uids are required (E-KEYD-1, D-44): TOOL_CALL and LIST_TOOLS only
//! from the relay's uid, SPEND only from the executor's. TCP is development-only, loopback
//! only, with no peer check (E-KEYD-2: Windows is not a keyd host).
//!
//! Run it as its own OS user (`deploy/keyd/`). It prints one line to stderr when it listens:
//! `dos-keyd: listening on <addr> kid <decision kid> pub <decision verifying key hex>`.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use dos_keyd::{Config, Keyd, PeerUids};
use dos_keyd_proto::net::Handler;

fn read(path: &Path) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))
}

fn run() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    if args.next().as_deref() != Some("serve") {
        return Err("expected `serve`".into());
    }
    let (mut home, mut policy, mut tools, mut client, mut server) = (None, None, None, None, None);
    let (mut unix, mut tcp, mut mode) = (None::<PathBuf>, None::<String>, 0o600u32);
    let mut reversible = BTreeSet::new();
    let (mut relay_uid, mut executor_uid) = (None::<u32>, None::<u32>);
    while let Some(a) = args.next() {
        let mut val = || args.next().ok_or(format!("{a} needs a value"));
        match a.as_str() {
            "--home" => home = Some(PathBuf::from(val()?)),
            "--policy" => policy = Some(PathBuf::from(val()?)),
            "--tools" => tools = Some(PathBuf::from(val()?)),
            "--client" => client = Some(val()?),
            "--server" => server = Some(val()?),
            "--unix" => unix = Some(PathBuf::from(val()?)),
            "--tcp" => tcp = Some(val()?),
            "--mode" => {
                mode = u32::from_str_radix(&val()?, 8).map_err(|_| "--mode is octal")?;
            }
            "--relay-uid" => {
                relay_uid = Some(val()?.parse().map_err(|_| "--relay-uid is a number")?);
            }
            "--executor-uid" => {
                executor_uid = Some(val()?.parse().map_err(|_| "--executor-uid is a number")?);
            }
            "--reversible" => {
                reversible.insert(val()?);
            }
            other => return Err(format!("unknown argument {other}")),
        }
    }
    let policy: PathBuf = policy.ok_or("--policy is required")?;
    let tools_path: PathBuf = tools.ok_or("--tools is required")?;
    let tools: serde_json::Value = serde_json::from_str(&read(&tools_path)?)
        .map_err(|e| format!("{}: {e}", tools_path.display()))?;
    let peers = match (&unix, relay_uid, executor_uid) {
        (Some(_), Some(relay), Some(executor)) => Some(PeerUids { relay, executor }),
        (Some(_), _, _) => return Err("--unix needs --relay-uid and --executor-uid".into()),
        (None, None, None) => None,
        (None, _, _) => {
            return Err("peer uids cannot be checked on TCP; use --unix".into());
        }
    };
    let keyd = Keyd::open(Config {
        peers,
        home: home.ok_or("--home is required")?,
        policy_text: read(&policy)?,
        policy_origin: policy.display().to_string(),
        client: client.ok_or("--client is required")?,
        server: server.ok_or("--server is required")?,
        tools,
        reversible,
    })?;
    let ready = format!("kid {} pub {}", keyd.kid_hex(), keyd.verifying_key_hex());
    let keyd = Arc::new(keyd);
    let handler: Handler =
        Arc::new(move |p: dos_keyd_proto::net::Peer, f: &[u8]| keyd.handle_frame(p, f));
    match (unix, tcp) {
        (Some(path), None) => {
            #[cfg(unix)]
            {
                eprintln!("dos-keyd: listening on {} {ready}", path.display());
                dos_keyd_proto::net::serve_unix(handler, &path, mode)
            }
            #[cfg(not(unix))]
            {
                let _ = (path, mode, handler, ready);
                Err("--unix is not available on this platform".into())
            }
        }
        (None, Some(addr)) => {
            let l = std::net::TcpListener::bind(&addr).map_err(|e| format!("bind {addr}: {e}"))?;
            let local = l.local_addr().map_err(|e| e.to_string())?;
            let _ = mode;
            eprintln!("dos-keyd: listening on {local} {ready}");
            dos_keyd_proto::net::serve_tcp(handler, l)
        }
        _ => Err("exactly one of --unix or --tcp".into()),
    }
}

fn main() {
    if let Err(e) = run() {
        eprintln!("dos-keyd: {e}");
        std::process::exit(2);
    }
}
