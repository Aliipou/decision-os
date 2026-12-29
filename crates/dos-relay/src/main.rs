//! `dos-relay (--keyd-unix PATH | --keyd-tcp ADDR) (--exec-unix PATH | --exec-tcp ADDR)`:
//! MCP on stdio; keyd and executor frames on their sockets.
#![forbid(unsafe_code)]

use dos_relay::{Client, Peers};

fn parse() -> Result<Peers, String> {
    let mut args = std::env::args().skip(1);
    let (mut keyd, mut executor) = (None, None);
    while let Some(a) = args.next() {
        let v = args.next().ok_or(format!("{a} needs a value"))?;
        match a.as_str() {
            "--keyd-tcp" => keyd = Some(Client::from_flag("tcp", &v)?),
            "--keyd-unix" => keyd = Some(Client::from_flag("unix", &v)?),
            "--exec-tcp" => executor = Some(Client::from_flag("tcp", &v)?),
            "--exec-unix" => executor = Some(Client::from_flag("unix", &v)?),
            other => return Err(format!("unknown argument {other}")),
        }
    }
    Ok(Peers {
        keyd: keyd.ok_or("--keyd-unix or --keyd-tcp is required")?,
        executor: executor.ok_or("--exec-unix or --exec-tcp is required")?,
    })
}

fn main() {
    match parse() {
        Ok(peers) => dos_relay::run(&peers, std::io::stdin(), std::io::stdout()),
        Err(e) => {
            eprintln!("dos-relay: {e}");
            eprintln!(
                "usage: dos-relay (--keyd-unix PATH | --keyd-tcp ADDR) (--exec-unix PATH | --exec-tcp ADDR)"
            );
            std::process::exit(2);
        }
    }
}
