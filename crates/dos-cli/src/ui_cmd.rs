//! `decision-os ui [--home <dir>] [--port <n>]`: the local dashboard (see `dos_ui`). Prints
//! the URL with this run's token and serves until interrupted.

use std::io::Write as _;
use std::path::PathBuf;
use std::process::ExitCode;

use dos_ui::{Config, Server};

use crate::home::default_home;

pub fn command(mut args: impl Iterator<Item = String>) -> ExitCode {
    let mut home: Option<PathBuf> = None;
    let mut port: u16 = 0;
    while let Some(a) = args.next() {
        match (a.as_str(), args.next()) {
            ("--home", Some(h)) => home = Some(PathBuf::from(h)),
            ("--port", Some(p)) => match p.parse() {
                Ok(n) => port = n,
                Err(_) => return crate::usage(),
            },
            _ => return crate::usage(),
        }
    }
    let Some(home) = home.or_else(default_home) else {
        eprintln!("decision-os: no home directory (set HOME or pass --home)");
        return ExitCode::from(2);
    };
    let mut cfg = Config::new(home);
    cfg.port = port;
    let server = match Server::bind(cfg) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("decision-os: cannot start the dashboard on 127.0.0.1:{port}: {e}");
            return ExitCode::from(1);
        }
    };
    println!("Decision OS dashboard: {}", server.url());
    let _ = std::io::stdout().flush();
    match server.run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("decision-os: dashboard stopped: {e}");
            ExitCode::from(1)
        }
    }
}
