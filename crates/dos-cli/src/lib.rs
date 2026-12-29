//! The `decision-os` command line.
//!
//! ```text
//! decision-os install | uninstall | status [--client <id>]... [--project <dir>] [--home <dir>]
//!                                          [--dry-run] [--force-jsonc]
//! decision-os mcp-proxy --home <dir> --client <id> --server <name> -- <server command...>
//! decision-os proxy --key-file <f> [--policy <toml>] [--audit <log>] [--client <name>]
//!                   [--server-name <name>] -- <server command...>
//! decision-os keygen <key-file>
//! decision-os approvals [--home <dir>] | approve|deny <id> [--always] [--home <dir>]
//! decision-os ui [--home <dir>] [--port <n>]
//! decision-os audit verify <log> --key <pubkey-hex>... [--anchor-file <p>] [--anchor-url <u>
//!                          [--log-id <id>]] [--import-manifest <p>] [--python-compat] [--no-anchor]
//!                          (no anchor found and no --no-anchor: refused, exit 1)
//! decision-os audit migrate <oracle-log> --key-file <f> --out <new-log>
//! ```
//!
//! `install` wraps every stdio MCP server in the clients' configs so it starts behind
//! `decision-os mcp-proxy` (and `uninstall` restores them exactly). `mcp-proxy` and `proxy`
//! sit between an MCP client (their own stdin and stdout) and the server command, gate every
//! `tools/call` and `resources/read` with the policy, and write every outcome to the signed,
//! hash-chained audit log before any effect. `mcp-proxy` takes everything from the gateway
//! home (`policy.toml`, `audit.jsonl`, `keys/audit.key` created on first use,
//! `locks/audit.lock`, the layout the Python gateway uses); `proxy` takes explicit paths.
//! `Ask` is refused (there is no interactive approval in this binary yet). Exit codes: the
//! server's for the proxies; 0, 1 or 2 (usage) otherwise.

mod install_cmd;
mod ui_cmd;

pub(crate) use dos_ui::{home, learned};

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use dos_core::sign::SigningKey;
use dos_decision::GatewayPolicy;
use dos_gateway::{GatePath, GatewaySettings, build_model_proxy, build_proxy_with, load_policy};

use dos_install::Action;

pub use dos_gateway::{PolicyEngine, to_py};

use home::{Home, create_new_file, default_home, ensure_key, new_secret_hex, read_key};

pub(crate) fn usage() -> ExitCode {
    eprintln!(
        "usage:\n  decision-os install|uninstall|status [--client <id>]... [--project <dir>] [--home <dir>] [--dry-run] [--force-jsonc]\n  decision-os mcp-proxy --home <dir> --client <id> --server <name> [--path legacy|trusted] -- <server command...>\n  decision-os model-proxy --upstream http://<host:port>[/base] [--home <dir>] [--client <id>] [--port <n>]\n  decision-os proxy --key-file <f> [--policy <toml>] [--audit <log>] [--client <name>] [--server-name <name>] -- <server command...>\n  decision-os keygen <key-file>\n  decision-os approvals [--home <dir>] | approve|deny <id> [--always] [--home <dir>]\n  decision-os ui [--home <dir>] [--port <n>]\n  decision-os audit verify <log> --key <pubkey-hex>... [--anchor-file <p>] [--anchor-url <u> [--log-id <id>]] [--import-manifest <p>] [--python-compat] [--no-anchor]\n    (a missing anchor fails verification; --no-anchor opts out and checks chain and signatures only)\n  decision-os audit migrate <oracle-log> --key-file <f> --out <new-log>"
    );
    ExitCode::from(2)
}

/// Runs the command line; `args` excludes the program name.
pub fn run(mut args: impl Iterator<Item = String>) -> ExitCode {
    match args.next().as_deref() {
        Some("keygen") => match args.next() {
            Some(p) if args.next().is_none() => keygen(Path::new(&p)),
            _ => usage(),
        },
        Some("audit") => audit_cmd(args),
        Some("install") => install_cmd::command(Action::Install, args),
        Some("uninstall") => install_cmd::command(Action::Uninstall, args),
        Some("status") => install_cmd::command(Action::Status, args),
        Some("proxy") => proxy(args),
        Some("mcp-proxy") => mcp_proxy(args),
        Some("model-proxy") => model_proxy(args),
        Some("approvals") => approvals_cmd(None, args),
        Some("approve") => approvals_cmd(Some(true), args),
        Some("deny") => approvals_cmd(Some(false), args),
        Some("ui") => ui_cmd::command(args),
        _ => usage(),
    }
}

/// The anchor configuration of this process (`DOS_AUDIT_*`), refused when it must not start
/// (E-A1: production with only the file anchor). `Err` carries the exit code.
fn anchor_config() -> Result<dos_audit::AnchorConfig, ExitCode> {
    let cfg = dos_audit::AnchorConfig::from_env().map_err(|e| {
        eprintln!("decision-os: {e}");
        ExitCode::from(2)
    })?;
    cfg.check().map_err(|e| {
        eprintln!("decision-os: {e}");
        ExitCode::from(2)
    })?;
    Ok(cfg)
}

/// `audit verify ...` is the shared verifier; `audit migrate` imports an oracle log (E-A3).
fn audit_cmd(mut args: impl Iterator<Item = String>) -> ExitCode {
    match args.next() {
        Some(first) if first == "migrate" => migrate_cmd(args),
        first => dos_audit::cli::run(first.into_iter().chain(args)),
    }
}

/// `audit migrate <oracle-log> --key-file <f> --out <new-log>`: verifies the oracle log,
/// writes a signed, anchored Rust log and a signed import manifest `<new-log>.import.json`.
fn migrate_cmd(mut args: impl Iterator<Item = String>) -> ExitCode {
    let (mut src, mut key_file, mut out) = (None, None, None);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--key-file" => key_file = args.next(),
            "--out" => out = args.next(),
            _ if src.is_none() && !a.starts_with("--") => src = Some(a),
            _ => return usage(),
        }
    }
    let (Some(src), Some(key_file), Some(out)) = (src, key_file, out) else {
        return usage();
    };
    let secret = match read_key(Path::new(&key_file)) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("decision-os: {e}");
            return ExitCode::from(2);
        }
    };
    let cfg = match anchor_config() {
        Ok(c) => c,
        Err(code) => return code,
    };
    match dos_audit::migrate_oracle_log(Path::new(&src), Path::new(&out), &secret, &cfg) {
        Ok(m) => {
            println!(
                "migrated {} entries (source head {}); manifest {}",
                m.entries,
                m.source_head,
                dos_audit::manifest_path(Path::new(&out)).display()
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("decision-os: {e}");
            ExitCode::from(1)
        }
    }
}

/// Writes a fresh 32-byte secret key as lowercase hex, refusing to overwrite a file, and
/// prints the public key (what `audit verify --key` needs).
fn keygen(path: &Path) -> ExitCode {
    let hex = match new_secret_hex() {
        Ok(h) => h,
        Err(e) => {
            eprintln!("decision-os: {e}");
            return ExitCode::from(1);
        }
    };
    match create_new_file(path, &hex) {
        Ok(true) => {}
        Ok(false) => {
            eprintln!("decision-os: {} exists; not overwritten", path.display());
            return ExitCode::from(1);
        }
        Err(e) => {
            eprintln!("decision-os: cannot create {}: {e}", path.display());
            return ExitCode::from(1);
        }
    }
    match read_key(path) {
        Ok(secret) => {
            println!(
                "public key: {}",
                SigningKey::from_bytes(&secret).verifying_key().to_hex()
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("decision-os: {e}");
            ExitCode::from(1)
        }
    }
}

/// `--path trusted|legacy` (default legacy until the flip). `None`: an unknown value (a usage error).
fn gate_path(flags: &[(String, String)]) -> Option<GatePath> {
    match flag(flags, "--path") {
        None => Some(GatePath::default()),
        Some(p) => GatePath::parse(p),
    }
}

/// Starts the gateway proxy over this process's stdin and stdout; the exit code is the server's.
fn serve(s: GatewaySettings, path: GatePath, server: &[String]) -> ExitCode {
    match build_proxy_with(s, path) {
        Ok(proxy) => {
            let code = proxy.run_stdio(server);
            u8::try_from(code).map_or(ExitCode::from(1), ExitCode::from)
        }
        Err(e) => {
            eprintln!("decision-os: {e}");
            ExitCode::from(2)
        }
    }
}

/// `--flag value` pairs, then the server command that followed `--`.
type Parsed = (Vec<(String, String)>, Vec<String>);

/// Splits the flags before `--` from the server command after it.
fn parse_flags(mut args: impl Iterator<Item = String>, known: &[&str]) -> Option<Parsed> {
    let mut flags = Vec::new();
    while let Some(a) = args.next() {
        if a == "--" {
            return Some((flags, args.collect()));
        }
        if !known.contains(&a.as_str()) {
            return None;
        }
        flags.push((a, args.next()?));
    }
    Some((flags, Vec::new()))
}

fn flag<'a>(flags: &'a [(String, String)], name: &str) -> Option<&'a str> {
    flags
        .iter()
        .rev()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

fn proxy(args: impl Iterator<Item = String>) -> ExitCode {
    let Some((flags, server)) = parse_flags(
        args,
        &[
            "--key-file",
            "--policy",
            "--audit",
            "--client",
            "--server-name",
            "--path",
        ],
    ) else {
        return usage();
    };
    let (Some(key_file), false, Some(path)) = (
        flag(&flags, "--key-file"),
        server.is_empty(),
        gate_path(&flags),
    ) else {
        return usage();
    };
    if let Err(code) = anchor_config() {
        return code;
    }
    let secret = match read_key(Path::new(key_file)) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("decision-os: {e}");
            return ExitCode::from(2);
        }
    };
    let policy = match flag(&flags, "--policy") {
        None => GatewayPolicy::default(),
        Some(p) => match load_policy(Path::new(p), true) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("decision-os: {e}");
                return ExitCode::from(2);
            }
        },
    };
    let server_name = flag(&flags, "--server-name")
        .map(str::to_owned)
        .unwrap_or_else(|| {
            server
                .first()
                .map(|s| {
                    Path::new(s)
                        .file_stem()
                        .map_or_else(|| s.clone(), |x| x.to_string_lossy().into_owned())
                })
                .unwrap_or_default()
        });
    serve(
        GatewaySettings {
            secret,
            policy: Ok(policy),
            audit: PathBuf::from(flag(&flags, "--audit").unwrap_or("decision-os-audit.jsonl")),
            lock: None,
            approvals: flag(&flags, "--approvals-dir").map(PathBuf::from),
            learned: flag(&flags, "--learned-file").map(PathBuf::from),
            client: flag(&flags, "--client").unwrap_or("decision-os").to_owned(),
            server_name,
        },
        path,
        &server,
    )
}

/// The entry `install` writes: everything comes from the gateway home.
fn mcp_proxy(args: impl Iterator<Item = String>) -> ExitCode {
    let Some((flags, server)) = parse_flags(args, &["--home", "--client", "--server", "--path"])
    else {
        return usage();
    };
    let (false, Some(path)) = (server.is_empty(), gate_path(&flags)) else {
        return usage();
    };
    if let Err(code) = anchor_config() {
        return code;
    }
    let Some(home) = flag(&flags, "--home")
        .map(PathBuf::from)
        .or_else(default_home)
        .map(Home)
    else {
        eprintln!("decision-os: no home directory (set HOME or pass --home)");
        return ExitCode::from(2);
    };
    let secret = match ensure_key(&home) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("decision-os: {e}");
            return ExitCode::from(2);
        }
    };
    let policy = match load_policy(&home.policy(), false) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("decision-os: {e}");
            return ExitCode::from(2);
        }
    };
    serve(
        GatewaySettings {
            secret,
            policy: Ok(policy),
            audit: home.audit(),
            lock: Some(home.lock()),
            approvals: Some(home.approvals()),
            learned: Some(home.learned()),
            client: flag(&flags, "--client").unwrap_or("decision-os").to_owned(),
            server_name: flag(&flags, "--server").unwrap_or("server").to_owned(),
        },
        path,
        &server,
    )
}

/// `decision-os model-proxy`: an HTTP relay on 127.0.0.1 in front of a model API. Every
/// client-executed tool call in a response goes through the trusted path (minter, kernel,
/// PEP, signed log). Runs until the process is stopped.
fn model_proxy(args: impl Iterator<Item = String>) -> ExitCode {
    let Some((flags, rest)) = parse_flags(args, &["--home", "--client", "--upstream", "--port"])
    else {
        return usage();
    };
    let (true, Some(upstream)) = (rest.is_empty(), flag(&flags, "--upstream")) else {
        return usage();
    };
    let Ok(port) = flag(&flags, "--port").unwrap_or("8788").parse::<u16>() else {
        return usage();
    };
    let Some(home) = flag(&flags, "--home")
        .map(PathBuf::from)
        .or_else(default_home)
        .map(Home)
    else {
        eprintln!("decision-os: no home directory (set HOME or pass --home)");
        return ExitCode::from(2);
    };
    let client = flag(&flags, "--client").unwrap_or("decision-os");
    let proxy = match GatewaySettings::from_home(&home, client, "llm")
        .and_then(|s| build_model_proxy(s, upstream))
    {
        Ok(p) => p,
        Err(e) => {
            eprintln!("decision-os: {e}");
            return ExitCode::from(2);
        }
    };
    let listener = match std::net::TcpListener::bind(("127.0.0.1", port)) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("decision-os: cannot listen on 127.0.0.1:{port}: {e}");
            return ExitCode::from(2);
        }
    };
    if let Ok(a) = listener.local_addr() {
        eprintln!("decision-os: model proxy on http://{a} -> {upstream}");
    }
    proxy.serve(listener);
    ExitCode::SUCCESS
}

/// `decision-os approvals` lists pending approvals; `approve <id>` and `deny <id>` resolve one.
fn approvals_cmd(resolve: Option<bool>, mut args: impl Iterator<Item = String>) -> ExitCode {
    let mut id: Option<String> = None;
    let mut home: Option<PathBuf> = None;
    let mut always = false;
    while let Some(a) = args.next() {
        match a.as_str() {
            "--home" => home = args.next().map(PathBuf::from),
            "--always" if resolve.is_some() => always = true,
            _ if !a.starts_with("--") && id.is_none() && resolve.is_some() => id = Some(a),
            _ => return usage(),
        }
    }
    let Some(home) = home.or_else(default_home).map(Home) else {
        eprintln!("decision-os: no home directory (set HOME or pass --home)");
        return ExitCode::from(2);
    };
    let dir = home.approvals();
    match (resolve, id) {
        (None, None) => {
            for p in dos_ui::approvals::pending(&dir) {
                println!("{}  {}/{}  {}", p.id, p.server, p.tool, p.reason);
            }
            ExitCode::SUCCESS
        }
        (Some(approve), Some(id)) => {
            if let Some((server, tool)) = dos_ui::approvals::resolve(&dir, &id, approve) {
                println!("{} {id}", if approve { "approved" } else { "denied" });
                if always {
                    let choice = if approve { "allow" } else { "deny" };
                    if let Err(e) = learned::record(&home.learned(), &server, &tool, choice) {
                        eprintln!("decision-os: could not remember the choice: {e}");
                        return ExitCode::from(1);
                    }
                    println!("remembered: always {choice} {server}/{tool}");
                }
                ExitCode::SUCCESS
            } else {
                eprintln!("decision-os: no pending approval {id}");
                ExitCode::from(1)
            }
        }
        _ => usage(),
    }
}
