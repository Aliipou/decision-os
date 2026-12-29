//! The `decision-os` command line.
//!
//! ```text
//! decision-os install | uninstall | status [--client <id>]... [--project <dir>] [--home <dir>]
//!                                          [--dry-run] [--force-jsonc]
//! decision-os mcp-proxy --home <dir> --client <id> --server <name> [--os-boundary <json>]
//!                       -- <server command...>
//! decision-os confine-agent [--config <json>] [--uid <n>] [--gid <n>] [--workdir <dir>]
//!                           [--write <dir>]... [--read <p>]... [--exec <p>]... [--protect <p>]...
//!                           [--egress <port>=<ip:port|unix:/path>]... [--env K=V]...
//!                           [--launcher <p>] [--home <gate home>] -- <agent command...>
//! decision-os proxy --key-file <f> [--policy <toml>] [--audit <log>] [--client <name>]
//!                   [--server-name <name>] -- <server command...>
//! decision-os keygen <key-file>
//! decision-os approvals [--home <dir>] | approve|deny <id> [--always] [--home <dir>]
//! decision-os ui [--home <dir>] [--port <n>]
//! decision-os audit verify <log> --key <pubkey-hex>... [--anchor-file <p>] [--python-compat]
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
//!
//! OS boundary (design/os-boundary.md, "Agent mode and CLI"): `mcp-proxy` runs the server
//! inside the Linux tool boundary when `--os-boundary <file>` is given or
//! `<home>/os-boundary.json` exists (mandatory then: a refusal exits 126 and the server never
//! starts; a bad file exits 2); `proxy` takes `--os-boundary <file>`. `confine-agent` starts
//! the agent itself confined (Linux: own uid, network namespace whose only reachable sockets
//! are the gate's `--egress` relays, Landlock, seccomp, no_new_privs; Windows: Low
//! integrity) and exits with the agent's code, or 126 if the confinement refuses. The gate
//! home is always protected.

mod install_cmd;
mod ui_cmd;

pub(crate) use dos_ui::{home, learned};

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use dos_core::sign::SigningKey;
use dos_decision::GatewayPolicy;
use dos_gateway::{GatePath, GatewaySettings, build_model_proxy, build_proxy_with, load_policy};

use dos_exec::boundary::{AgentBoundary, OsBoundary, config as boundary_config};
use dos_install::Action;

pub use dos_gateway::{PolicyEngine, to_py};

use home::{Home, create_new_file, default_home, ensure_key, new_secret_hex, read_key};

pub(crate) fn usage() -> ExitCode {
    eprintln!(
        "usage:\n  decision-os install|uninstall|status [--client <id>]... [--project <dir>] [--home <dir>] [--dry-run] [--force-jsonc]\n  decision-os mcp-proxy --home <dir> --client <id> --server <name> [--path legacy|trusted] [--os-boundary <json>] -- <server command...>\n  decision-os confine-agent [--config <json>] [--uid <n>] [--gid <n>] [--workdir <dir>] [--write <dir>]... [--read <p>]... [--exec <p>]... [--protect <p>]... [--egress <port>=<ip:port|unix:/path>]... [--env K=V]... [--launcher <p>] [--home <dir>] -- <agent command...>\n  decision-os model-proxy --upstream http://<host:port>[/base] [--home <dir>] [--client <id>] [--port <n>]\n  decision-os proxy --key-file <f> [--policy <toml>] [--audit <log>] [--client <name>] [--server-name <name>] [--os-boundary <json>] -- <server command...>\n  decision-os keygen <key-file>\n  decision-os approvals [--home <dir>] | approve|deny <id> [--always] [--home <dir>]\n  decision-os ui [--home <dir>] [--port <n>]\n  decision-os audit verify <log> --key <pubkey-hex>... [--anchor-file <p>] [--python-compat] [--no-anchor]"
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
        Some("audit") => dos_audit::cli::run(args),
        Some("install") => install_cmd::command(Action::Install, args),
        Some("uninstall") => install_cmd::command(Action::Uninstall, args),
        Some("status") => install_cmd::command(Action::Status, args),
        Some("proxy") => proxy(args),
        Some("mcp-proxy") => mcp_proxy(args),
        Some("model-proxy") => model_proxy(args),
        Some("confine-agent") => confine_agent(args),
        Some("approvals") => approvals_cmd(None, args),
        Some("approve") => approvals_cmd(Some(true), args),
        Some("deny") => approvals_cmd(Some(false), args),
        Some("ui") => ui_cmd::command(args),
        _ => usage(),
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
fn serve(
    s: GatewaySettings,
    path: GatePath,
    server: &[String],
    boundary: Option<OsBoundary>,
) -> ExitCode {
    match build_proxy_with(s, path) {
        Ok(proxy) => {
            let proxy = match boundary {
                Some(b) => proxy.with_os_boundary(b),
                None => proxy,
            };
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
            "--os-boundary",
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
    let audit = PathBuf::from(flag(&flags, "--audit").unwrap_or("decision-os-audit.jsonl"));
    let boundary = match flag(&flags, "--os-boundary") {
        None => None,
        Some(f) => match load_tool_boundary(Path::new(f)) {
            // The key, the log and the policy are never reachable by the server.
            Ok(b) => {
                let b = b.protect(key_file).protect(&audit);
                Some(match flag(&flags, "--policy") {
                    Some(p) => b.protect(p),
                    None => b,
                })
            }
            Err(e) => {
                eprintln!("decision-os: {e}");
                return ExitCode::from(2);
            }
        },
    };
    serve(
        GatewaySettings {
            secret,
            policy: Ok(policy),
            audit,
            lock: None,
            approvals: flag(&flags, "--approvals-dir").map(PathBuf::from),
            learned: flag(&flags, "--learned-file").map(PathBuf::from),
            client: flag(&flags, "--client").unwrap_or("decision-os").to_owned(),
            server_name,
        },
        path,
        &server,
        boundary,
    )
}

/// The entry `install` writes: everything comes from the gateway home.
fn mcp_proxy(args: impl Iterator<Item = String>) -> ExitCode {
    let Some((flags, server)) = parse_flags(
        args,
        &["--home", "--client", "--server", "--path", "--os-boundary"],
    ) else {
        return usage();
    };
    let (false, Some(path)) = (server.is_empty(), gate_path(&flags)) else {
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
    // The OS boundary: `--os-boundary <file>`, else `<home>/os-boundary.json` if it exists.
    // Once configured it is mandatory: a file that cannot be read or parsed refuses (exit 2).
    let cfg = flag(&flags, "--os-boundary")
        .map(PathBuf::from)
        .or_else(|| Some(home.0.join(OS_BOUNDARY_FILE)).filter(|p| p.exists()));
    let boundary = match cfg {
        None => None,
        Some(f) => match load_tool_boundary(&f) {
            Ok(b) => Some(b.protect(&home.0)),
            Err(e) => {
                eprintln!("decision-os: {e}");
                return ExitCode::from(2);
            }
        },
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
        boundary,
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

/// The tool boundary file `mcp-proxy` reads from the gateway home when present.
pub const OS_BOUNDARY_FILE: &str = "os-boundary.json";

fn load_tool_boundary(p: &Path) -> Result<OsBoundary, String> {
    let text = std::fs::read_to_string(p)
        .map_err(|e| format!("cannot read the OS boundary file {}: {e}", p.display()))?;
    boundary_config::tool_boundary_from_json(&text).map_err(|e| format!("{}: {e}", p.display()))
}

fn flags_all<'a>(flags: &'a [(String, String)], name: &'a str) -> impl Iterator<Item = &'a str> {
    flags
        .iter()
        .filter(move |(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

/// `decision-os confine-agent`: starts the agent itself inside the OS boundary (agent mode)
/// and waits for it. The gate home (`--home`, or the default) is always protected. Exit code:
/// the agent's; 126 if the confinement refuses (no agent process ran); 2 on a usage or
/// configuration error.
fn confine_agent(args: impl Iterator<Item = String>) -> ExitCode {
    let Some((flags, cmd)) = parse_flags(
        args,
        &[
            "--config",
            "--uid",
            "--gid",
            "--workdir",
            "--write",
            "--read",
            "--exec",
            "--protect",
            "--egress",
            "--env",
            "--launcher",
            "--home",
        ],
    ) else {
        return usage();
    };
    if cmd.is_empty() {
        return usage();
    }
    let fail = |e: String| {
        eprintln!("decision-os: {e}");
        ExitCode::from(2)
    };
    let num = |k: &str| -> Result<Option<u32>, String> {
        flag(&flags, k)
            .map(|v| v.parse().map_err(|_| format!("{k} {v}: not a number")))
            .transpose()
    };
    let (uid, gid) = match (num("--uid"), num("--gid")) {
        (Ok(u), Ok(g)) => (u, g),
        (Err(e), _) | (_, Err(e)) => return fail(e),
    };
    let mut b = match flag(&flags, "--config") {
        Some(f) => match std::fs::read_to_string(f)
            .map_err(|e| format!("cannot read {f}: {e}"))
            .and_then(|t| {
                boundary_config::agent_boundary_from_json(&t).map_err(|e| format!("{f}: {e}"))
            }) {
            Ok(b) => b,
            Err(e) => return fail(e),
        },
        None => match flag(&flags, "--workdir") {
            Some(w) => AgentBoundary::new(w, 0, 0),
            None => return fail("--workdir (or --config) is required".into()),
        },
    };
    if flag(&flags, "--config").is_some()
        && let Some(w) = flag(&flags, "--workdir")
    {
        b = b.workdir(w);
    }
    if let Some(u) = uid {
        b = b.uid(u);
    }
    if let Some(g) = gid {
        b = b.gid(g);
    }
    for p in flags_all(&flags, "--write") {
        b = b.allow_write(p);
    }
    for p in flags_all(&flags, "--read") {
        b = b.allow_read(p);
    }
    for p in flags_all(&flags, "--exec") {
        b = b.allow_exec(p);
    }
    for p in flags_all(&flags, "--protect") {
        b = b.protect(p);
    }
    for e in flags_all(&flags, "--egress") {
        match boundary_config::parse_egress(e) {
            Ok((port, to)) => b = b.egress(port, to),
            Err(e) => return fail(e),
        }
    }
    for kv in flags_all(&flags, "--env") {
        match kv.split_once('=') {
            Some((k, v)) if !k.is_empty() => b = b.env(k, v),
            _ => return fail(format!("--env {kv}: expected K=V")),
        }
    }
    if let Some(l) = flag(&flags, "--launcher") {
        b = b.launcher(l);
    }
    match flag(&flags, "--home")
        .map(PathBuf::from)
        .or_else(default_home)
    {
        Some(h) => b = b.protect(h),
        None => return fail("no gate home to protect (set HOME or pass --home)".into()),
    }
    let argv = match dos_exec::resolve_argv(&cmd) {
        Ok(a) => a,
        Err(e) => return fail(e),
    };
    let Some((prog, rest)) = argv.split_first() else {
        return usage();
    };
    match b.launch(Path::new(prog), rest) {
        Ok(run) => {
            eprintln!("decision-os: agent confined: {}", run.enforced);
            match run.wait() {
                Ok(code) => u8::try_from(code).map_or(ExitCode::from(1), ExitCode::from),
                Err(e) => {
                    eprintln!("decision-os: waiting for the agent failed: {e}");
                    ExitCode::from(1)
                }
            }
        }
        Err(e) => {
            eprintln!("decision-os: refusing to start the agent {argv:?}: {e}");
            ExitCode::from(126)
        }
    }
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
