//! The `install` area: the MCP client installer (`dos-install`).
//!
//! `{"kind":"run", ...}` builds one config file in a throwaway directory, runs the
//! scripted install / uninstall / status steps (with `app_write` steps standing for
//! the client app editing the file) and reports each step. `{"kind":"registry", ...}`
//! lists the client registry for a fake OS and environment. Everything happens under
//! a fresh temporary directory through an explicit `Env`; nothing reads or writes the
//! real home. Any host failure (no temp dir, I/O) is `internal_error`.
//!
//! Supersession (spec/CONFORMANCE.md): this adapter is never an oracle, so the runner does
//! not send it the vectors a newer vector `supersedes`; it implements the corrected behaviour
//! (E12) and is checked against the superseding vectors only.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use dos_conformance::json::Json;
use dos_conformance::protocol::Output;
use dos_install::clients::{CLIENTS, Env, Os};
use dos_install::pyjson::json_string;
use dos_install::{Action, FileReport, Options, run};
use serde_json::{Map, Value, json};

use super::conv::{b64_decode, b64_encode, from_serde, invalid, to_serde};

const HOME_PLACEHOLDER: &str = "@DOS_HOME@";

/// A refusal to run: malformed vector, or a host failure.
enum Fail {
    Invalid,
    Internal,
    /// The host cannot build the fixture (symlinks need privileges on Windows).
    Unsupported,
}

type R<T> = Result<T, Fail>;

fn bad<T>(_: T) -> Fail {
    Fail::Internal
}

fn s<'a>(v: &'a Value, k: &str) -> R<&'a str> {
    v.get(k).and_then(Value::as_str).ok_or(Fail::Invalid)
}

fn blob(v: Option<&Value>) -> R<Option<Vec<u8>>> {
    let Some(v) = v.filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    if let Some(t) = v.get("text").and_then(Value::as_str) {
        return Ok(Some(t.as_bytes().to_vec()));
    }
    b64_decode(s(v, "b64")?).map(Some).ok_or(Fail::Invalid)
}

/// A file as a vector blob: `{"text"}` when UTF-8, else `{"b64"}`.
fn blob_json(b: &[u8]) -> Value {
    match std::str::from_utf8(b) {
        Ok(t) => json!({ "text": t }),
        Err(_) => json!({ "b64": b64_encode(b) }),
    }
}

fn linux_env(user: &Path) -> Env {
    let mut env = Env::new(Os::Linux);
    env.home = Some(user.into());
    env.userprofile = Some(user.into());
    env.appdata = Some(user.join("AppData").join("Roaming").into());
    env.localappdata = Some(user.join("AppData").join("Local").into());
    env.xdg_config_home = Some(user.join(".config").into());
    env
}

fn replace_bytes(hay: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(hay.len());
    let mut i = 0;
    while i < hay.len() {
        let end = i.saturating_add(from.len());
        if !from.is_empty() && hay.get(i..end) == Some(from) {
            out.extend_from_slice(to);
            i = end;
        } else if let Some(b) = hay.get(i) {
            out.push(*b);
            i += 1;
        } else {
            break;
        }
    }
    out
}

fn report_json(r: &FileReport) -> Value {
    json!({
        "status": r.status.as_str(),
        "wrapped": r.wrapped,
        "already": r.already,
        "plain": r.plain,
        "remote": r.remote,
        "unwrapped": r.unwrapped,
        "message": r.message.as_ref().map(|m| m.code.as_str()),
    })
}

fn set_mode(p: &Path, mode: u32) -> R<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(p, fs::Permissions::from_mode(mode)).map_err(bad)
    }
    #[cfg(not(unix))]
    {
        let mut perm = fs::metadata(p).map_err(bad)?.permissions();
        perm.set_readonly(mode & 0o200 == 0);
        fs::set_permissions(p, perm).map_err(bad)
    }
}

fn make_symlink(target: &Path, link: &Path) -> R<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link).map_err(bad)
    }
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_file(target, link).map_err(bad)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (target, link);
        Err(Fail::Internal)
    }
}

/// What every step of one `run` case shares.
struct Ctx<'a> {
    env: &'a Env,
    home: &'a Path,
    target: &'a Path,
    proj: &'a Path,
    project: bool,
    client: &'a str,
    binary: &'a str,
    mode: Option<u32>,
    is_link: bool,
    home_lit: &'a str,
    placeholder_lit: &'a str,
}

fn run_case(input: &Value) -> R<Value> {
    let in_steps = input
        .get("steps")
        .and_then(Value::as_array)
        .ok_or(Fail::Invalid)?;
    let tmp = tempfile::tempdir().map_err(bad)?;
    let user = tmp.path().join("user");
    fs::create_dir_all(&user).map_err(bad)?;
    let env = linux_env(&user);
    let home = user.join(".decision-os");
    let home_lit = json_string(home.to_str().ok_or(Fail::Internal)?);
    let placeholder_lit = json_string(HOME_PLACEHOLDER);
    let project = input
        .get("project")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let proj = tmp.path().join("proj");
    let target = if project { &proj } else { &user }.join(s(input, "path")?);
    let mode = match input.get("mode").and_then(Value::as_u64) {
        Some(m) => Some(u32::try_from(m).map_err(|_| Fail::Invalid)?),
        None => None,
    };
    let link = input.get("symlink_to").and_then(Value::as_str);
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).map_err(bad)?;
    }
    if let Some(before) = blob(input.get("before"))? {
        if let Some(l) = link {
            let real = user.join(l);
            if let Some(parent) = real.parent() {
                fs::create_dir_all(parent).map_err(bad)?;
            }
            fs::write(&real, &before).map_err(bad)?;
            make_symlink(&real, &target).map_err(|_| Fail::Unsupported)?;
        } else {
            fs::write(&target, &before).map_err(bad)?;
        }
        if let Some(m) = mode {
            set_mode(&target, m)?;
        }
    }
    let ctx = Ctx {
        env: &env,
        home: &home,
        target: &target,
        proj: &proj,
        project,
        client: s(input, "client")?,
        binary: s(input, "binary")?,
        mode,
        is_link: link.is_some(),
        home_lit: &home_lit,
        placeholder_lit: &placeholder_lit,
    };
    let mut out = Vec::new();
    let result = steps(&ctx, in_steps, &mut out);
    // Make a read-only fixture deletable before the temp dir is removed.
    if let Some(m) = mode
        && target.exists()
    {
        let _ = set_mode(&target, m | 0o600);
    }
    result?;
    Ok(json!({ "steps": out }))
}

fn steps(c: &Ctx, in_steps: &[Value], out: &mut Vec<Value>) -> R<()> {
    for st in in_steps {
        if let Some(aw) = st.get("app_write") {
            let bytes = blob(Some(aw))?.ok_or(Fail::Invalid)?;
            let bytes = replace_bytes(&bytes, c.placeholder_lit.as_bytes(), c.home_lit.as_bytes());
            if c.mode.is_some() {
                set_mode(c.target, 0o644)?;
            }
            fs::write(c.target, bytes).map_err(bad)?;
            if let Some(m) = c.mode {
                set_mode(c.target, m)?;
            }
            out.push(json!({ "app_write": true }));
            continue;
        }
        let action = match s(st, "action")? {
            "install" => Action::Install,
            "uninstall" => Action::Uninstall,
            "status" => Action::Status,
            _ => return Err(Fail::Invalid),
        };
        let flag = |k: &str| st.get(k).and_then(Value::as_bool).unwrap_or(false);
        let opts = Options {
            action,
            clients: vec![c.client.to_string()],
            project: c.project.then(|| c.proj.to_path_buf()),
            dry_run: flag("dry_run"),
            force_jsonc: flag("force_jsonc"),
            binary: c.binary.to_string(),
            now: SystemTime::UNIX_EPOCH,
        };
        let reports = run(c.home, c.env, &opts).map_err(bad)?;
        let mine: Vec<&FileReport> = reports.iter().filter(|r| r.path == c.target).collect();
        let [rep] = mine.as_slice() else {
            return Err(Fail::Internal);
        };
        let file = if c.target.exists() {
            let bytes = fs::read(c.target).map_err(bad)?;
            blob_json(&replace_bytes(
                &bytes,
                c.home_lit.as_bytes(),
                c.placeholder_lit.as_bytes(),
            ))
        } else {
            Value::Null
        };
        let mut step = Map::new();
        step.insert("report".into(), report_json(rep));
        step.insert("file".into(), file);
        if c.is_link {
            let l = fs::symlink_metadata(c.target)
                .map(|m| m.file_type().is_symlink())
                .map_err(bad)?;
            step.insert("symlink".into(), Value::Bool(l));
        }
        out.push(Value::Object(step));
    }
    Ok(())
}

fn registry_case(input: &Value) -> R<Value> {
    let tmp = tempfile::tempdir().map_err(bad)?;
    let root = tmp.path().to_str().ok_or(Fail::Internal)?.to_string();
    let os = match s(input, "os")? {
        "linux" => Os::Linux,
        "macos" => Os::MacOs,
        "windows" => Os::Windows,
        _ => return Err(Fail::Invalid),
    };
    let mut env = Env::new(os);
    let vars = input
        .get("env")
        .and_then(Value::as_object)
        .ok_or(Fail::Invalid)?;
    for (k, val) in vars {
        let val = val.as_str().ok_or(Fail::Invalid)?.replace("<root>", &root);
        let slot = match k.as_str() {
            "HOME" => &mut env.home,
            "USERPROFILE" => &mut env.userprofile,
            "APPDATA" => &mut env.appdata,
            "LOCALAPPDATA" => &mut env.localappdata,
            "XDG_CONFIG_HOME" => &mut env.xdg_config_home,
            "CODEX_HOME" => &mut env.codex_home,
            "COPILOT_HOME" => &mut env.copilot_home,
            _ => return Err(Fail::Invalid),
        };
        *slot = Some(val.into());
    }
    for f in input
        .get("files")
        .and_then(Value::as_array)
        .ok_or(Fail::Invalid)?
    {
        let p = PathBuf::from(f.as_str().ok_or(Fail::Invalid)?.replace("<root>", &root));
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).map_err(bad)?;
        }
        fs::write(&p, "{}").map_err(bad)?;
    }
    let mut clients = Map::new();
    for c in CLIENTS.iter() {
        let paths = c
            .config_paths(&env)
            .map_err(bad)?
            .iter()
            .map(|p| {
                let t = p.to_str().ok_or(Fail::Internal)?;
                let t = t.replace(&root, "<root>");
                // Path separators are not part of the vector contract.
                Ok(Value::String(if cfg!(windows) {
                    t.replace('\\', "/")
                } else {
                    t
                }))
            })
            .collect::<R<Vec<Value>>>()?;
        clients.insert(
            c.id.to_string(),
            json!({
                "name": c.name,
                "fmt": c.fmt.as_str(),
                "paths": paths,
                "project": c.project.iter()
                    .map(|(p, f)| vec![p.to_string(), f.as_str().to_string()])
                    .collect::<Vec<_>>(),
                "restart_hint": c.restart_hint,
            }),
        );
    }
    Ok(json!({ "clients": clients }))
}

pub fn handle(input: &Json) -> Output {
    let Some(v) = to_serde(input) else {
        return invalid();
    };
    let r = match v.get("kind").and_then(Value::as_str) {
        Some("run") => run_case(&v),
        Some("registry") => registry_case(&v),
        _ => Err(Fail::Invalid),
    };
    match r {
        Ok(out) => from_serde(&out).map_or_else(invalid, Output::Ok),
        Err(Fail::Invalid) => invalid(),
        Err(Fail::Internal) => Output::Error("internal_error".into()),
        Err(Fail::Unsupported) => Output::Unsupported,
    }
}
