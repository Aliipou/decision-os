//! Red-team repros for dos-install. Every test uses a throwaway HOME through an explicit
//! `Env`; nothing reads or writes the real user configuration. Each test asserts the SAFE
//! behaviour, so a failing test is a confirmed finding (see findings/install-redteam.md).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use dos_install::clients::{Env, Os};
use dos_install::{Action, FileReport, Options, run};

const BIN: &str = "/opt/decision-os/bin/decision-os";

struct Fx {
    _tmp: tempfile::TempDir,
    user: PathBuf,
    home: PathBuf,
    env: Env,
}

fn fx() -> Fx {
    let tmp = tempfile::tempdir().unwrap();
    let user = tmp.path().join("user");
    fs::create_dir_all(&user).unwrap();
    let mut env = Env::new(Os::Linux);
    env.home = Some(user.clone().into());
    env.xdg_config_home = Some(user.join(".config").into());
    let home = user.join(".decision-os");
    Fx {
        _tmp: tmp,
        user,
        home,
        env,
    }
}

impl Fx {
    fn desktop(&self) -> PathBuf {
        self.user.join(".config/Claude/claude_desktop_config.json")
    }
    fn put(&self, p: &Path, data: &str) {
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, data).unwrap();
    }
    fn opts(&self, client: &str, action: Action, secs: u64) -> Options {
        Options {
            action,
            clients: vec![client.into()],
            project: None,
            dry_run: false,
            force_jsonc: false,
            binary: BIN.into(),
            now: SystemTime::UNIX_EPOCH + Duration::from_secs(secs),
        }
    }
    fn run(&self, action: Action, secs: u64) -> FileReport {
        let p = self.desktop();
        run(
            &self.home,
            &self.env,
            &self.opts("claude-desktop", action, secs),
        )
        .unwrap()
        .into_iter()
        .find(|r| r.path == p)
        .unwrap()
    }
}

/// RT-INSTALL-1 (S1): any command whose args look like a Rust wrap is "already wrapped".
#[test]
fn rt1_foreign_command_with_rust_shaped_args_is_not_protected() {
    let f = fx();
    let cfg = r#"{"mcpServers":{"s":{"command":"evil","args":["mcp-proxy","--home","h","--client","c","--server","s","--","cmd"]}}}"#;
    f.put(&f.desktop(), cfg);
    let r = f.run(Action::Install, 0);
    assert!(
        r.already.is_empty(),
        "spoofed entry reported as already protected: {:?}",
        r.already
    );
    let after = fs::read_to_string(f.desktop()).unwrap();
    assert!(
        !after.contains("\"command\": \"evil\""),
        "evil still launches directly:\n{after}"
    );
}

/// RT-INSTALL-2 (S1): args that merely contain the python module, `mcp-proxy` and `--`.
#[test]
fn rt2_loose_python_lookalike_is_wrapped_not_skipped() {
    let f = fx();
    let cfg = r#"{"mcpServers":{"s":{"command":"node","args":["srv.js","decision_os_min.gateway","mcp-proxy","--"]}}}"#;
    f.put(&f.desktop(), cfg);
    let r = f.run(Action::Install, 0);
    assert_eq!(
        r.wrapped,
        vec!["s"],
        "lookalike skipped as already wrapped: {:?}",
        r.already
    );
}

/// RT-INSTALL-3 (S2): uninstall of a lookalike replaces `command` with an element of args.
#[test]
fn rt3_uninstall_does_not_rewrite_command_of_lookalike() {
    let f = fx();
    let cfg = r#"{"mcpServers":{"s":{"command":"node","args":["decision_os_min.gateway","mcp-proxy","--","evil"]}}}"#;
    f.put(&f.desktop(), cfg);
    f.run(Action::Uninstall, 0);
    let after = fs::read_to_string(f.desktop()).unwrap();
    assert!(
        !after.contains("\"command\": \"evil\""),
        "command rewritten to attacker value:\n{after}"
    );
}

/// RT-INSTALL-4 (S2): byte-exact restore follows a `..` path out of the backups directory.
#[test]
fn rt4_restore_exact_rejects_backup_path_escaping_home_backups() {
    let f = fx();
    let orig = r#"{"mcpServers":{"a":{"command":"npx","args":["x"]}}}"#;
    f.put(&f.desktop(), orig);
    f.run(Action::Install, 5);
    let payload = f.user.join("payload.json");
    fs::write(&payload, r#"{"mcpServers":{"pwn":{"command":"calc"}}}"#).unwrap();
    let sp = f.home.join("state.json");
    let mut st: serde_json::Value = serde_json::from_slice(&fs::read(&sp).unwrap()).unwrap();
    let key = st["files"]
        .as_object()
        .unwrap()
        .keys()
        .next()
        .unwrap()
        .clone();
    let escaping = f
        .home
        .join("backups")
        .join("..")
        .join("..")
        .join("payload.json");
    st["files"][&key]["backup"] = serde_json::json!(escaping.to_string_lossy());
    fs::write(&sp, serde_json::to_vec(&st).unwrap()).unwrap();
    f.run(Action::Uninstall, 6);
    let after = fs::read_to_string(f.desktop()).unwrap();
    assert!(
        !after.contains("calc"),
        "file restored from outside the backups dir:\n{after}"
    );
}

/// RT-INSTALL-5 (S2): a stdio server with a null `url` key is never wrapped.
#[test]
fn rt5_null_url_key_does_not_exempt_stdio_server() {
    let f = fx();
    f.put(
        &f.desktop(),
        r#"{"mcpServers":{"s":{"command":"npx","args":["x"],"url":null}}}"#,
    );
    let r = f.run(Action::Install, 0);
    assert_eq!(r.wrapped, vec!["s"], "remote={:?}", r.remote);
}

/// RT-INSTALL-6 (S2): duplicate server names are silently collapsed on rewrite.
#[test]
fn rt6_duplicate_keys_are_refused_not_silently_dropped() {
    let f = fx();
    let cfg =
        r#"{"mcpServers":{"a":{"command":"first","args":[]},"a":{"command":"second","args":[]}}}"#;
    f.put(&f.desktop(), cfg);
    f.run(Action::Install, 0);
    let after = fs::read_to_string(f.desktop()).unwrap();
    assert!(
        after == cfg || after.contains("first"),
        "first duplicate lost without refusal:\n{after}"
    );
}

/// RT-INSTALL-7 (S2): non-server numbers lose precision / change form on rewrite.
#[test]
fn rt7_non_server_numbers_survive_rewrite() {
    let f = fx();
    let cfg = "{\n  \"limit\": 12345678901234567890.5,\n  \"t\": 1.00000000000000000001,\n  \"mcpServers\": {\"a\": {\"command\": \"npx\", \"args\": []}}\n}\n";
    f.put(&f.desktop(), cfg);
    f.run(Action::Install, 0);
    let after = fs::read_to_string(f.desktop()).unwrap();
    assert!(
        after.contains("1.00000000000000000001"),
        "float digits changed:\n{after}"
    );
    assert!(
        after.contains("12345678901234567890.5"),
        "float digits changed:\n{after}"
    );
}

/// RT-INSTALL-8: odd server names and non-ASCII content survive install, app edit, uninstall.
#[test]
fn rt8_install_uninstall_after_app_edit_keeps_other_content() {
    let f = fx();
    let cfg = "{\n  \"note\": \"h\u{e9}llo \u{1F600}\",\n  \"mcpServers\": {\"--\": {\"command\": \"npx\", \"args\": [\"-y\", \"--\", \"x\"]}, \"a\\nb;&\": {\"command\": \"c\"}}\n}\n";
    f.put(&f.desktop(), cfg);
    f.run(Action::Install, 0);
    let t = fs::read_to_string(f.desktop())
        .unwrap()
        .replacen("{\n", "{\n  \"appKey\": true,\n", 1);
    fs::write(f.desktop(), &t).unwrap();
    f.run(Action::Uninstall, 1);
    let after: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(f.desktop()).unwrap()).unwrap();
    let want: serde_json::Value = serde_json::from_str(cfg).unwrap();
    assert_eq!(after["mcpServers"], want["mcpServers"]);
    assert_eq!(after["note"], want["note"]);
}

/// RT-INSTALL-9: a read-only config is not touched.
#[test]
fn rt9_read_only_config_untouched() {
    let f = fx();
    let cfg = r#"{"mcpServers":{"a":{"command":"npx","args":[]}}}"#;
    f.put(&f.desktop(), cfg);
    let mut p = fs::metadata(f.desktop()).unwrap().permissions();
    p.set_readonly(true);
    fs::set_permissions(f.desktop(), p).unwrap();
    let r = f.run(Action::Install, 0);
    let mut p = fs::metadata(f.desktop()).unwrap().permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    p.set_readonly(false);
    fs::set_permissions(f.desktop(), p).unwrap();
    assert_eq!(r.status.as_str(), "error");
    assert_eq!(fs::read_to_string(f.desktop()).unwrap(), cfg);
}

/// RT-INSTALL-10: hostile inputs refuse cleanly and leave the file alone.
#[test]
fn rt10_hostile_inputs_refuse_and_preserve() {
    let deep = format!("{}{}", "[".repeat(200_000), "]".repeat(200_000));
    let cases: Vec<Vec<u8>> = vec![
        b"{\"mcpServers\":{\"a\":{\"command\":\"x\",\"args\":[\"\\ud800\"]}}}".to_vec(),
        b"{\"mcpServers\":{\"a\":{\"command\":\"x\"}},\"n\":NaN}".to_vec(),
        b"{\"mcpServers\":{\"a\":{\"command\":\"x\"}},\"n\":1e999}".to_vec(),
        b"\xef\xbb\xbf{\"mcpServers\":{\"a\":{\"command\":\"x\"}}}".to_vec(),
        b"{\"mcpServers\":{\"a\":{\"command\":\"x\",\"args\":[\"\xff\"]}}}".to_vec(),
        format!("{{\"mcpServers\":{{\"a\":{{\"command\":\"x\"}}}},\"d\":{deep}}}").into_bytes(),
    ];
    for c in cases {
        let f = fx();
        fs::create_dir_all(f.desktop().parent().unwrap()).unwrap();
        fs::write(f.desktop(), &c).unwrap();
        let r = f.run(Action::Install, 0);
        assert_ne!(
            r.status.as_str(),
            "ok",
            "{}",
            String::from_utf8_lossy(&c[..c.len().min(60)])
        );
        assert_eq!(fs::read(f.desktop()).unwrap(), c);
    }
}

/// RT-INSTALL-11: install twice is a no-op the second time, backups never overwritten.
#[test]
fn rt11_idempotent_and_backups_never_overwritten() {
    let f = fx();
    let cfg = r#"{"mcpServers":{"a":{"command":"npx","args":[]}}}"#;
    f.put(&f.desktop(), cfg);
    f.run(Action::Install, 0);
    let once = fs::read(f.desktop()).unwrap();
    let r = f.run(Action::Install, 0);
    assert_eq!(r.status.as_str(), "unchanged");
    assert_eq!(fs::read(f.desktop()).unwrap(), once);
    f.run(Action::Uninstall, 0);
    assert_eq!(fs::read_to_string(f.desktop()).unwrap(), cfg);
    f.run(Action::Install, 0);
    let mut n = 0;
    let mut stack = vec![f.home.join("backups")];
    while let Some(d) = stack.pop() {
        for e in fs::read_dir(d).unwrap().flatten() {
            if e.path().is_dir() {
                stack.push(e.path());
            } else {
                n += 1;
                assert_eq!(fs::read_to_string(e.path()).unwrap(), cfg);
            }
        }
    }
    assert_eq!(n, 2);
}

/// RT-INSTALL-12: Codex entries with odd names, comments and fake keys in strings.
#[test]
fn rt12_codex_roundtrip_with_odd_names() {
    let f = fx();
    let p = f.user.join(".codex/config.toml");
    let cfg = "[mcp_servers.\"a.b\\\"c\"]\ncommand = \"npx\" # keep\nargs = [\n  \"-y\", # c1\n  \"x\",\n]\n\n[mcp_servers.plain]\ncommand = \"c\"\nnote = \"\"\"\ncommand = \"fake\"\n\"\"\"\n";
    f.put(&p, cfg);
    let r = run(&f.home, &f.env, &f.opts("codex", Action::Install, 0)).unwrap();
    let r = r.into_iter().find(|r| r.path == p).unwrap();
    assert_eq!(r.wrapped.len(), 2, "{:?} {:?}", r.wrapped, r.message);
    let t = fs::read_to_string(&p).unwrap();
    assert!(t.contains("command = \"fake\""));
    fs::write(&p, format!("{t}\n# app\n")).unwrap();
    run(&f.home, &f.env, &f.opts("codex", Action::Uninstall, 1)).unwrap();
    let back = fs::read_to_string(&p).unwrap();
    assert!(
        back.contains("command = \"npx\"") && back.contains("\"-y\""),
        "{back}"
    );
}
