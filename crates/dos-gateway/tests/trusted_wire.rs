//! End to end through `build_proxy_with` and the fake MCP server: the trusted path (minter
//! asks the policy, kernel signs, PEP spends, decision digest in the log) and the legacy path.
//! Observe mode never forwards a call the policy denies or asks about, on either path.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use dos_audit::{VerifyOptions, verify_file_with_anchor_file};
use dos_core::sign::SigningKey;
use dos_core::store::{KeyStore, StoreError};
use dos_exec::REFUSED_CODE;
use dos_gateway::{GatePath, GatewaySettings, build_proxy, build_proxy_with};
use dos_ui::home::Home;
use serde_json::{Value, json};

fn fake_server() -> PathBuf {
    let exe = std::env::current_exe().unwrap();
    let name = format!("dos-exec-fake-mcp{}", std::env::consts::EXE_SUFFIX);
    let find = || {
        exe.ancestors()
            .skip(1)
            .map(|d| d.join(&name))
            .find(|p| p.is_file())
    };
    if let Some(p) = find() {
        return p;
    }
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let st = Command::new(cargo)
        .args(["build", "-p", "dos-exec", "--bin", "dos-exec-fake-mcp"])
        .args(["--offline", "-j", "2"])
        .status()
        .unwrap();
    assert!(st.success(), "could not build the fake MCP server");
    find().expect("fake MCP server missing after build")
}

struct Fx {
    root: PathBuf,
    home: Home,
    server_log: PathBuf,
}

impl Drop for Fx {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn fx(name: &str, policy: &str) -> Fx {
    let root = std::env::temp_dir().join(format!("dos-tpw-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let home = Home(root.join("home"));
    std::fs::create_dir_all(&home.0).unwrap();
    std::fs::write(home.policy(), policy).unwrap();
    Fx {
        server_log: root.join("server.log"),
        root,
        home,
    }
}

impl Fx {
    fn settings(&self) -> GatewaySettings {
        GatewaySettings::from_home(&self.home, "t", "fake").unwrap()
    }

    fn session(&self, path: Option<GatePath>, lines: &[Value]) -> Vec<Value> {
        let proxy = match path {
            None => build_proxy(self.settings()),
            Some(p) => build_proxy_with(self.settings(), p),
        }
        .expect("proxy builds");
        let argv = vec![
            fake_server().to_string_lossy().into_owned(),
            self.server_log.to_string_lossy().into_owned(),
        ];
        let (in_r, mut in_w) = std::io::pipe().unwrap();
        let (out_r, out_w) = std::io::pipe().unwrap();
        let h = std::thread::spawn(move || proxy.run(&argv, in_r, out_w));
        let reader = std::thread::spawn(move || {
            BufReader::new(out_r)
                .lines()
                .map_while(Result::ok)
                .filter_map(|l| serde_json::from_str::<Value>(&l).ok())
                .collect::<Vec<_>>()
        });
        for l in lines {
            writeln!(in_w, "{l}").unwrap();
        }
        drop(in_w);
        h.join().unwrap();
        reader.join().unwrap()
    }

    fn served(&self) -> String {
        std::fs::read_to_string(&self.server_log).unwrap_or_default()
    }

    fn audit(&self) -> Vec<Value> {
        let secret = dos_ui::home::read_key(&self.home.key()).unwrap();
        let vk = SigningKey::from_bytes(&secret).verifying_key();
        let keys = Keys(vk.kid().to_hex(), vk.to_bytes());
        verify_file_with_anchor_file(
            &self.home.audit(),
            &self.home.audit_anchor(),
            VerifyOptions {
                keys: &keys,
                now_unix_ms: 0,
                python_compat: false,
                anchor: None,
            },
        )
        .unwrap_or_else(|e| panic!("audit does not verify: {e}"));
        std::fs::read_to_string(self.home.audit())
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }
}

struct Keys(String, [u8; 32]);
impl KeyStore for Keys {
    fn verifying_key(&self, kid: &str, _now: i64) -> Result<Option<[u8; 32]>, StoreError> {
        Ok((kid == self.0).then_some(self.1))
    }
}

fn call(id: i64, tool: &str, args: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
        "params": {"name": tool, "arguments": args}})
}

fn reply(r: &[Value], id: i64) -> &Value {
    r.iter()
        .find(|v| v["id"] == json!(id))
        .unwrap_or_else(|| panic!("no reply for {id}: {r:?}"))
}

const POLICY: &str = "ask_timeout_seconds = 1\n\n[[rule]]\ntool = \"delete_everything\"\ndecision = \"deny\"\nreason = \"never\"\n";

fn kinds(log: &[Value]) -> Vec<String> {
    log.iter()
        .map(|e| {
            e["kind"]
                .as_str()
                .or(e["verdict"].as_str())
                .unwrap_or("?")
                .to_owned()
        })
        .collect()
}

/// The trusted-path evidence for a call that ran: an intent with a decision digest, and an
/// outcome entry that points back at it and records the effect as run.
fn assert_ran(log: &[Value], tool: &str) {
    let intent = log
        .iter()
        .find(|e| e["kind"] == json!("intent") && e["tool"] == json!(tool))
        .unwrap_or_else(|| panic!("no intent for {tool}: {log:?}"));
    assert_eq!(intent["decision_digest"].as_str().map(str::len), Some(64));
    let outcome = log
        .iter()
        .find(|e| e["kind"] == json!("outcome") && e["intent_hash"] == intent["entry_hash"])
        .unwrap_or_else(|| panic!("no outcome for {tool}: {log:?}"));
    assert_eq!(outcome["executed"], json!(true));
}

#[test]
fn trusted_path_allowed_runs_through_the_pep_denied_never_forwarded() {
    let f = fx("trusted", POLICY);
    let replies = f.session(
        Some(GatePath::Trusted),
        &[
            call(2, "read_file", json!({"path": "/tmp/x", "limit": 1})),
            call(3, "delete_everything", json!({})),
            json!({"jsonrpc": "2.0", "id": 4, "method": "resources/read",
                "params": {"uri": "file:///r"}}),
            call(5, "read_file", json!({"limit": 9007199254740993_u64})),
        ],
    );
    assert!(reply(&replies, 2).get("result").is_some(), "{replies:?}");
    assert_eq!(reply(&replies, 3)["result"]["isError"], json!(true));
    // E46 (owner decision 2026-12-29): `uri` is not a known-safe key, so under balanced a
    // resources/read asks; this session never approves it, so it is refused and never served.
    // (Before E46: the resource read ran. The placeholder key `n` above became `limit`.)
    let r4 = reply(&replies, 4);
    assert!(
        r4.get("error").is_some() || r4["result"]["isError"] == json!(true),
        "{replies:?}"
    );
    // An argument the decision cannot carry exactly is refused as a JSON-RPC error.
    assert_eq!(reply(&replies, 5)["error"]["code"], json!(REFUSED_CODE));
    let served = f.served();
    assert!(served.contains(r#""path":"/tmp/x""#), "{served}");
    assert!(!served.contains("file:///r"), "{served}");
    assert!(!served.contains("delete_everything"), "{served}");
    assert!(!served.contains("9007199254740993"), "{served}");
    let log = f.audit();
    // read_file: intent+outcome; delete: policy DENY at the proxy; big integer: kernel
    // refused. Calls run in parallel, so the order is not fixed. The resource read (an
    // unapproved Ask since E46) has no intent, no outcome and nothing executed.
    // The resource read is audited as the intent tool `resource:fake/file:///r` (none since E46)
    // or, when the proxy refuses it, as `fake/resources/read`.
    let is_res = |e: &Value| {
        e["tool"] == json!("resource:fake/file:///r") || e["tool"] == json!("fake/resources/read")
    };
    let others: Vec<Value> = log.iter().filter(|e| !is_res(e)).cloned().collect();
    let mut k = kinds(&others);
    k.sort();
    assert_eq!(k, ["DENY", "intent", "outcome", "refused"], "{log:?}");
    let res: Vec<&Value> = log.iter().filter(|e| is_res(e)).collect();
    assert_eq!(res.len(), 1, "{log:?}");
    assert_eq!(res[0]["verdict"], json!("DENY"), "{log:?}");
    assert_eq!(res[0]["executed"], json!(false), "{log:?}");
    assert!(
        res[0]["reason"]
            .as_str()
            .is_some_and(|r| r.contains("(unknown argument key)")),
        "{log:?}"
    );
    assert_ran(&log, "fake/read_file");
    let refused = log.iter().find(|e| e["kind"] == json!("refused")).unwrap();
    assert_eq!(refused["code"], json!("malformed_action"));
    assert!(
        f.home.0.join("kernel").join("kernel.key").is_file()
            && f.home.0.join("kernel").join("spent.sqlite").is_file()
    );
    assert!(
        log.iter()
            .all(|e| e.get("executed") != Some(&json!(true)) || e["kind"] == json!("outcome"))
    );

    // Before E46 the resource read above ran and was checked like read_file. E46 (owner
    // decision 2026-12-29) keeps a balanced resource read an Ask, so the same evidence for a
    // resource read that runs on the trusted path is checked here, allowed by an explicit rule.
    let g = fx(
        "trusted-resource",
        &format!("{POLICY}\n[[rule]]\ntool = \"resources/read\"\ndecision = \"allow\"\n"),
    );
    let res_replies = g.session(
        Some(GatePath::Trusted),
        &[
            json!({"jsonrpc": "2.0", "id": 4, "method": "resources/read",
            "params": {"uri": "file:///r"}}),
        ],
    );
    assert!(
        reply(&res_replies, 4).get("result").is_some(),
        "{res_replies:?}"
    );
    let res_served = g.served();
    assert!(res_served.contains("file:///r"), "{res_served}");
    let res_log = g.audit();
    let mut k = kinds(&res_log);
    k.sort();
    assert_eq!(k, ["intent", "outcome"], "{res_log:?}");
    assert_ran(&res_log, "resource:fake/file:///r");
}

#[test]
fn default_path_stays_legacy_until_the_flip() {
    // The parent plan (design/trusted-path.md, PR 13) flips the default; the existing
    // wire.rs and dos-cli e2e.rs pin the legacy entries, so the flip is the owner's call.
    let f = fx("legacy", POLICY);
    let replies = f.session(
        None,
        &[
            call(2, "read_file", json!({"path": "/tmp/x"})),
            call(3, "delete_everything", json!({})),
        ],
    );
    assert!(reply(&replies, 2).get("result").is_some(), "{replies:?}");
    assert_eq!(reply(&replies, 3)["result"]["isError"], json!(true));
    let log = f.audit();
    let mut k = kinds(&log);
    k.sort();
    assert_eq!(k, ["ALLOW", "DENY"], "{log:?}");
    let allowed = log.iter().find(|e| e["verdict"] == json!("ALLOW")).unwrap();
    assert_eq!(allowed["executed"], json!(true));
    assert_eq!(allowed["tool"], json!("fake/read_file"));
    assert!(
        !f.home.0.join("kernel").exists(),
        "legacy path opens no kernel"
    );
    assert_eq!(GatePath::default(), GatePath::Legacy);
    assert_eq!(GatePath::parse("trusted"), Some(GatePath::Trusted));
    assert_eq!(GatePath::parse("legacy"), Some(GatePath::Legacy));
    assert_eq!(GatePath::parse("Legacy"), None);
}

#[test]
fn observe_mode_never_forwards_a_denied_or_asked_call_on_either_path() {
    let policy = "mode = \"observe\"\nask_timeout_seconds = 1\n\n[[rule]]\ntool = \"delete_everything\"\ndecision = \"deny\"\n\n[[rule]]\ntool = \"write_file\"\ndecision = \"ask\"\n";
    for path in [GatePath::Trusted, GatePath::Legacy] {
        let f = fx(&format!("observe-{path:?}"), policy);
        let replies = f.session(
            Some(path),
            &[
                call(2, "delete_everything", json!({})),
                call(3, "write_file", json!({"path": "/w"})),
                call(4, "read_file", json!({"path": "/r"})),
            ],
        );
        let refused = |id: i64| {
            let r = reply(&replies, id);
            r["result"]["isError"] == json!(true) || r.get("error").is_some()
        };
        assert!(refused(2), "{path:?}: {replies:?}");
        assert!(refused(3), "{path:?}: {replies:?}");
        assert!(reply(&replies, 4).get("result").is_some(), "{replies:?}");
        let served = f.served();
        assert!(!served.contains("delete_everything"), "{path:?}: {served}");
        assert!(!served.contains("/w"), "{path:?}: {served}");
        assert!(served.contains("/r"), "{path:?}: {served}");
        let log = f.audit();
        let ran: Vec<&Value> = log
            .iter()
            .filter(|e| e["executed"] == json!(true))
            .collect();
        assert_eq!(ran.len(), 1, "{path:?}: {log:?}");
    }
}

#[test]
fn an_unusable_spent_store_starts_no_trusted_proxy() {
    let f = fx("badstore", "");
    let kdir: &Path = &f.home.0.join("kernel");
    std::fs::create_dir_all(kdir.join("spent.sqlite")).unwrap(); // a directory, not a db
    assert!(build_proxy_with(f.settings(), GatePath::Trusted).is_err());
    // The legacy path does not need it.
    assert!(build_proxy(f.settings()).is_ok());
}
