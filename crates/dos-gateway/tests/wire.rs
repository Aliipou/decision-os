//! End to end: `build_proxy` (the trusted path since D-01: the real policy engine, file
//! approvals, learned choices, kernel, PEP and the signed audit log) in front of the fake MCP server of `dos-exec`. A denied call never
//! reaches the upstream, and every decision is in the audit log. Design: `design/exec-wire.md`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use dos_audit::{VerifyOptions, verify_file_with_anchor_file};
use dos_core::sign::SigningKey;
use dos_core::store::{KeyStore, StoreError};
use dos_gateway::{GatewaySettings, build_proxy};
use dos_ui::home::Home;
use serde_json::{Value, json};

fn tmpdir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("dos-gateway-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// The fake MCP server of dos-exec, built on demand into the same target profile directory.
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

type Resolver = Box<dyn FnOnce(&Path) + Send>;

struct Keys(String, [u8; 32]);

impl KeyStore for Keys {
    fn verifying_key(&self, kid: &str, _now: i64) -> Result<Option<[u8; 32]>, StoreError> {
        Ok((kid == self.0).then_some(self.1))
    }
}

/// A gateway home with a policy file (and optionally a learned file).
struct Fixture {
    root: PathBuf,
    home: Home,
    server_log: PathBuf,
}

impl Fixture {
    fn new(name: &str, policy: &str) -> Self {
        let root = tmpdir(name);
        let home = Home(root.join("home"));
        std::fs::create_dir_all(&home.0).unwrap();
        std::fs::write(home.policy(), policy).unwrap();
        let server_log = root.join("server.log");
        Fixture {
            root,
            home,
            server_log,
        }
    }

    /// One proxy session: sends `lines`, closes stdin, returns the replies.
    /// `resolver` runs on another thread while the proxy runs (to answer approvals).
    fn session(
        &self,
        settings: GatewaySettings,
        lines: &[Value],
        resolver: Option<Resolver>,
    ) -> Vec<Value> {
        let approvals = self.home.approvals();
        let proxy = build_proxy(settings).expect("proxy builds");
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
        let r = resolver.map(|f| std::thread::spawn(move || f(&approvals)));
        for l in lines {
            writeln!(in_w, "{l}").unwrap();
        }
        in_w.flush().unwrap();
        // Wait for the resolver first so an approval wait is not cancelled by the half-close.
        if let Some(r) = r {
            r.join().unwrap();
        }
        drop(in_w);
        h.join().unwrap();
        reader.join().unwrap()
    }

    fn settings(&self) -> GatewaySettings {
        GatewaySettings::from_home(&self.home, "t", "fake").unwrap()
    }

    fn served(&self) -> String {
        std::fs::read_to_string(&self.server_log).unwrap_or_default()
    }

    fn audit(&self) -> Vec<Value> {
        std::fs::read_to_string(self.home.audit())
            .unwrap_or_default()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    /// The log verifies against the home's key and its signed anchor.
    fn assert_audit_verifies(&self) -> u64 {
        let secret = dos_ui::home::read_key(&self.home.key()).unwrap();
        let vk = SigningKey::from_bytes(&secret).verifying_key();
        let keys = Keys(vk.kid().to_hex(), vk.to_bytes());
        let v = verify_file_with_anchor_file(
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
        v.entries
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn call(id: i64, tool: &str, args: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
        "params": {"name": tool, "arguments": args}})
}

fn reply(replies: &[Value], id: i64) -> &Value {
    replies
        .iter()
        .find(|v| v["id"] == json!(id))
        .unwrap_or_else(|| panic!("no reply for {id}: {replies:?}"))
}

/// D-01: an allowed call runs only through the PEP, which writes an `intent` (verdict ALLOW,
/// the signed decision's digest) and an `outcome` that points back at it. True if `tool`
/// ran that way. (The legacy single `ALLOW, executed: true` entry no longer exists.)
fn ran_through_pep(audit: &[Value], tool: &str) -> bool {
    audit.iter().any(|i| {
        i["kind"] == json!("intent")
            && i["tool"] == json!(tool)
            && i["verdict"] == json!("ALLOW")
            && i["decision_digest"].as_str().map(str::len) == Some(64)
            && audit.iter().any(|o| {
                o["kind"] == json!("outcome")
                    && o["intent_hash"] == i["entry_hash"]
                    && o["executed"] == json!(true)
            })
    })
}

fn blocked(v: &Value) -> bool {
    v.get("error").is_some() || v["result"]["isError"] == json!(true)
}

const DENY_DELETE: &str =
    "[[rule]]\ntool = \"delete_everything\"\ndecision = \"deny\"\nreason = \"never\"\n";

#[test]
fn denied_never_reaches_upstream_allowed_does_and_every_decision_is_audited() {
    let f = Fixture::new("gate", &format!("ask_timeout_seconds = 1\n\n{DENY_DELETE}"));
    let replies = f.session(
        f.settings(),
        &[
            call(2, "read_file", json!({"path": "/tmp/x"})),
            call(3, "delete_everything", json!({})),
            call(4, "write_file", json!({"path": "/tmp/x"})),
        ],
        None,
    );
    assert!(!blocked(reply(&replies, 2)), "{replies:?}");
    assert!(blocked(reply(&replies, 3)), "{replies:?}");
    // write_file is an Ask; nobody answers within the policy timeout, so it is refused.
    assert!(blocked(reply(&replies, 4)), "{replies:?}");
    let served = f.served();
    assert!(served.contains("read_file"), "{served}");
    assert!(
        !served.contains("delete_everything") && !served.contains("write_file"),
        "{served}"
    );
    let audit = f.audit();
    // Two policy refusals, and the PEP's intent and outcome for the allowed call (D-01).
    assert_eq!(audit.len(), 4, "{audit:?}");
    let find = |t: &str| {
        audit
            .iter()
            .find(|e| e["tool"] == json!(format!("fake/{t}")))
            .unwrap_or_else(|| panic!("{t} not audited: {audit:?}"))
    };
    assert!(ran_through_pep(&audit, "fake/read_file"), "{audit:?}");
    assert_eq!(find("delete_everything")["verdict"], "DENY");
    assert_eq!(find("delete_everything")["executed"], false);
    assert!(
        find("delete_everything")["reason"]
            .as_str()
            .unwrap()
            .contains("never")
    );
    assert_eq!(find("write_file")["verdict"], "DENY");
    assert_eq!(f.assert_audit_verifies(), 4);
}

#[test]
fn an_unparseable_policy_denies_everything() {
    for (i, bad) in [
        "this is = = not toml",
        "profile = \"nonsense\"",
        "unknown_key = 1",
        "[[rule]]\ndecision = \"maybe\"",
    ]
    .into_iter()
    .enumerate()
    {
        let f = Fixture::new(&format!("badpolicy{i}"), bad);
        let settings = f.settings();
        assert!(settings.policy.is_err(), "{bad}");
        let replies = f.session(
            settings,
            &[
                call(2, "read_file", json!({})),
                call(3, "write_file", json!({})),
                call(4, "frobnicate", json!({})),
                json!({"jsonrpc": "2.0", "id": 5, "method": "resources/read",
                    "params": {"uri": "file:///tmp/x"}}),
            ],
            None,
        );
        for id in 2..=5 {
            assert!(blocked(reply(&replies, id)), "{bad}: {replies:?}");
        }
        assert_eq!(f.served(), "", "{bad}: something reached the upstream");
        let audit = f.audit();
        assert_eq!(audit.len(), 4, "{bad}: {audit:?}");
        for e in &audit {
            assert_eq!(e["verdict"], "DENY");
            assert_eq!(e["executed"], false);
            assert!(e["reason"].as_str().unwrap().contains("fail-closed"), "{e}");
        }
        f.assert_audit_verifies();
    }
}

#[test]
fn an_unreadable_policy_denies_everything() {
    // A directory where the policy file should be: reading fails.
    let f = Fixture::new("dirpolicy", "");
    std::fs::remove_file(f.home.policy()).unwrap();
    std::fs::create_dir_all(f.home.policy()).unwrap();
    let settings = f.settings();
    assert!(settings.policy.is_err());
    let replies = f.session(settings, &[call(2, "read_file", json!({}))], None);
    assert!(blocked(reply(&replies, 2)), "{replies:?}");
    assert_eq!(f.served(), "");
}

#[test]
fn a_learned_choice_applies_and_a_policy_deny_still_wins() {
    let f = Fixture::new("learned", "ask_timeout_seconds = 1\n");
    dos_ui::learned::record(&f.home.learned(), "fake", "write_file", "allow").unwrap();
    let replies = f.session(
        f.settings(),
        &[call(
            2,
            "write_file",
            json!({"path": "/tmp/x", "content": "one"}),
        )],
        None,
    );
    assert!(!blocked(reply(&replies, 2)), "{replies:?}");
    assert!(f.served().contains("one"));
    // Without the learned allow this Ask would time out unanswered; it ran through the PEP.
    // (The PEP's intent records the signed decision, not the policy's reason text.)
    assert!(
        ran_through_pep(&f.audit(), "fake/write_file"),
        "{:?}",
        f.audit()
    );
    // A deny rule in the policy beats the remembered allow.
    std::fs::write(
        f.home.policy(),
        "[[rule]]\ntool = \"write_file\"\ndecision = \"deny\"\nreason = \"frozen\"\n",
    )
    .unwrap();
    let replies = f.session(
        f.settings(),
        &[call(2, "write_file", json!({"content": "two"}))],
        None,
    );
    assert!(blocked(reply(&replies, 2)), "{replies:?}");
    assert!(!f.served().contains("two"));
    assert_eq!(f.audit().pop().unwrap()["verdict"], "DENY");
    f.assert_audit_verifies();
}

#[test]
fn a_learned_deny_applies_and_a_corrupt_learned_file_grants_nothing() {
    let f = Fixture::new("learneddeny", "ask_timeout_seconds = 1\n");
    dos_ui::learned::record(&f.home.learned(), "fake", "read_file", "deny").unwrap();
    let replies = f.session(f.settings(), &[call(2, "read_file", json!({}))], None);
    assert!(blocked(reply(&replies, 2)), "{replies:?}");
    assert_eq!(f.served(), "");
    // Corrupt file: no remembered choices, so a write asks again and (unanswered) is refused.
    std::fs::write(f.home.learned(), "{ not json").unwrap();
    let replies = f.session(
        f.settings(),
        &[call(2, "write_file", json!({"content": "x"}))],
        None,
    );
    assert!(blocked(reply(&replies, 2)), "{replies:?}");
    assert!(!f.served().contains("write_file"));
}

fn answer(approve: bool) -> Resolver {
    Box::new(move |dir: &Path| {
        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline {
            if let Some(p) = dos_ui::approvals::pending(dir).into_iter().next() {
                assert!(dos_ui::approvals::resolve(dir, &p.id, approve).is_some());
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("the proxy never asked");
    })
}

#[test]
fn ask_approved_runs_once_and_denied_is_refused() {
    let f = Fixture::new("asks", "ask_timeout_seconds = 30\n");
    let replies = f.session(
        f.settings(),
        &[call(2, "write_file", json!({"content": "yes"}))],
        Some(answer(true)),
    );
    assert!(!blocked(reply(&replies, 2)), "{replies:?}");
    assert!(f.served().contains("yes"));
    assert!(
        ran_through_pep(&f.audit(), "fake/write_file"),
        "{:?}",
        f.audit()
    );
    // The approval was single use: the same call asks again, and "deny" refuses it.
    let replies = f.session(
        f.settings(),
        &[call(2, "write_file", json!({"content": "yes"}))],
        Some(answer(false)),
    );
    assert!(blocked(reply(&replies, 2)), "{replies:?}");
    assert_eq!(f.served().matches("yes").count(), 1, "{}", f.served());
    assert_eq!(f.audit().pop().unwrap()["verdict"], "DENY");
    f.assert_audit_verifies();
}

#[test]
fn ask_without_an_approvals_backend_is_refused() {
    let f = Fixture::new("noapprovals", "");
    let mut s = f.settings();
    s.approvals = None;
    let replies = f.session(
        s,
        &[call(2, "write_file", json!({"content": "nope"}))],
        None,
    );
    assert!(blocked(reply(&replies, 2)), "{replies:?}");
    assert_eq!(f.served(), "");
    assert_eq!(f.audit().pop().unwrap()["verdict"], "DENY");
}

#[test]
fn an_unusable_audit_log_runs_nothing() {
    let f = Fixture::new("badaudit", "");
    std::fs::write(f.home.audit(), b"corrupt tail without newline").unwrap();
    // Either no proxy at all, or every call is refused: nothing runs without an audit entry.
    let Ok(proxy) = build_proxy(f.settings()) else {
        return;
    };
    drop(proxy);
    let replies = f.session(f.settings(), &[call(2, "read_file", json!({}))], None);
    assert!(blocked(reply(&replies, 2)), "{replies:?}");
    assert_eq!(f.served(), "");
}
