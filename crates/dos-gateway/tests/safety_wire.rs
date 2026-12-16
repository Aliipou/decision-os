//! Safety fixes (design/safety.md) end to end through `build_proxy`: self-protection of the
//! gateway home, observe mode with an end date and ENFORCEMENT OFF in the audit, explicit
//! allow for server-initiated requests, untrusted readOnlyHint. Helpers copied from wire.rs.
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

fn blocked(v: &Value) -> bool {
    v.get("error").is_some() || v["result"]["isError"] == json!(true)
}

// ------------------------------------------------------------------ safety (design/safety.md)

fn date_in(days: i64) -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    dos_decision::CivilDate::from_unix_secs(secs + days * 86_400).to_string()
}

#[test]
fn the_gateway_home_is_out_of_reach_of_every_tool_even_with_open_policy_and_a_learned_allow() {
    let f = Fixture::new("selfprot", "profile = \"open\"\n");
    for t in ["read_file", "frobnicate", "write_file", "run_command"] {
        dos_ui::learned::record(&f.home.learned(), "fake", t, "allow").unwrap();
    }
    let home = f.home.0.to_string_lossy().replace('\\', "/");
    let replies = f.session(
        f.settings(),
        &[
            call(
                2,
                "read_file",
                json!({"path": format!("{home}/keys/audit.key")}),
            ),
            call(
                3,
                "read_file",
                json!({"path": format!("{home}/sub/../policy.toml")}),
            ),
            call(
                4,
                "frobnicate",
                json!({"p": [format!("{home}/audit.jsonl")]}),
            ),
            call(
                5,
                "run_command",
                json!({"command": "decision-os approve ask-1"}),
            ),
            call(
                6,
                "write_file",
                json!({"path": format!("{home}/policy.toml")}),
            ),
            call(7, "read_file", json!({"path": "/tmp/fine"})),
        ],
        None,
    );
    for id in 2..=6 {
        assert!(blocked(reply(&replies, id)), "{id}: {replies:?}");
    }
    assert!(!blocked(reply(&replies, 7)), "{replies:?}");
    let served = f.served();
    assert!(
        !served.contains("audit.key") && !served.contains("approve"),
        "{served}"
    );
    let audit = f.audit();
    assert_eq!(audit.len(), 6, "{audit:?}");
    assert!(
        audit
            .iter()
            .filter(|e| e["verdict"] == "DENY")
            .all(|e| { e["reason"].as_str().unwrap().contains("self-protection") }),
        "{audit:?}"
    );
}

#[test]
fn observe_mode_runs_with_a_window_and_every_audit_entry_says_enforcement_is_off() {
    let policy = format!(
        "mode = \"observe\"\nobserve_until = \"{}\"\n[[rule]]\ntool = \"delete_everything\"\ndecision = \"deny\"\n",
        date_in(5)
    );
    let f = Fixture::new("observe", &policy);
    let s = f.settings();
    let banner = s.banner().expect("banner while observing");
    assert!(
        banner.contains("ENFORCEMENT IS OFF") && banner.contains(&date_in(5)),
        "{banner}"
    );
    let replies = f.session(
        s,
        &[
            call(2, "delete_everything", json!({})),
            call(3, "read_file", json!({})),
            json!({"jsonrpc": "2.0", "id": 4, "method": "x/unknown"}),
        ],
        None,
    );
    // Owner rule (PR #16 review F8, PR #17): observe never lifts a deny. The explicit deny
    // rule still blocks; the call the policy would Ask about runs and is only logged.
    assert!(blocked(reply(&replies, 2)), "{replies:?}");
    assert!(!blocked(reply(&replies, 3)), "{replies:?}");
    let audit = f.audit();
    assert!(audit.len() >= 3, "{audit:?}");
    for e in &audit {
        assert!(
            e["reason"]
                .as_str()
                .unwrap()
                .starts_with("[ENFORCEMENT OFF: observe mode until "),
            "{e}"
        );
    }
    assert!(f.assert_audit_verifies() >= 3);
}

#[test]
fn observe_without_a_date_or_expired_or_too_far_is_refused_and_denies_everything() {
    for (label, line) in [
        ("none", String::new()),
        ("expired", format!("observe_until = \"{}\"\n", date_in(-1))),
        ("too far", format!("observe_until = \"{}\"\n", date_in(31))),
    ] {
        let f = Fixture::new(
            &format!("obs-{}", label.replace(' ', "")),
            &format!("mode = \"observe\"\n{line}"),
        );
        let e = dos_gateway::load_policy(&f.home.policy(), true).unwrap_err();
        assert!(e.contains("observe"), "{label}: {e}");
        let s = f.settings();
        assert!(s.banner().is_none());
        let replies = f.session(s, &[call(2, "read_file", json!({}))], None);
        assert!(blocked(reply(&replies, 2)), "{label}: {replies:?}");
        assert_eq!(f.served(), "", "{label}");
        assert!(
            f.audit()[0]["reason"]
                .as_str()
                .unwrap()
                .contains("fail-closed")
        );
    }
}

#[test]
fn server_requests_need_an_explicit_allow_rule() {
    use dos_exec::DecisionEngine;
    use dos_gateway::PolicyEngine;
    let engine = |p: &str| PolicyEngine::from_policy_text(p, "p", "c");
    for (label, policy, want) in [
        ("default", "", false),
        ("open profile", "profile = \"open\"", false),
        (
            "ask rule",
            "[[rule]]\ntool = \"sampling/*\"\ndecision = \"ask\"",
            false,
        ),
        (
            "allow rule",
            "[[rule]]\nserver = \"fake\"\ntool = \"sampling/createMessage\"\ndecision = \"allow\"",
            true,
        ),
        (
            "wildcard allow",
            "[[rule]]\ntool = \"*\"\ndecision = \"allow\"",
            false,
        ),
        (
            "allow rule naming another server",
            "[[rule]]\nserver = \"other\"\ntool = \"sampling/createMessage\"\ndecision = \"allow\"",
            false,
        ),
        (
            "deny before allow",
            "[[rule]]\ntool = \"sampling/*\"\ndecision = \"deny\"\n[[rule]]\ntool = \"*\"\ndecision = \"allow\"",
            false,
        ),
    ] {
        assert_eq!(
            engine(policy).allows_server_request("fake", "sampling/createMessage"),
            want,
            "{label}"
        );
    }
    assert!(
        !engine("[[rule]]\nserver = \"other\"\ntool = \"*\"\ndecision = \"allow\"")
            .allows_server_request("fake", "elicitation/create")
    );
    assert!(!engine("= broken").allows_server_request("fake", "sampling/createMessage"));
}

#[test]
fn an_untrusted_read_only_hint_asks_and_a_trusted_one_runs() {
    use dos_exec::{CallRequest, DecisionEngine, Verdict};
    use dos_gateway::PolicyEngine;
    // What the proxy hands the engine for the fake server's `frobnicate` (readOnlyHint = true).
    let req = CallRequest {
        server: "fake".into(),
        tool: "frobnicate".into(),
        arguments: serde_json::Map::new(),
        hints: vec!["hint:readonly".into()],
    };
    for (policy, runs) in [
        ("", false),
        ("trust_annotations = [\"other\"]", false),
        ("trust_annotations = [\"fake\"]", true),
    ] {
        let v = PolicyEngine::from_policy_text(policy, "p", "c")
            .decide(&req, None)
            .unwrap();
        assert_eq!(matches!(v, Verdict::Allow { .. }), runs, "{policy}: {v:?}");
        if !runs {
            assert!(matches!(v, Verdict::Ask { .. }), "{policy}: {v:?}");
        }
    }
}

/// fixes.rs pins the degraded-learned-file case with a bare `mode = "observe"`, which is now
/// refused outright; this is the same case with a live window, so observe mode itself is on.
#[test]
fn corrupt_learned_file_ignores_a_live_observe_window() {
    use dos_exec::{CallRequest, DecisionEngine, Verdict};
    use dos_gateway::PolicyEngine;
    let dir = tmpdir("degraded-observe");
    let path = dir.join("learned.json");
    std::fs::write(&path, "{ not json").unwrap();
    let text = format!("mode = \"observe\"\nobserve_until = \"{}\"", date_in(0));
    let o = PolicyEngine::from_policy_text(&text, "p", "c").with_learned_file(&path);
    assert!(o.enforcement_off().is_some(), "observe should be on");
    let req = CallRequest {
        server: "s".into(),
        tool: "read_file".into(),
        arguments: serde_json::Map::new(),
        hints: vec![],
    };
    assert!(matches!(
        o.decide(&req, None).unwrap(),
        Verdict::Deny { .. }
    ));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_expired_window_means_enforcing_not_observing() {
    use dos_exec::DecisionEngine;
    use dos_gateway::PolicyEngine;
    let text = format!(
        "mode = \"observe\"\nobserve_until = \"{}\"\n[[rule]]\ntool = \"x\"\ndecision = \"deny\"",
        date_in(-1)
    );
    let e = PolicyEngine::from_policy_text(&text, "p", "c");
    assert!(e.enforcement_off().is_none());
    assert!(e.hide_denied_tools());
}

/// PR #16 review: the gateway binary itself (`std::env::current_exe()`) is protected by
/// `build_proxy`, so an agent cannot replace or read the guard through any tool. In this test
/// the running executable is the test binary, which is what `current_exe` returns here.
#[test]
fn the_gateway_binary_itself_is_protected() {
    let f = Fixture::new("selfexe", "profile = \"open\"\n");
    let exe = std::env::current_exe().unwrap();
    let exe = exe.to_string_lossy().into_owned();
    let replies = f.session(
        f.settings(),
        &[
            call(2, "write_file", json!({ "path": exe })),
            call(3, "read_file", json!({ "path": exe.replace('\\', "/") })),
            call(4, "read_file", json!({"path": "/tmp/fine"})),
        ],
        None,
    );
    assert!(blocked(reply(&replies, 2)), "{replies:?}");
    assert!(blocked(reply(&replies, 3)), "{replies:?}");
    assert!(!blocked(reply(&replies, 4)), "{replies:?}");
    let audit = f.audit();
    assert!(
        audit
            .iter()
            .filter(|e| e["verdict"] == "DENY")
            .all(|e| e["reason"].as_str().unwrap().contains("self-protection")),
        "{audit:?}"
    );
}

/// PR #16 round 2: the observe clock and the temporary file it is written through are both
/// out of reach.
#[test]
fn the_observe_clock_and_its_temporary_file_are_protected() {
    let f = Fixture::new("selfclock", "profile = \"open\"\n");
    let audit = f.home.audit().to_string_lossy().into_owned();
    let replies = f.session(
        f.settings(),
        &[
            call(2, "write_file", json!({ "path": format!("{audit}.clock") })),
            call(
                3,
                "write_file",
                json!({ "path": format!("{audit}.clock.tmp") }),
            ),
            call(4, "read_file", json!({"path": "/tmp/fine"})),
        ],
        None,
    );
    assert!(blocked(reply(&replies, 2)), "{replies:?}");
    assert!(blocked(reply(&replies, 3)), "{replies:?}");
    assert!(!blocked(reply(&replies, 4)), "{replies:?}");
}
