//! S1-1 (PR #17 verifier): the trusted path must not sign a call the consent gate refuses.
//! The minter has to ask the consent-wrapped engine, not the bare policy: a model tool call
//! (and an MCP call on `--path trusted`) that the policy allows but that needs consent gets
//! no signed decision without a consent record, and is signed exactly once with one.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;

use dos_consent::*;
use dos_core::sign::SigningKey;
use dos_exec::CallRequest;
use dos_gateway::consent::{MemoryState, canonical_action};
use dos_gateway::model::TrustedGate;
use dos_gateway::{
    ConsentWiring, GatePath, GatewaySettings, MemoryConsent, Requirement, RequirementTable,
    build_model_proxy_with_consent, build_proxy_with_consent_on,
};
use dos_llm::{Gate, Outcome};
use dos_ui::home::Home;
use serde_json::{Map, Value, json};

const HOUR: i64 = 3_600_000;
const CLIENT: &str = "t";

fn now_ms() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}

fn human(n: u8) -> PrincipalEntry {
    PrincipalEntry {
        kind: PrincipalKind::Human,
        consent_key: key(n).verifying_key().to_bytes(),
        duress_key: Some(key(n + 100).verifying_key().to_bytes()),
    }
}

fn needs() -> Needs {
    Needs {
        principal: "p1".into(),
        affected: vec!["p2".into()],
        irreversible: false,
        right_class: RightClass::Waivable,
        required: vec![],
    }
}

fn args() -> Map<String, Value> {
    json!({"to": "acct-9", "amount": 100})
        .as_object()
        .unwrap()
        .clone()
}

/// A backend for `server/tool` with `args()`, with or without a valid one-use per-act
/// consent of p2 (registry, capacity and disclosure are there either way).
fn state(server: &str, tool: &str, with_consent: bool) -> MemoryState {
    let now = now_ms();
    let call = CallRequest {
        server: server.into(),
        tool: tool.into(),
        arguments: args(),
        hints: vec![],
    };
    let action = canonical_action(CLIENT, &call).unwrap();
    let req = Canonical::from_action(&action).unwrap();
    let m = Disclosure {
        requester: "p1".into(),
        subject: req.fingerprint.clone(),
        risks: vec![],
        costs: vec![],
        obligations: vec![],
        complete: true,
    };
    let mut c = Consent {
        person: "p2".into(),
        binding: Binding::Act {
            fingerprint: req.fingerprint.clone(),
        },
        rendering: String::new(),
        manifest: m.digest().unwrap(),
        right_class: RightClass::Waivable,
        since_ms: now - HOUR,
        until_ms: now + HOUR,
        max_uses: 1,
        termination: Termination {
            at_will: true,
            settlement: Settlement::None,
        },
        issued_ms: now - HOUR,
        nonce: "c1".into(),
    };
    c.rendering = render(&req, &Terms::of(&c), &m).unwrap().digest;
    let cap = Capacity {
        person: "p2".into(),
        issuer: "idp".into(),
        kind: PrincipalKind::Human,
        adult: true,
        guardianship: false,
        not_before_ms: now - 2 * HOUR,
        expires_ms: now + 2 * HOUR,
    }
    .sign(&key(50))
    .unwrap();
    MemoryState {
        principals: vec![("p1".into(), human(1)), ("p2".into(), human(2))],
        idps: vec![("idp".into(), key(50).verifying_key().to_bytes())],
        attestors: vec![],
        threshold: 1,
        current: true,
        consents: if with_consent {
            vec![c.sign(&key(2)).unwrap()]
        } else {
            vec![]
        },
        manifests: vec![m.sign(&key(1)).unwrap()],
        capacities: vec![cap],
        ..MemoryState::default()
    }
}

fn wiring(server: &str, tool: &str, with_consent: bool) -> ConsentWiring {
    ConsentWiring {
        requirements: Arc::new(RequirementTable::new().with(
            server,
            tool,
            Requirement::Needs(needs()),
        )),
        backend: Arc::new(MemoryConsent::new(state(server, tool, with_consent))),
    }
}

struct Fx {
    root: PathBuf,
    home: Home,
}

impl Drop for Fx {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// The policy allows everything (`profile = "open"`): only the consent gate can refuse.
fn fx(name: &str) -> Fx {
    let root = std::env::temp_dir().join(format!("dos-tpc-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let home = Home(root.join("home"));
    std::fs::create_dir_all(&home.0).unwrap();
    std::fs::write(home.policy(), "profile = \"open\"\n").unwrap();
    Fx { root, home }
}

impl Fx {
    fn settings(&self, server: &str) -> GatewaySettings {
        GatewaySettings::from_home(&self.home, CLIENT, server).unwrap()
    }

    fn audit(&self) -> Vec<Value> {
        std::fs::read_to_string(self.home.audit())
            .unwrap_or_default()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    fn signed_intents(&self) -> usize {
        self.audit()
            .iter()
            .filter(|e| e["kind"] == json!("intent") && e.get("decision_digest").is_some())
            .count()
    }
}

#[test]
fn tp_consent_01_a_model_tool_call_needing_consent_is_not_signed_without_a_consent_record() {
    let f = fx("m-none");
    let mp = build_model_proxy_with_consent(
        f.settings("llm"),
        "http://127.0.0.1:9",
        wiring("llm", "send_money", false),
    )
    .unwrap();
    let mut gate = TrustedGate::new(&mp.path, mp.audit.as_ref());
    match gate.govern("send_money", &args()) {
        Outcome::Deny(_) => {}
        o => panic!("a call needing consent ran without one: {o:?}"),
    }
    let log = f.audit();
    assert_eq!(f.signed_intents(), 0, "a decision was signed: {log:?}");
    assert!(
        log.iter()
            .any(|e| e["kind"] == json!("refused")
                && e["capability"] == json!("tool:llm/send_money")),
        "{log:?}"
    );
    assert!(!log.iter().any(|e| e["executed"] == json!(true)), "{log:?}");
}

#[test]
fn tp_consent_02_the_same_call_is_signed_once_with_a_valid_consent() {
    let f = fx("m-valid");
    let mp = build_model_proxy_with_consent(
        f.settings("llm"),
        "http://127.0.0.1:9",
        wiring("llm", "send_money", true),
    )
    .unwrap();
    let mut gate = TrustedGate::new(&mp.path, mp.audit.as_ref());
    assert_eq!(
        gate.govern("send_money", &args()),
        Outcome::Allow(args()),
        "{:?}",
        f.audit()
    );
    assert_eq!(f.signed_intents(), 1, "{:?}", f.audit());
    // The consent allows one use: the minter spent it, so the same call is refused now.
    match gate.govern("send_money", &args()) {
        Outcome::Deny(_) => {}
        o => panic!("a one-use consent was used twice: {o:?}"),
    }
    assert_eq!(f.signed_intents(), 1, "{:?}", f.audit());
}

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

/// One MCP session on the trusted path with the consent gate; the calls run one at a time.
fn mcp_session(f: &Fx, with_consent: bool, ids: &[i64]) -> (Vec<Value>, String) {
    let proxy = build_proxy_with_consent_on(
        f.settings("fake"),
        GatePath::Trusted,
        wiring("fake", "transfer", with_consent),
    )
    .unwrap();
    let server_log = f.root.join("server.log");
    let argv = vec![
        fake_server().to_string_lossy().into_owned(),
        server_log.to_string_lossy().into_owned(),
    ];
    let (in_r, mut in_w) = std::io::pipe().unwrap();
    let (out_r, out_w) = std::io::pipe().unwrap();
    let h = std::thread::spawn(move || proxy.run(&argv, in_r, out_w));
    let mut lines = BufReader::new(out_r).lines();
    let mut replies = Vec::new();
    for id in ids {
        let call = json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
            "params": {"name": "transfer", "arguments": args()}});
        writeln!(in_w, "{call}").unwrap();
        // wait for this reply before the next call, so the order of uses is fixed
        loop {
            let l = lines.next().unwrap().unwrap();
            let v: Value = match serde_json::from_str(&l) {
                Ok(v) => v,
                Err(_) => continue,
            };
            if v["id"] == json!(id) {
                replies.push(v);
                break;
            }
        }
    }
    drop(in_w);
    h.join().unwrap();
    let served = std::fs::read_to_string(&server_log).unwrap_or_default();
    (replies, served)
}

fn ran(reply: &Value) -> bool {
    reply.get("result").is_some() && reply["result"]["isError"] != json!(true)
}

#[test]
fn tp_consent_03_mcp_trusted_path_without_consent_never_forwards_or_signs() {
    let f = fx("mcp-none");
    let (replies, served) = mcp_session(&f, false, &[2]);
    assert!(!ran(&replies[0]), "{replies:?}");
    assert!(!served.contains("acct-9"), "{served}");
    assert_eq!(f.signed_intents(), 0, "{:?}", f.audit());
}

#[test]
fn tp_consent_04_mcp_trusted_path_spends_a_one_use_consent_exactly_once() {
    let f = fx("mcp-valid");
    let (replies, served) = mcp_session(&f, true, &[2, 3]);
    // Forwarded once (the proxy and the minter must not each spend a use) ...
    assert!(
        ran(&replies[0]),
        "first call refused: {replies:?} {:?}",
        f.audit()
    );
    // ... and not twice.
    assert!(!ran(&replies[1]), "{replies:?}");
    assert_eq!(served.matches("acct-9").count(), 1, "{served}");
    assert_eq!(f.signed_intents(), 1, "{:?}", f.audit());
}
