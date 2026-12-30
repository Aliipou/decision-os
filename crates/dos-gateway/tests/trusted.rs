//! `TrustedPath`: the policy is asked by the minter itself (no caller supplies an authority
//! verdict), the kernel signs only a policy ALLOW, then the PEP runs on the real sqlite spent
//! store and the signed log. Replay is refused in the same process and across process
//! restarts (this binary re-executes itself as the second and third process). Observe mode
//! never turns a policy DENY or ASK into an executed call. An unavailable spent store refuses.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use dos_audit::{VerifyOptions, verify_file_with_anchor_file};
use dos_core::sign::SigningKey;
use dos_core::store::{KeyStore, Spend, SpentStore, StoreError};
use dos_core::verdict::Verdict;
use dos_exec::{CallRequest, DecisionEngine, MediationRefusal, Verdict as Policy};
use dos_gateway::trusted::{Ticket, TrustedPath, ensure_kernel_key, kernel_dir};
use dos_gateway::{PolicyEngine, open_audit};
use dos_kernel::Target;
use serde_json::{Map, Value, json};

const SECRET: [u8; 32] = [5u8; 32];
const ROLE: &str = "DOS_TP_CHILD_ROLE";
const DIR: &str = "DOS_TP_CHILD_DIR";

/// Allows everything except `rm` (deny) and `write_file` (ask).
const POLICY: &str = "profile = \"open\"\n\n[[rule]]\ntool = \"rm\"\ndecision = \"deny\"\n\n[[rule]]\ntool = \"write_file\"\ndecision = \"ask\"\n";

fn tmpdir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("dos-tp-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn engine(text: &str) -> Arc<dyn DecisionEngine> {
    Arc::new(PolicyEngine::from_policy_text(text, "policy.toml", "test"))
}

fn open_with(root: &Path, policy: &str) -> TrustedPath {
    let audit = root.join("audit.jsonl");
    let sink = open_audit(&audit, &SECRET, Some(&root.join("audit.lock"))).unwrap();
    TrustedPath::open(&kernel_dir(&audit), sink, "test", engine(policy)).unwrap()
}

fn open(root: &Path) -> TrustedPath {
    open_with(root, POLICY)
}

fn args(v: Value) -> Map<String, Value> {
    match v {
        Value::Object(m) => m,
        _ => panic!("not an object"),
    }
}

fn tool(name: &'static str) -> Target<'static> {
    Target::Tool {
        server: "fake",
        tool: name,
    }
}

fn code(r: Result<Value, MediationRefusal>) -> String {
    match r {
        Ok(v) => panic!("ran: {v}"),
        Err(
            MediationRefusal::Denied { code, .. }
            | MediationRefusal::Deferred { code, .. }
            | MediationRefusal::Indeterminate { code, .. },
        ) => code,
    }
}

fn never(_: &Map<String, Value>) -> Result<Value, String> {
    panic!("the effect ran")
}

struct Keys(String, [u8; 32]);
impl KeyStore for Keys {
    fn verifying_key(&self, kid: &str, _now: i64) -> Result<Option<[u8; 32]>, StoreError> {
        Ok((kid == self.0).then_some(self.1))
    }
}

fn audit_entries(root: &Path) -> Vec<Value> {
    let vk = SigningKey::from_bytes(&SECRET).verifying_key();
    let keys = Keys(vk.kid().to_hex(), vk.to_bytes());
    let audit = root.join("audit.jsonl");
    if !audit.exists() {
        return Vec::new();
    }
    verify_file_with_anchor_file(
        &audit,
        &root.join("audit.jsonl.anchor"),
        VerifyOptions {
            keys: &keys,
            now_unix_ms: 0,
            python_compat: false,
            anchor: None,
        },
    )
    .unwrap_or_else(|e| panic!("audit does not verify: {e}"));
    std::fs::read_to_string(audit)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

#[test]
fn allowed_call_runs_once_with_the_signed_arguments_and_is_audited() {
    let root = tmpdir("once");
    let tp = open(&root);
    let a = args(json!({"path": "/x", "n": 3}));
    let t = tp.propose(tool("read_file"), &a, &[], None).unwrap();
    assert_eq!(t.authority, Verdict::Allow);
    let mut seen = Vec::new();
    let out = tp
        .execute(&t, &mut |m| {
            seen.push(m.clone());
            Ok(json!({"ok": true}))
        })
        .unwrap();
    assert_eq!(out, json!({"ok": true}));
    assert_eq!(seen, vec![a]);
    // Same ticket again: replay.
    assert_eq!(code(tp.execute(&t, &mut never)), "already_spent");
    let log = audit_entries(&root);
    let kinds: Vec<&str> = log.iter().map(|e| e["kind"].as_str().unwrap()).collect();
    assert_eq!(kinds, ["intent", "outcome", "intent", "outcome"], "{log:?}");
    assert_eq!(log[0]["decision_digest"], json!(t.decision_digest()));
    assert_eq!(log[0]["tool"], json!("fake/read_file"));
    // The PEP's decision key id is kept, under a name the signed log does not reserve.
    assert!(log[0]["decision_kid"].is_string(), "{log:?}");
    assert_eq!(log[1]["executed"], json!(true));
    assert_eq!(log[3]["code"], json!("already_spent"));
    assert_eq!(log[3]["executed"], json!(false));
}

#[test]
fn minter_refuses_without_a_policy_allow() {
    let root = tmpdir("deny");
    let tp = open(&root);
    // Policy DENY and policy ASK (no approval): nothing is signed, nothing runs.
    assert_eq!(
        code(tp.submit(tool("rm"), &args(json!({})), &[], None, &mut never)),
        "not_permitting"
    );
    assert_eq!(
        code(tp.submit(tool("write_file"), &args(json!({})), &[], None, &mut never)),
        "verdict_defer"
    );
    // A forged approval id does not unlock an ASK either.
    assert_eq!(
        code(tp.submit(
            tool("write_file"),
            &args(json!({})),
            &[],
            Some("ask-0000000000000000-0000000000000000"),
            &mut never
        )),
        "verdict_defer"
    );
    // A broken policy file: every call refused (the engine fails closed).
    let root2 = tmpdir("broken");
    let tp2 = open_with(&root2, "= not toml");
    assert_eq!(
        code(tp2.submit(tool("read_file"), &args(json!({})), &[], None, &mut never)),
        "not_permitting"
    );
    let log = audit_entries(&root);
    assert_eq!(log.len(), 3, "{log:?}");
    assert!(
        log.iter()
            .all(|e| e["kind"] == json!("refused") && e["stage"] == json!("kernel")),
        "{log:?}"
    );
}

/// A decision engine that cannot answer: the minter has no policy decision, so it refuses.
struct Broken;
impl DecisionEngine for Broken {
    fn decide(
        &self,
        _req: &CallRequest,
        _approval: Option<&str>,
    ) -> Result<Policy, dos_exec::EngineError> {
        Err(dos_exec::EngineError("engine down".into()))
    }
    fn static_decision(
        &self,
        _server: &str,
        _tool: &str,
        _hints: &[String],
    ) -> Result<dos_exec::StaticVerdict, dos_exec::EngineError> {
        Err(dos_exec::EngineError("engine down".into()))
    }
    fn hide_denied_tools(&self) -> bool {
        false
    }
}

#[test]
fn minter_refuses_when_the_policy_cannot_answer() {
    let root = tmpdir("noanswer");
    let audit = root.join("audit.jsonl");
    let sink = open_audit(&audit, &SECRET, None).unwrap();
    let tp = TrustedPath::open(&kernel_dir(&audit), sink, "test", Arc::new(Broken)).unwrap();
    assert_eq!(
        code(tp.submit(tool("read_file"), &args(json!({})), &[], None, &mut never)),
        "no_policy_decision"
    );
}

#[test]
fn observe_mode_never_executes_a_deny_or_an_ask() {
    let observe = format!("mode = \"observe\"\n{POLICY}");
    // The engine itself no longer turns DENY or ASK into ALLOW in observe mode.
    let e = PolicyEngine::from_policy_text(&observe, "policy.toml", "test");
    let req = |t: &str| CallRequest {
        server: "fake".into(),
        tool: t.into(),
        arguments: Map::new(),
        hints: vec![],
    };
    assert!(matches!(
        e.decide(&req("rm"), None).unwrap(),
        Policy::Deny { .. }
    ));
    assert!(matches!(
        e.decide(&req("write_file"), None).unwrap(),
        Policy::Ask { .. }
    ));
    assert!(matches!(
        e.decide(&req("read_file"), None).unwrap(),
        Policy::Allow { .. }
    ));
    assert_eq!(
        e.static_decision("fake", "rm", &[]).unwrap(),
        dos_exec::StaticVerdict::Deny
    );
    // And the trusted path refuses them: nothing is signed, the effect never runs.
    let root = tmpdir("observe");
    let tp = open_with(&root, &observe);
    assert_eq!(
        code(tp.submit(tool("rm"), &args(json!({})), &[], None, &mut never)),
        "not_permitting"
    );
    assert_eq!(
        code(tp.submit(tool("write_file"), &args(json!({})), &[], None, &mut never)),
        "verdict_defer"
    );
    // An allowed call still runs in observe mode.
    assert_eq!(
        tp.submit(tool("read_file"), &args(json!({})), &[], None, &mut |_| Ok(
            json!(1)
        ))
        .unwrap(),
        json!(1)
    );
}

#[test]
fn a_changed_action_or_weaker_live_verdict_never_runs() {
    let root = tmpdir("bind");
    let tp = open(&root);
    let t = tp
        .propose(tool("read_file"), &args(json!({"path": "/x"})), &[], None)
        .unwrap();
    let other = tp
        .propose(
            tool("read_file"),
            &args(json!({"path": "/etc/shadow"})),
            &[],
            None,
        )
        .unwrap();
    let swapped = Ticket {
        action: other.action.clone(),
        ..t.clone()
    };
    assert_eq!(code(tp.execute(&swapped, &mut never)), "binding_mismatch");
    let weaker = Ticket {
        evaluators: vec![Verdict::Deny],
        ..t.clone()
    };
    assert_eq!(code(tp.execute(&weaker, &mut never)), "verdict_deny");
    let mut forged = t.clone();
    let first = if forged.signature.starts_with('0') {
        "1"
    } else {
        "0"
    };
    forged.signature = format!("{first}{}", &forged.signature[1..]);
    assert_ne!(forged.signature, t.signature);
    assert_eq!(code(tp.execute(&forged, &mut never)), "bad_signature");
}

#[test]
fn arguments_that_cannot_be_signed_exactly_are_refused() {
    let root = tmpdir("bigint");
    let tp = open(&root);
    let big: Map<String, Value> = serde_json::from_str(r#"{"n": 9007199254740993}"#).unwrap();
    assert_eq!(
        code(tp.submit(tool("read_file"), &big, &[], None, &mut never)),
        "malformed_action"
    );
    let bad = Target::Tool {
        server: "a/b",
        tool: "t",
    };
    assert_eq!(
        code(tp.submit(bad, &args(json!({})), &[], None, &mut never)),
        "bad_name"
    );
}

/// A spent store that cannot answer (disk gone, database locked past the timeout).
struct Unavailable;
impl SpentStore for Unavailable {
    fn try_spend(&self, _id: &str, _exp: i64) -> Result<Spend, StoreError> {
        Err(StoreError::Unavailable)
    }
}

#[test]
fn an_unavailable_spent_store_refuses_and_nothing_runs() {
    let root = tmpdir("nostore");
    let audit = root.join("audit.jsonl");
    let sink = open_audit(&audit, &SECRET, None).unwrap();
    let tp = TrustedPath::open_with_spent_store(
        &kernel_dir(&audit),
        Box::new(Unavailable),
        sink,
        "test",
        engine(POLICY),
    )
    .unwrap();
    let r = tp.submit(
        tool("read_file"),
        &args(json!({"p": 1})),
        &[],
        None,
        &mut never,
    );
    assert!(
        matches!(&r, Err(MediationRefusal::Indeterminate { .. })),
        "{r:?}"
    );
    assert_eq!(code(r), "spent_store_unavailable");
    let log = audit_entries(&root);
    assert!(log.iter().all(|e| e["executed"] != json!(true)), "{log:?}");
    assert!(
        log.iter()
            .any(|e| e["code"] == json!("spent_store_unavailable")),
        "{log:?}"
    );
}

#[test]
fn the_kernel_key_is_created_once_and_kept() {
    let root = tmpdir("key");
    let dir = root.join("kernel");
    let k1 = ensure_kernel_key(&dir).unwrap();
    let k2 = ensure_kernel_key(&dir).unwrap();
    assert_eq!(k1, k2);
    std::fs::write(dir.join("kernel.key"), "not hex\n").unwrap();
    assert!(ensure_kernel_key(&dir).is_err());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let d2 = root.join("k2");
        ensure_kernel_key(&d2).unwrap();
        let p = d2.join("kernel.key");
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            ensure_kernel_key(&d2).is_err(),
            "a world-readable key is refused"
        );
    }
}

// ---- double spend across process restarts -------------------------------------------

fn write_ticket(dir: &Path, t: &Ticket) {
    std::fs::write(dir.join("t.action"), &t.action).unwrap();
    std::fs::write(dir.join("t.decision"), &t.decision).unwrap();
    std::fs::write(dir.join("t.sig"), &t.signature).unwrap();
    std::fs::write(dir.join("t.token"), &t.token_id).unwrap();
}

fn read_ticket(dir: &Path) -> Ticket {
    Ticket {
        action: std::fs::read(dir.join("t.action")).unwrap(),
        decision: std::fs::read(dir.join("t.decision")).unwrap(),
        signature: std::fs::read_to_string(dir.join("t.sig")).unwrap(),
        token_id: std::fs::read_to_string(dir.join("t.token")).unwrap(),
        authority: Verdict::Allow,
        evaluators: vec![Verdict::Allow],
    }
}

/// The child process: opens the trusted path afresh on the shared directory and presents
/// the stored ticket once. Prints `RAN` or `REFUSED <code>`. A no-op in a normal run.
#[test]
fn replay_child() {
    let (Ok(role), Ok(dir)) = (std::env::var(ROLE), std::env::var(DIR)) else {
        return;
    };
    assert_eq!(role, "present");
    let dir = PathBuf::from(dir);
    let tp = open(&dir);
    let t = read_ticket(&dir);
    match tp.execute(&t, &mut |_| Ok(json!(1))) {
        Ok(_) => println!("CHILD-RESULT RAN"),
        Err(e) => println!("CHILD-RESULT REFUSED {}", code(Err(e))),
    }
}

fn child(dir: &Path) -> String {
    let out = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "replay_child",
            "--nocapture",
            "--test-threads",
            "1",
        ])
        .env(ROLE, "present")
        .env(DIR, dir)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    text.lines()
        // libtest may print `test replay_child ... ` on the same line first.
        .find_map(|l| {
            l.find("CHILD-RESULT ")
                .map(|i| l[i + "CHILD-RESULT ".len()..].trim().to_owned())
        })
        .unwrap_or_else(|| {
            panic!(
                "child printed no result: {text} {}",
                String::from_utf8_lossy(&out.stderr)
            )
        })
}

#[test]
fn double_spend_across_restart_is_refused() {
    let root = tmpdir("restart");
    let t = {
        let tp = open(&root);
        tp.propose(tool("read_file"), &args(json!({"path": "/x"})), &[], None)
            .unwrap()
    }; // this process's handles are closed here
    write_ticket(&root, &t);
    assert_eq!(child(&root), "RAN", "the first process spends the token");
    assert_eq!(
        child(&root),
        "REFUSED already_spent",
        "a restarted process refuses"
    );
    assert_eq!(child(&root), "REFUSED already_spent");
    // And this process, opening the store again, refuses too.
    let tp = open(&root);
    assert_eq!(code(tp.execute(&t, &mut never)), "already_spent");
    let log = audit_entries(&root);
    let executed = log.iter().filter(|e| e["executed"] == json!(true)).count();
    assert_eq!(executed, 1, "{log:?}");
}
