//! D-01 red team (L4-PROXY-BYPASS, E33 flip): no public way to build the MCP gateway
//! forwards an allowed call without a PEP admit. Every builder must put the call through the
//! minter, the kernel signature and the PEP (an `intent` with the signed decision's digest,
//! then an `outcome`), and must never write the legacy `ALLOW, executed: true` entry. On the
//! base (rust/integrate 6a0bbc4) `build_proxy` and `build_proxy_with_consent` took the
//! legacy path, so this fails there.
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

use dos_exec::Proxy;
use dos_gateway::consent::MemoryState;
use dos_gateway::{
    ConsentWiring, GatePath, GatewaySettings, MemoryConsent, Requirement, RequirementTable,
    build_proxy, build_proxy_with, build_proxy_with_consent, build_proxy_with_consent_on,
};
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
}

impl Drop for Fx {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn fx(name: &str) -> Fx {
    let root = std::env::temp_dir().join(format!("dos-rt-d01-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let home = Home(root.join("home"));
    std::fs::create_dir_all(&home.0).unwrap();
    std::fs::write(home.policy(), "ask_timeout_seconds = 1\n").unwrap();
    Fx { root, home }
}

impl Fx {
    fn settings(&self) -> GatewaySettings {
        GatewaySettings::from_home(&self.home, "t", "fake").unwrap()
    }

    /// One allowed `read_file` call and one `resources/read` through `proxy`; returns the
    /// replies and what the upstream server received.
    fn run(&self, proxy: Proxy) -> (Vec<Value>, String) {
        let server_log = self.root.join("server.log");
        let _ = std::fs::remove_file(&server_log);
        let argv = vec![
            fake_server().to_string_lossy().into_owned(),
            server_log.to_string_lossy().into_owned(),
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
        for l in [
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {"name": "read_file", "arguments": {"path": "/d01"}}}),
            json!({"jsonrpc": "2.0", "id": 3, "method": "resources/read",
                "params": {"uri": "file:///d01"}}),
        ] {
            writeln!(in_w, "{l}").unwrap();
        }
        drop(in_w);
        h.join().unwrap();
        let replies = reader.join().unwrap();
        (
            replies,
            std::fs::read_to_string(&server_log).unwrap_or_default(),
        )
    }

    fn audit(&self) -> Vec<Value> {
        std::fs::read_to_string(self.home.audit())
            .unwrap_or_default()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }
}

fn wiring() -> ConsentWiring {
    ConsentWiring {
        requirements: Arc::new(
            RequirementTable::new()
                .with("fake", "read_file", Requirement::NotNeeded)
                .with("fake", "resources/read", Requirement::NotNeeded),
        ),
        backend: Arc::new(MemoryConsent::new(MemoryState::default())),
    }
}

/// Every effect that reached the upstream has a PEP intent with a signed decision digest and
/// an executed outcome pointing at it; no entry is the legacy `ALLOW, executed: true`.
fn assert_only_pep_admits(label: &str, f: &Fx, served: &str) {
    let log = f.audit();
    let legacy: Vec<&Value> = log
        .iter()
        .filter(|e| e.get("kind").is_none() && e["executed"] == json!(true))
        .collect();
    assert!(
        legacy.is_empty(),
        "{label}: an effect ran without a PEP admit (legacy entry): {legacy:?}"
    );
    let ran: Vec<&Value> = log
        .iter()
        .filter(|e| e["executed"] == json!(true))
        .collect();
    assert!(
        ran.iter().all(|e| e["kind"] == json!("outcome")),
        "{label}: {log:?}"
    );
    for o in &ran {
        let intent = log
            .iter()
            .find(|i| i["kind"] == json!("intent") && i["entry_hash"] == o["intent_hash"])
            .unwrap_or_else(|| panic!("{label}: outcome without an intent: {log:?}"));
        assert_eq!(
            intent["decision_digest"].as_str().map(str::len),
            Some(64),
            "{label}: {intent}"
        );
    }
    // Two effects reached the upstream, so exactly two PEP admits must exist.
    let forwarded = served.lines().count();
    assert_eq!(forwarded, 2, "{label}: {served}");
    assert_eq!(ran.len(), forwarded, "{label}: {log:?}\n{served}");
    assert!(
        f.home.0.join("kernel").join("kernel.key").is_file(),
        "{label}: no kernel key, so no kernel decision"
    );
}

type Builder = fn(GatewaySettings) -> Result<Proxy, String>;

#[test]
fn rt_d01_every_builder_forwards_only_through_the_pep() {
    let builders: [(&str, Builder); 4] = [
        ("build_proxy", build_proxy),
        ("build_proxy_with(default)", |s| {
            build_proxy_with(s, GatePath::default())
        }),
        ("build_proxy_with_consent", |s| {
            build_proxy_with_consent(s, wiring())
        }),
        ("build_proxy_with_consent_on(default)", |s| {
            build_proxy_with_consent_on(s, GatePath::default(), wiring())
        }),
    ];
    for (i, (label, build)) in builders.into_iter().enumerate() {
        let f = fx(&format!("b{i}"));
        let proxy = build(f.settings()).unwrap_or_else(|e| panic!("{label}: {e}"));
        let (replies, served) = f.run(proxy);
        for id in [2, 3] {
            let r = replies
                .iter()
                .find(|v| v["id"] == json!(id))
                .unwrap_or_else(|| panic!("{label}: no reply {id}: {replies:?}"));
            assert!(r.get("result").is_some(), "{label}: {r}");
        }
        assert_only_pep_admits(label, &f, &served);
    }
}

#[test]
fn rt_d01_legacy_is_not_a_path() {
    assert_eq!(GatePath::default(), GatePath::Trusted);
    assert_eq!(GatePath::parse("legacy"), None);
}
