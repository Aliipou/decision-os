//! D-02: revocation is mandatory on the trusted path. Every `TrustedPath` (and so every
//! gateway proxy and the CLI) asks the kernel directory's durable `RevocationRegistry`
//! (`kernel/revocations.jsonl`); a registry that does not replay starts no trusted path; the
//! always-"not revoked, epoch 0" `NoRevocationStore` is gone from the shipped code. On the
//! base (ws/revocation 6681545) the default source was `NoRevocationStore`, so this fails.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::{Path, PathBuf};
use std::sync::Arc;

use dos_gateway::trusted::{TrustedPath, kernel_dir};
use dos_gateway::{GatePath, GatewaySettings, PolicyEngine, build_proxy_with, open_audit};
use dos_store::SqliteSpentStore;
use dos_ui::home::Home;

const SECRET: [u8; 32] = [7u8; 32];

fn tmpdir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("dos-tprq-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn engine() -> Arc<PolicyEngine> {
    Arc::new(PolicyEngine::from_policy_text(
        "profile = \"open\"\n",
        "p",
        "test",
    ))
}

fn open(root: &Path) -> Result<TrustedPath, String> {
    let audit = root.join("audit.jsonl");
    let sink = open_audit(&audit, &SECRET, Some(&root.join("audit.lock"))).unwrap();
    TrustedPath::open(&kernel_dir(&audit), sink, "test", engine())
}

fn open_with_store(root: &Path) -> Result<TrustedPath, String> {
    let audit = root.join("audit.jsonl");
    let sink = open_audit(&audit, &SECRET, Some(&root.join("audit.lock"))).unwrap();
    let kdir = kernel_dir(&audit);
    let spent = SqliteSpentStore::open(&kdir.join("other.sqlite")).unwrap();
    TrustedPath::open_with_spent_store(&kdir, Box::new(spent), sink, "test", engine())
}

fn registry(root: &Path) -> PathBuf {
    kernel_dir(&root.join("audit.jsonl")).join("revocations.jsonl")
}

#[test]
fn trusted_path_opens_the_durable_revocation_registry_by_default() {
    let root = tmpdir("default");
    drop(open(&root).unwrap());
    assert!(
        registry(&root).is_file(),
        "no revocation registry was opened"
    );
    let root2 = tmpdir("default-store");
    drop(open_with_store(&root2).unwrap());
    assert!(
        registry(&root2).is_file(),
        "no revocation registry was opened"
    );
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&root2);
}

#[test]
fn a_revocation_registry_that_does_not_replay_starts_no_trusted_path() {
    let root = tmpdir("corrupt");
    drop(open(&root).unwrap()); // kernel dir, key and spent store exist
    std::fs::write(registry(&root), b"not a revocation record").unwrap();
    let e = open(&root).err().expect("a corrupt registry must refuse");
    assert!(e.contains("revocation registry"), "{e}");
    let e = open_with_store(&root)
        .err()
        .expect("a corrupt registry must refuse");
    assert!(e.contains("revocation registry"), "{e}");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_gateway_with_a_corrupt_revocation_registry_does_not_start() {
    let root = tmpdir("gw");
    let home = Home(root.join("home"));
    std::fs::create_dir_all(&home.0).unwrap();
    let settings = || GatewaySettings::from_home(&home, "t", "fake").unwrap();
    drop(build_proxy_with(settings(), GatePath::Trusted).unwrap());
    let reg = home.0.join("kernel").join("revocations.jsonl");
    assert!(reg.is_file());
    std::fs::write(&reg, b"{\"torn\":").unwrap();
    assert!(build_proxy_with(settings(), GatePath::Trusted).is_err());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn no_revocation_store_stub_ships() {
    let src = include_str!("../src/trusted.rs");
    assert!(!src.contains("NoRevocationStore"), "the stub is back");
    assert!(
        !src.contains("impl RevocationSource for"),
        "a local stub source"
    );
}
