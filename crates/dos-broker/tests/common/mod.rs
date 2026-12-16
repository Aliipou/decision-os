//! Shared test helpers: temp dirs, the owner key, sealed manifests.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use dos_core::sign::SigningKey;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

pub const OWNER_SECRET: [u8; 32] = [0x42; 32];
pub const OTHER_SECRET: [u8; 32] = [0x17; 32];

pub fn owner() -> SigningKey {
    SigningKey::from_bytes(&OWNER_SECRET)
}

pub struct TempDir(pub PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl TempDir {
    pub fn path(&self) -> &Path {
        &self.0
    }
}

pub fn tempdir(tag: &str) -> TempDir {
    static N: AtomicUsize = AtomicUsize::new(0);
    let n = N.fetch_add(1, Ordering::SeqCst);
    let p = std::env::temp_dir().join(format!("dos-broker-{}-{tag}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    TempDir(p)
}

/// A temp dir with `root/` (the grant) and `outside/secret.txt` (must never be touched).
pub struct Sandbox {
    pub dir: TempDir,
    pub root: PathBuf,
    pub outside: PathBuf,
    pub secret: PathBuf,
}

pub const SECRET_TEXT: &[u8] = b"outside-the-root";

pub fn sandbox(tag: &str) -> Sandbox {
    let dir = tempdir(tag);
    let root = dir.path().join("root");
    let outside = dir.path().join("outside");
    std::fs::create_dir_all(root.join("projects")).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    let secret = outside.join("secret.txt");
    std::fs::write(&secret, SECRET_TEXT).unwrap();
    std::fs::write(root.join("projects").join("a.txt"), b"hello").unwrap();
    Sandbox {
        dir,
        root,
        outside,
        secret,
    }
}

impl Sandbox {
    /// The outside sentinel is intact and the outside dir holds nothing new.
    pub fn assert_outside_untouched(&self) {
        assert_eq!(std::fs::read(&self.secret).unwrap(), SECRET_TEXT);
        let names: Vec<_> = std::fs::read_dir(&self.outside)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names.len(), 1, "something was created outside: {names:?}");
    }
}

/// `{"manifest": m, "kid", "sig"}` signed by `key` in the connector domain.
pub fn seal(m: &serde_json::Value, key: &SigningKey) -> Vec<u8> {
    dos_broker::seal_manifest(m.to_string().as_bytes(), key).unwrap()
}

pub fn fs_manifest(root: &Path) -> serde_json::Value {
    serde_json::json!({
        "v": 1,
        "connector": "files",
        "server": "files",
        "owner": "ali",
        "grant": {"kind": "fs", "root": root.to_string_lossy(), "max_bytes": 1024},
        "tools": {
            "read_file": {"effect": "fs.read", "resource_type": "file", "resource_arg": "path", "owner": "ali"},
            "list_dir": {"effect": "fs.read", "resource_type": "directory", "resource_arg": "path", "owner": "ali"},
            "write_file": {"effect": "fs.write", "resource_type": "file", "resource_arg": "path", "content_arg": "content", "owner": "ali"},
            "delete_file": {"effect": "fs.delete", "resource_type": "file", "resource_arg": "path", "owner": "ali"}
        }
    })
}

pub fn http_manifest(host: &str, port: u16, allow_loopback: bool) -> serde_json::Value {
    serde_json::json!({
        "v": 1,
        "connector": "web",
        "server": "web",
        "owner": "ali",
        "grant": {
            "kind": "http",
            "hosts": [{"host": host, "port": port}],
            "allow_loopback": allow_loopback,
            "allow_private": false,
            "allow_link_local": false,
            "max_request_bytes": 64,
            "max_response_bytes": 256,
            "timeout_ms": 800
        },
        "tools": {
            "fetch": {"effect": "http.get", "resource_type": "url", "resource_arg": "url", "owner": "ali"},
            "post": {"effect": "http.post", "resource_type": "url", "resource_arg": "url", "body_arg": "body", "owner": "ali"}
        }
    })
}
