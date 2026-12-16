//! E10 (design/e10-audit.md): `audit migrate`, `--python-compat` needs a trust root, and
//! production mode refuses to start with only the file anchor.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use sha2::{Digest, Sha256};

const BIN: &str = env!("CARGO_BIN_EXE_decision-os");
const ENV: [&str; 5] = [
    "DOS_AUDIT_MODE",
    "DOS_AUDIT_ANCHOR_URL",
    "DOS_AUDIT_LOG_ID",
    "DOS_AUDIT_ANCHOR_TOKEN",
    "DOS_AUDIT_ANCHOR_ALLOW_REMOTE_HTTP",
];

fn tmpdir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("dos-cli-e10-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn run(args: &[&str], env: &[(&str, &str)]) -> Output {
    let mut c = Command::new(BIN);
    for k in ENV {
        c.env_remove(k);
    }
    for (k, v) in env {
        c.env(k, v);
    }
    c.args(args).output().unwrap()
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn keygen(d: &Path) -> (PathBuf, String) {
    let key = d.join("key.hex");
    let o = run(&["keygen", key.to_str().unwrap()], &[]);
    assert!(o.status.success(), "{}", text(&o));
    let out = String::from_utf8(o.stdout).unwrap();
    let pk = out.trim().strip_prefix("public key: ").unwrap().to_owned();
    (key, pk)
}

/// One oracle line: `json.dumps(entry)` and the oracle's `_hash` (sorted, compact, ASCII).
fn oracle_line(seq: u64, prev: &str, tool: &str) -> (String, String) {
    let body = format!(
        r#""actor":"agent","executed":true,"payload_digest":null,"prev_hash":"{prev}","reason":"rule","seq":{seq},"tool":"{tool}","ts":"2026-01-01T00:00:00+00:00","verdict":"ALLOW""#
    );
    let h = hex(&Sha256::digest(format!("{{{body}}}").as_bytes()));
    (
        format!(
            r#"{{"seq": {seq}, "ts": "2026-01-01T00:00:00+00:00", "actor": "agent", "tool": "{tool}", "verdict": "ALLOW", "reason": "rule", "executed": true, "payload_digest": null, "prev_hash": "{prev}", "entry_hash": "{h}"}}"#
        ),
        h,
    )
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn oracle_log(p: &Path, n: u64) {
    let mut prev = "0".repeat(64);
    let mut out = String::new();
    for i in 0..n {
        let (l, h) = oracle_line(i, &prev, &format!("t{i}"));
        out.push_str(&l);
        out.push('\n');
        prev = h;
    }
    std::fs::write(p, out).unwrap();
}

#[test]
fn compat_verification_without_a_trust_root_is_refused() {
    let d = tmpdir("compat");
    let (_key, pk) = keygen(&d);
    let log = d.join("oracle.jsonl");
    oracle_log(&log, 3);
    let o = run(
        &[
            "audit",
            "verify",
            log.to_str().unwrap(),
            "--key",
            &pk,
            "--python-compat",
        ],
        &[],
    );
    assert_ne!(o.status.code(), Some(0), "{}", text(&o));
    assert!(text(&o).contains("--import-manifest"), "{}", text(&o));
}

#[test]
fn migrate_turns_an_oracle_log_into_a_strict_signed_anchored_log() {
    let d = tmpdir("migrate");
    let (key, pk) = keygen(&d);
    let src = d.join("oracle.jsonl");
    oracle_log(&src, 4);
    let out = d.join("rust.jsonl");
    let o = run(
        &[
            "audit",
            "migrate",
            src.to_str().unwrap(),
            "--key-file",
            key.to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
        ],
        &[],
    );
    assert!(o.status.success(), "{}", text(&o));
    // The new log verifies strictly with its anchor: compat is no longer needed.
    let v = run(
        &["audit", "verify", out.to_str().unwrap(), "--key", &pk],
        &[],
    );
    assert!(v.status.success(), "{}", text(&v));
    assert!(text(&v).contains("ok entries=5"), "{}", text(&v));
    // Every oracle entry's content is carried over.
    let lines = std::fs::read_to_string(&out).unwrap();
    for i in 0..4 {
        assert!(lines.contains(&format!(r#""tool":"t{i}""#)));
    }
    // The signed import manifest is a trust root for the old log in compat mode.
    let mut m = out.clone().into_os_string();
    m.push(".import.json");
    let m = PathBuf::from(m);
    let c = run(
        &[
            "audit",
            "verify",
            src.to_str().unwrap(),
            "--key",
            &pk,
            "--python-compat",
            "--import-manifest",
            m.to_str().unwrap(),
        ],
        &[],
    );
    assert!(c.status.success(), "{}", text(&c));
    // Truncating the old log is then caught.
    let b = std::fs::read_to_string(&src).unwrap();
    let keep: String = b.split_inclusive('\n').take(3).collect();
    std::fs::write(&src, keep).unwrap();
    let c = run(
        &[
            "audit",
            "verify",
            src.to_str().unwrap(),
            "--key",
            &pk,
            "--python-compat",
            "--import-manifest",
            m.to_str().unwrap(),
        ],
        &[],
    );
    assert_ne!(c.status.code(), Some(0), "{}", text(&c));
    // A manifest under an untrusted key is refused.
    let (_k2, pk2) = {
        let d2 = tmpdir("migrate-k2");
        keygen(&d2)
    };
    let c = run(
        &[
            "audit",
            "verify",
            src.to_str().unwrap(),
            "--key",
            &pk2,
            "--python-compat",
            "--import-manifest",
            m.to_str().unwrap(),
        ],
        &[],
    );
    assert_ne!(c.status.code(), Some(0), "{}", text(&c));
}

#[test]
fn migrate_refuses_a_broken_oracle_log_and_an_existing_output() {
    let d = tmpdir("migrate-bad");
    let (key, _pk) = keygen(&d);
    let src = d.join("oracle.jsonl");
    oracle_log(&src, 3);
    let good = std::fs::read_to_string(&src).unwrap();
    std::fs::write(&src, good.replace("\"t1\"", "\"rm\"")).unwrap();
    let out = d.join("rust.jsonl");
    let args = [
        "audit",
        "migrate",
        src.to_str().unwrap(),
        "--key-file",
        key.to_str().unwrap(),
        "--out",
        out.to_str().unwrap(),
    ];
    let o = run(&args, &[]);
    assert_ne!(o.status.code(), Some(0), "{}", text(&o));
    assert!(
        std::fs::metadata(&out)
            .map(|m| m.len() == 0)
            .unwrap_or(true),
        "partial output written"
    );
    std::fs::write(&src, &good).unwrap();
    std::fs::write(&out, "existing\n").unwrap();
    let o = run(&args, &[]);
    assert_ne!(o.status.code(), Some(0), "{}", text(&o));
    assert_eq!(std::fs::read_to_string(&out).unwrap(), "existing\n");
}

#[test]
fn production_mode_refuses_to_start_the_proxy_with_only_the_file_anchor() {
    let d = tmpdir("prod");
    let (key, _pk) = keygen(&d);
    let audit = d.join("audit.jsonl");
    let o = run(
        &[
            "proxy",
            "--key-file",
            key.to_str().unwrap(),
            "--audit",
            audit.to_str().unwrap(),
            "--",
            "never-started-server",
        ],
        &[("DOS_AUDIT_MODE", "production")],
    );
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(text(&o).contains("production"), "{}", text(&o));
    let o = run(
        &[
            "mcp-proxy",
            "--home",
            d.join("home").to_str().unwrap(),
            "--client",
            "c",
            "--server",
            "s",
            "--",
            "never-started-server",
        ],
        &[("DOS_AUDIT_MODE", "production")],
    );
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
}
