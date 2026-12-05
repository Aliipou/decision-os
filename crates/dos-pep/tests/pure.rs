//! U-CORE / RUST_REWRITE ground rule 3 (E13.3, lead review 2026-12-04): dos-pep never reads
//! a clock. Wall time is `Request::now_unix_ms` and monotonic elapsed time comes from a
//! `MonotonicClock` the caller supplies; dos-pep only compares numbers.
//! `scripts/check-rust-policy.sh` enforces the same rule in CI; this test makes it fail
//! under `cargo test` too, and also covers `std::time` as a whole.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::Path;

/// Source text of every file under `crates/dos-pep/src`, line comments removed.
fn code_lines() -> Vec<(String, usize, String)> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut out = Vec::new();
    let mut files = 0;
    for entry in std::fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|x| x != "rs") {
            continue;
        }
        files += 1;
        let text = std::fs::read_to_string(&path).unwrap();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        for (i, line) in text.lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            out.push((name.clone(), i + 1, code.to_string()));
        }
    }
    assert!(
        files >= 6,
        "found only {files} source files: wrong directory?"
    );
    out
}

#[test]
fn dos_pep_source_contains_no_clock_read() {
    let banned = [
        "Instant",
        "SystemTime",
        "std::time",
        "core::time",
        "UNIX_EPOCH",
        "::now(",
        "chrono",
    ];
    let hits: Vec<String> = code_lines()
        .into_iter()
        .filter(|(_, _, code)| banned.iter().any(|b| code.contains(b)))
        .map(|(f, n, code)| format!("{f}:{n}: {}", code.trim()))
        .collect();
    assert!(
        hits.is_empty(),
        "dos-pep reads a clock:\n{}",
        hits.join("\n")
    );
}

#[test]
fn dos_pep_manifest_has_no_time_dependency() {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
    let text = std::fs::read_to_string(manifest).unwrap();
    for dep in ["chrono", "time =", "web-time", "instant"] {
        assert!(!text.contains(dep), "Cargo.toml mentions {dep}");
    }
}
