# Adapter areas: policy, llm, install

Added `policy` (dos-decision), `llm` (dos-llm) and `install` (dos-install) to `dos-core-adapter`
(`crates/dos-core-adapter/src/areas/{policy,llm,install,conv}.rs`), panic-free (malformed input is
`invalid_input`). Logic lives in the adapter, not in the owning crates, so those crates are unchanged.
Conversion between `dos_conformance::json::Json` and `serde_json::Value` goes through text.
Install runs every case in a fresh `tempfile` dir through an explicit `Env` (no real HOME is read).
`manifest.json`: policy, llm, install moved from `unsupported_ok` to `required`; `unsupported_ok` is empty.
Rust is checked against `expected`. fix/install is not used.

## Real runner (--adapter; Windows host)

Command: `./target/debug/dos-conformance.exe --adapter ./target/debug/dos-core-adapter.exe --vectors conformance/vectors`

```
policy: ok 331 FAIL 0 unsupported 0
llm: ok 26 FAIL 0 unsupported 0
install: ok 101 FAIL 0 unsupported 1
selftest: ok 15 FAIL 0 unsupported 0
audit: ok 16 FAIL 0 unsupported 0
jcs: ok 106 FAIL 0 unsupported 0
meet: ok 108 FAIL 0 unsupported 0
sign: ok 84 FAIL 0 unsupported 0
summary: 788 cases (ok 787, FAIL 0, unsupported 1, MISSING 0, MALFORMED 0, TIMEOUT 0), extra lines 0
```

NOT done: `install/json-symlinked-file` answers `unsupported` on this host. Windows without Developer
Mode or admin cannot create symlinks (error 1314), the same reason the crate's own vectors test skips it.
On Linux/macOS/CI it runs and compares. As this one is outside `unsupported_ok`, a `--require install`
run on this host fails on that one case.

## Other checks

- `cargo fmt --all`: clean.
- `cargo clippy --offline --workspace --all-targets --no-deps -- -D warnings -A clippy::chunks_exact_to_as_chunks`: no errors (only the pre-existing `repository` manifest warning).
- `cargo test --offline` for dos-core-adapter, dos-llm, dos-decision, dos-install: all `test result: ok` (disk was ~1 GB free, so run per crate).
