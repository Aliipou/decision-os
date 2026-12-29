# Status: fail-closed-lossy

Branch `fix/fail-closed-lossy`.

- `dos-llm` refuses an SSE line that is not UTF-8 (`malformed_stream`) instead of rewriting it
  to U+FFFD (commit 525692d). The oracle relays such a stream; vector
  `conformance/vectors/llm/chat-stream-invalid-utf8-refused.json` records both answers
  (ESCALATION E-SSE).
- `dos-audit verify` and the `dos-ui` audit status pass the host clock, not 0. Their key
  stores have no expiry field, so nothing reads it yet.

## Evidence (Windows, 1.96.0 GNU toolchain, 2026-12-14)

```
cargo test --locked -p dos-llm -p dos-audit -p dos-ui -p dos-pep --no-fail-fast: exit 0
  dos-llm unit 5 (parse_refuses_invalid_utf8_instead_of_replacement among them), vectors 3
  dos-audit adversarial 10, audit 21, interop 4, killnine 3, randombytes 2, redteam 11,
    redteam2 31 (4 ignored), vectors 1
  dos-ui unit 4, server 21; dos-pep 39
dos-conformance --adapter dos-core-adapter.exe --area llm --require llm
  summary: 27 cases (ok 27, FAIL 0)  result: PASS
python -B -I conformance/gen/llm_from_oracle.py: 26 existing llm vectors byte-identical, 1 added
cargo clippy -p dos-llm -p dos-audit -p dos-ui --all-targets -- -D warnings: clean; cargo fmt --check: clean
```

Not done: no red-team or verifier round. The oracle adapter does not answer `llm`, so CI does
not check `oracle_expected` for the new vector.
