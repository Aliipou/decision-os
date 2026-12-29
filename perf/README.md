# perf: measured baseline harness (branch ci/perf-baseline)

Measures; changes no production code. Runs only in GitHub Actions (`.github/workflows/perf-baseline.yml`).

- `stats.rs`: timing helpers (`Instant`, `black_box`, nearest-rank percentiles), included by the
  `perf_*` tests via `#[path]`. Output: `PERF {json}` lines, appended to `$PERF_OUT`.
- `crates/*/tests/perf_micro.rs`: kernel micro benchmarks (canonical encoding and Ed25519 in
  dos-core, policy evaluate in dos-decision, chain verify in dos-authority, PEP execute with
  in-memory stores in dos-pep, FileSink append on disk and tmpfs in dos-audit).
- `crates/dos-cli/tests/perf_e2e.rs`: end-to-end `tools/call` through `decision-os mcp-proxy`
  (legacy and trusted paths, allowed and denied) in front of `dos-exec-fake-mcp`, closed loop,
  the stub alone as reference, cold start and gateway peak RSS (Linux `/proc`).
- `choices/`: standalone workspace (own lockfile, generated in CI) with head-to-head candidate benches: JCS vs deterministic CBOR (ciborium, minicbor), SHA-256 vs BLAKE3, Ed25519 single vs batch, spend-once stores (dos-store current, SQLite WAL per-op vs group commit, redb, append log), IPC pipe JSON lines vs unix fixed frame, system vs mimalloc; counting allocator gives allocs and bytes per op.
- `summarize.rs`: standalone Rust (no deps, built with plain `rustc`), Markdown tables from one or more run directories, with p50 spread across runs.

All perf tests are `#[ignore]`: the normal test suites do not run them.
