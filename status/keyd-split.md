# Status: keyd-split

Branch `task/keyd-split` (base `rust/integrate` at ad3bda0). Design: `design/keyd-split.md`.
Plan rows: `design/trusted-path.md` PRs 14-17 (mode B), owner direction 2026-12-25.

## What exists (after decision D-05, commit ad41bfa)

- `crates/dos-keyd-proto`: wire format v1 with LIST_TOOLS, TOOL_CALL, EXECUTE, SPEND
  (section 3 of the design); permit format (`permit.rs`); shared transport (`net.rs`);
  proptests; Kani harnesses.
- `crates/dos-keyd`: decides, signs, spends. Minter + sqlite spent store + signed audit +
  policy (no `std::env`, D-06) + owner-pinned tool manifest. Runs no effect, links no PEP.
  Refuses irreversible tools (dos-cell lock not wired yet, fails closed).
- `crates/dos-executor`: runs one-shot permits through `dos_pep::Pep` under keyd's pinned
  public key, spends at keyd, own signed audit, upstream with `env_clear` plus `--pass-env`
  (D-06). Links no minter.
- `crates/dos-relay`: untrusted, MCP on stdio; TOOL_CALL to keyd, permit to the executor.
- `scripts/check-keyd-split.sh` (relay links no key crate and no executor; executor links no
  minter; positive controls), `scripts/tcb-count.py`, CI steps in `rust-strict.yml` and
  `formal.yml`.
- `deploy/keyd/` (two units, UNTESTED), ESCALATION E-KEYD-1..3, KNOWN_GAPS KS-1..6.

## Evidence in CI (no local builds since 2026-12-29)

- Run 52449977917 (rust-strict, ad41bfa): `test (ubuntu-latest)` job 162253427306 SUCCESS,
  `test (windows-latest)` job 162253427546 SUCCESS (workspace tests, including
  dos-keyd-proto codec, dos-keyd compromised_gateway, dos-executor executor, dos-relay no_key
  with the Linux `/proc` scan on ubuntu); cargo-deny, cargo-audit, MSRV, cargo doc, source
  policy (with check-keyd-split.sh and tcb-count.py), both fuzz smokes SUCCESS.
  `test (macos-latest)` CANCELLED before it started (no runner within the timeout; no steps ran).
- Run 52449977997 (protected, ad41bfa): full-gate FAILED on `cargo fmt` (dos-relay
  lib.rs and no_key.rs), fixed by `cargo fmt` in 5f915ef. Correction: an earlier version of
  this file blamed `dos-lincheck lin_procs`; that log came from a scratch file shared with
  another session (PR #38). `dos-lincheck` is not in this branch's tree.
- Run 52449977896 (formal, ad41bfa): lean SUCCESS; kani CANCELLED (no runner). The Kani
  harnesses of dos-keyd-proto are therefore still NOT RUN.
- Previous design (pre-D-05) run 52416037943: ubuntu SUCCESS; windows failed on a reset
  connection, fixed by the drain in `net.rs` (now green on windows above).

## D-44 and red-team fixes (head bdf2c51, then the Kani-bounds commit)

- D-44 (5f915ef): SO_PEERCRED peer rules, `--reversible` allow-list. Linux tests
  `peer_uid.rs` (wrong-uid relay gets no permit; wrong-uid executor cannot spend) pass on
  ubuntu (run 52637433559, job 162890553457).
- HUNT-KEYD-1 (S0, permit without audit), HUNT-KEYD-2 (S1, destructive+readOnly skipped the
  irreversible check): tests in 57d0996 (`tests/hunt_keyd.rs`), fixes in bdf2c51. Red: run
  52640473076 on 5a1c4e9 (= bdf2c51 with keyd's lib.rs reverted to before the fix): both tests
  FAILED on ubuntu (162900738014) and windows (162900737872). Green on bdf2c51: ubuntu
  162902355202, windows 162902414854.
- HUNT-INT-1 (S1, executor PepSink refused `decision_kid` after #44): red on 57d0996 (run
  52637269111, `a_permit_runs_once_and_only_as_signed` audit_unavailable, ubuntu and windows);
  green on bdf2c51. Protected full-gate on bdf2c51: SUCCESS (job 162891605269).
- macOS: cancelled on every run (no runner assigned; no steps ran). NOT RUN.
- Kani: dos-core and dos-authority harnesses verified; `dos-keyd-proto`
  `response_decoder_total_and_canonical` hit the 60-minute job limit (job 162890553566), so
  the keyd harnesses are NOT PROVED. Bounds lowered to 36/24 bytes in the next commit; result
  pending.

## Earlier local evidence (Windows, before the no-local-build rule of 2026-12-29)

- `cargo +1.96.0-x86_64-pc-windows-gnu test -p dos-keyd-proto --offline`: exit 0,
  10 passed, 0 failed (codec.rs: round_trip, random_bytes_never_panic_and_accepted_means_canonical,
  random_bodies_after_a_valid_header, every_edit_is_refused_or_canonical, response_round_trip,
  non_canonical_arguments_are_refused, header_refusals, field_bounds, refusal_sanitises,
  reader_refuses_oversize_before_reading_the_body).
- `KEYD_SPLIT_OFFLINE=1 bash scripts/check-keyd-split.sh`: exit 0. Mutant (dos-kernel added to
  dos-relay's dependencies): exit 1, "dos-relay links key-holding crates: dos-kernel".
- `KEYD_SPLIT_OFFLINE=1 python scripts/tcb-count.py dos-cli dos-keyd dos-executor dos-relay`
  (cargo metadata only, no build) at ad41bfa: dos-cli 17,240 code lines (13 crates); dos-keyd
  6,620 (7); dos-executor 3,830 (5); dos-relay 2,028 (3). Pre-D-05 dos-keyd was 7,101 (8).
- `KEYD_SPLIT_OFFLINE=1 bash scripts/check-keyd-split.sh` at ad41bfa (cargo tree only): exit 0,
  "ok: dos-relay links no key-holding crate; dos-executor links no minter".
- `bash scripts/check-rust-policy.sh`: ok.

## Not run (CI only)

- Kani harnesses (formal.yml kani job cancelled; to rerun).
- macOS test leg (cancelled; to rerun).
- Deployment units on a real Linux host.
