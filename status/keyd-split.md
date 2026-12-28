# Status: keyd-split

Branch `task/keyd-split` (base `rust/integrate` at ad3bda0). Design: `design/keyd-split.md`.
Plan rows: `design/trusted-path.md` PRs 14-17 (mode B), owner direction 2026-12-25.

## What exists

- `crates/dos-keyd-proto`: wire format v1 (section 3 of the design), proptests, Kani harnesses.
- `crates/dos-keyd`: trusted binary. Minter + PEP + sqlite spent store + signed audit + policy;
  launches the one upstream MCP server itself; refuses irreversible tools (dos-cell lock not
  wired yet, fails closed).
- `crates/dos-relay`: untrusted binary, MCP on stdio, keyd frames on the socket, no key crates.
- `scripts/check-keyd-split.sh` (cargo tree gate), `scripts/tcb-count.py` (TCB lines),
  CI steps in `rust-strict.yml` and `formal.yml`.
- `deploy/keyd/` (UNTESTED), ESCALATION E-KEYD-1..3, KNOWN_GAPS KS-1..4.

## Evidence (local, Windows, before the no-local-build rule of 2026-12-29)

- `cargo +1.96.0-x86_64-pc-windows-gnu test -p dos-keyd-proto --offline`: exit 0,
  10 passed, 0 failed (codec.rs: round_trip, random_bytes_never_panic_and_accepted_means_canonical,
  random_bodies_after_a_valid_header, every_edit_is_refused_or_canonical, response_round_trip,
  non_canonical_arguments_are_refused, header_refusals, field_bounds, refusal_sanitises,
  reader_refuses_oversize_before_reading_the_body).
- `KEYD_SPLIT_OFFLINE=1 bash scripts/check-keyd-split.sh`: exit 0. Mutant (dos-kernel added to
  dos-relay's dependencies): exit 1, "dos-relay links key-holding crates: dos-kernel".
- `KEYD_SPLIT_OFFLINE=1 python scripts/tcb-count.py dos-cli dos-keyd dos-relay`: before
  17,240 code lines (13 crates), after 7,101 (8 crates).
- `bash scripts/check-rust-policy.sh`: ok.

## Not run locally (disk full; CI only)

- `dos-keyd` and `dos-relay` tests (compromised_gateway.rs, no_key.rs): the first local
  compile found one error (missing `Read` import, fixed); the rerun was stopped by the
  no-local-build rule. Results come from the PR's rust-strict run.
- Kani harnesses of dos-keyd-proto: formal.yml job.
- Linux `/proc` memory scan of the relay: runs only on the ubuntu CI leg.
