# Status: E13 (dos-pep audit pair, fingerprint area, bounded clock step)

Branch `task/e13-pep`, base `rust/integrate` (7c82417). Design: `design/e13-pep.md`.
Owner decisions of 2026-12-02 (ESCALATION.md E13.1 to E13.3). This task continued an
interrupted work in progress; its backup is in `C:\Users\admin\dos-wip-backup-2026-12-04`.

## What changed

- E13.1 (two audit entries per executed call): the behaviour already existed (intent, outcome,
  `unknown_outcomes`). Wording updated to say exactly that in `design/pep.md`,
  `spec/MODEL.md`, `spec/INVARIANT_MAP.md` (U-AUDIT). `RUST_REWRITE.md` is protected and still
  says "one audit entry per execute"; only the owner can change it.
- E13.2 (fingerprint only in `dos-core`): already landed on `rust/integrate` in 884fc3f, so
  only the missing parts were added:
  - `conformance/vectors/fingerprint/` (64 new vector files) and
    `conformance/gen/fingerprint_from_oracle.py` (oracle answer plus an independent spec
    model; 34 vectors record a documented oracle divergence in `oracle_expected`).
  - Rust adapter area `crates/dos-core-adapter/src/areas/fingerprint.rs` (+2 unit tests).
  - Oracle adapter area `fingerprint` in `conformance/adapters/oracle-decision-os-min/adapter.py`
    (kernel imported lazily so selftest and meet do not need `cryptography`); both manifests
    list `fingerprint` as required.
  - `crates/dos-core/tests/fingerprint_vectors.rs` replays the vectors through
    `dos_core::fingerprint::view` (minimum count 64, so it cannot pass empty).
  - CI: `conformance.yml` runs the generator with `--check` before the runner tests.
- E13.3 (bounded clock step): `crates/dos-pep/src/clock.rs`. dos-pep reads no clock (lead review
  2026-12-04, U-CORE and ground rule 3): `Pep::new(keys, revocations, spent, audit, &dyn
  MonotonicClock)` takes the monotonic source from the caller (the gateway or kernel wraps
  `Instant`; none exists in the tree yet, no caller of `Pep::new` outside the tests), and
  `Pep::with_max_skew` sets the skew (default `DEFAULT_MAX_SKEW_MS` = 5 minutes). dos-pep only
  compares numbers. A `now` above `last accepted now + monotonic elapsed + skew` is refused
  `clock_jump` (Denied) before any other check, audited as one `refused` entry, and does not
  move the anchor or the high-water mark. A `now` behind the mark is accepted for the clock
  check and clamped to the mark. `StdMonotonic` and the `Instant` use were removed.
- New test `crates/dos-pep/tests/pure.rs`: no `Instant`, `SystemTime`, `std::time`, `::now(`,
  `chrono` in `crates/dos-pep/src` and no time crate in its Cargo.toml.
  `scripts/check-rust-policy.sh` (core-purity rule) already bans `Instant::now` and `SystemTime`
  there; I could not run it (Bash is unavailable here), CI does.

## Evidence

Python note: the task brief said Python does not run here; it does (3.13 with `cryptography`),
so the vectors were generated and checked against the real oracle, not hand-derived.

```
> python -I -B conformance\gen\fingerprint_from_oracle.py --check --random 2000
fingerprint vectors: 64 match the oracle-derived values (34 documented divergences)
random differential: 2000 actions, oracle and spec model agree
```

Oracle adapter (`python -I -B conformance\adapters\oracle-decision-os-min\adapter.py`) fed all
64 requests, each answer compared with `oracle_expected` or else `expected`:

```
oracle adapter: ok=64 fail=0 of 64
```

Rust tests (`cargo +1.96.0-x86_64-pc-windows-gnu test -j 2 -p dos-pep -p dos-core-adapter`):

```
dos-core-adapter unit tests:  test result: ok. 10 passed
dos-pep attacks:              test result: ok. 10 passed
dos-pep clock:                test result: ok. 17 passed
dos-pep crash:                test result: ok. 5 passed
dos-pep props:                test result: ok. 6 passed
dos-pep redteam_pep:          test result: ok. 12 passed
dos-pep refusals:             test result: ok. 6 passed
dos-conformance --lib:        test result: ok. 11 passed
dos-core lib:                 test result: ok. 41 passed
dos-core fingerprint_vectors: test result: ok. 1 passed
dos-core meet_vectors:        test result: ok. 1 passed
dos-core redteam_sign:        test result: ok. 18 passed
```

Clock cases required by the owner, each its own test in `crates/dos-pep/tests/clock.rs`:
`exact_boundary_is_accepted_and_moves_the_mark`,
`one_ms_over_the_boundary_is_refused_audited_and_leaves_the_mark`,
`huge_jump_is_refused_and_leaves_the_mark` (and the year-2099 test),
`backwards_step_is_accepted_clamped_and_does_not_move_the_anchor`,
`repeated_jump_attempts_are_each_refused_and_never_walk_the_mark`, plus a property test
(`clock_jump_iff_beyond_bound_and_mark_unchanged`).

Gates (cargo +1.96.0-x86_64-pc-windows-gnu, -j 2):

```n> cargo fmt --all -- --check                                   exit 0
> cargo clippy --workspace --all-targets --no-deps -- -D warnings
    Finished `dev` profile ... in 2m 51s                        exit 0
```n
Real runner over all vectors
(`D:\dos-target-shared\debug\dos-conformance.exe --adapter D:\dos-target-shared\debug\dos-core-adapter.exe --vectors conformance\vectors`):

```
ok          fingerprint/pep-test-action        (64 fingerprint cases, all ok)
summary: 859 cases (ok 852, FAIL 0, unsupported 1, MISSING 0, MALFORMED 0, TIMEOUT 0, superseded 6), extra lines 0
adapter: exit 0
result: PASS
```

The one `unsupported` is `install/json-symlinked-file` (Windows, pre-existing).

## Not done / caveats

- Tests-first: the clock tests and `clock.rs` were written by the interrupted run; I could not
  show a red-then-green sequence for them. The five requested cases were added in this run on
  top of the existing 12 clock tests, and passed on first run.
- `dos-core` tests `redteam_sign_diff` and the rest of its integration tests, and the
  `dos-conformance` integration tests (`adapter_failures` and others) were not run to the end
  here: the first hangs for tens of minutes in a debug build on this machine, the second is the
  documented Windows environment failure set (PROJECT.md section 3). No `dos-core` source changed.
- The shared target dir is keyed by workspace-relative path, so concurrent worktrees reuse each
  other's artifacts (stale `dos-authority` errors appeared once and went away after touching the
  sources). Results above come from runs after that was fixed.
- The oracle adapter was exercised directly with Python, not through `conformance/run.sh`
  (a shell script); CI runs that path.
- Trusted core size: `dos-pep` is about 60 lines larger. The 1,500 budget was already exceeded (KNOWN_GAPS SG-15).
- Residual risks (ESCALATION E13 update): first `now` trusted, per-call walk of `max_skew_ms`,
  suspend on hosts where the monotonic clock stops. No real `MonotonicClock` implementation
  exists yet; the first caller (gateway or kernel) must provide one.
- `formal/README.md` not changed: the Lean/Kani models treat time as a caller integer and a
  `max`; the `clock_jump` refusal is not modelled there.

## Update 2026-12-05: clock moved out of dos-pep

Built in `D:\dos-target-shared\e13` (own target dir), `-j 2`:

```n> cargo fmt --all -- --check                 fmt exit=0
> cargo clippy --workspace --all-targets --no-deps -- -D warnings
    Finished `dev` profile ... in 3m 43s   clippy exit=0
> cargo test -p dos-pep                        pep tests exit=0
  attacks 10 passed, clock 17 passed, crash 5 passed, props 6 passed, pure 2 passed,
  redteam_pep 12 passed, refusals 6 passed
```n
Red proof for `pure.rs`: with `std::time::Instant::now()` temporarily added to `clock.rs`:
`test dos_pep_source_contains_no_clock_read ... FAILED` / `clock.rs:84: pub(crate) fn leak() ...`;
the line was removed again. dos-core, dos-core-adapter and the real runner were not re-run: nothing
they use changed since the PASS above (`Pep::new` has no caller outside dos-pep tests).
