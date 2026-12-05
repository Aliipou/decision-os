# E13 red team (PR #11, task/e13-pep)

Target commit: `18ee313` (E13: bounded clock step, fingerprint area, U-AUDIT wording).
This is the version with the monotonic clock still inside dos-pep (`StdMonotonic`,
`Pep::with_clock`); the "caller passes the monotonic reading" rework was not on the
branch when this pass started.

## First pass: hypotheses (written after the diff, before design/e13-pep.md and status/e13-pep.md)

Surface: `Request::now_unix_ms` (caller-supplied wall time, untrusted direction: whoever
sets the host clock or builds the request), the monotonic source (`StdMonotonic` or a
host-supplied `MonotonicClock`), `max_skew_ms` from `with_clock`, the action bytes
(fingerprint), the audit sink, the conformance adapters' JSON input.

| # | Hypothesis | Impact if true |
|---|---|---|
| H1 | Slow creep: each accepted call re-anchors at the accepted `now`, so N calls each at `anchor + max_skew` with no monotonic time between them move the high-water mark N x skew ahead. The bound is per call, not cumulative. | Clock pushed arbitrarily far ahead: every live token looks expired (DoS), U-EXPIRY bound meaningless |
| H2 | No recovery: a refused jump never moves the anchor, and wall and monotonic then advance together, so after one legitimate forward step larger than the skew (laptop suspend with a monotonic clock that stops in sleep, NTP correction, VM resume) every later call is `clock_jump` forever, until restart. | Permanent lockout of the PEP after a laptop sleep |
| H3 | The first call is unbounded: it sets the anchor to any in-range `now` (up to 2^53-1 ms), after which every honest call is clamped up to it. | One bad first request expires every token for the process lifetime |
| H4 | Exactly at the skew is accepted, one ms over is refused (boundary). | Off-by-one |
| H5 | Backwards then forwards: a `now` behind the mark is clamped but the monotonic anchor is not refreshed, so a later forward step is measured from the old anchor (extra headroom or a false jump). | False refusal or extra headroom |
| H6 | Overflow near i64 limits / MAX_SAFE limits, huge skew (`i64::MAX`), negative skew, monotonic at `u64::MAX`, monotonic going backwards. | Panic or wraparound accepting a jump |
| H7 | `with_clock` after an `execute` resets the mark; a clock moved backwards then revives an expired token. Restart also resets the mark (not persisted). | Expired token accepted |
| H8 | A `clock_jump` refusal is not audited, or audited with a clamped time. | Refusal without audit (S0 class) |
| H9 | Crash between intent and outcome: `unknown_outcomes` cannot see it because intent entries written by the PEP have no `entry_hash` field. | Unknown outcomes silently lost |
| H10 | Duplicate outcome / outcome without intent / spend-failure path writes intent but outcome says executed. | Audit lies |
| H11 | A field of the action that changes the effect is not covered by the fingerprint. | Decision re-bound to a different action (S0) |
| H12 | Fingerprint: NFC/NFD, key order, number forms (1 vs 1.0 vs 1e0, -0), duplicate keys, lone surrogates collide or differ oracle vs Rust. | Collision or oracle/Rust disagreement |
| H13 | Two different actions with the same fingerprint (e.g. capability fallback to tool, nonce fallback to action_ref, labels as set vs list). | Collision |
| H14 | The documented divergences (`oracle_divergence`) hide a security-relevant difference. | Accepted divergence that is really a bug |
| H15 | Adapter: malformed area input (missing fields, wrong types, non-string action, huge input) crashes instead of `invalid_input`. | Crash (S2) |

## Results

Second target: the branch moved to `df2aa70` (E13.3: dos-pep reads no clock; `Pep::new`
takes a caller-supplied `&dyn MonotonicClock`; `with_clock` became `with_max_skew`). The
clock logic in `clock.rs::read` is unchanged between `18ee313` and `df2aa70`, so H1 to H8
apply to both; the tests below are written against and fail on `df2aa70`. Extra attacks on
the new version: a caller source that lies, goes backwards, panics, or is shared.

Repros: `crates/dos-pep/tests/redteam_e13.rs` (each test fails on df2aa70).

### Findings

| Id | Sev | Finding | Test |
|---|---|---|---|
| RT-E13-01 | S2 | Slow creep. The bound is per call (`anchor.now` moves to each accepted `now`), and the clock is read before the decision is parsed or verified, so requests carrying **no decision at all** walk the mark: 12 garbage requests at `+max_skew` each, zero monotonic time between them, put the mark 1 h ahead and a valid 30-minute decision at real time is refused `expired`. 288 requests = one day. The design calls this "bounded, needs real request volume"; it is neither bounded in total nor costly, and it needs no authority. Fix direction: bound against the first anchor (cumulative), and/or commit the anchor only after the signature verifies. | `rt_e13_01_unauthenticated_creep_cannot_walk_the_mark` |
| RT-E13-02 | S2 | The first call is unbounded and also unauthenticated: one request with garbage decision bytes at year 2099 as the first call sets the mark; every real token is then `expired` for the process lifetime (and the cap on later steps keeps it there). | `rt_e13_02_unauthenticated_first_call_cannot_set_the_mark` |
| RT-E13-03 | S2 | Permanent lockout after one legitimate forward step > skew (suspend with a source that stops in sleep, NTP correction, VM resume). A refused jump never moves the anchor and wall/monotonic then advance together, so the gap never closes. The design table says "`clock_jump` until restart or until the wall clock is back within the bound": the second branch never happens. 60 honest calls over the next hour are all refused. No recovery path except restart (which itself resets the mark, see 06). | `rt_e13_03_one_long_suspend_does_not_lock_the_pep_forever` |
| RT-E13-04 | S3 | One bad reading from the caller's monotonic source (glitch to `u64::MAX`, a counter with another origin, e.g. two sources swapped) is kept forever by `mono.max(a.mono)`: elapsed is 0 from then on and the PEP locks out after `max_skew` of real time. Same reading also lets that one call through with an unbounded `now` (bound saturates). | `rt_e13_04_one_bad_monotonic_reading_does_not_lock_the_pep` |
| RT-E13-05 | S3 | The caller's `MonotonicClock::now_ms` runs inside `execute` outside any `catch_unwind`; a panicking source unwinds through the PEP: no refusal, no audit entry ("every call writes an entry; every error is a refusal"). | `rt_e13_05_panicking_monotonic_source_is_a_refusal_with_an_audit_entry` |
| RT-E13-06 | S3 | `with_max_skew` after `execute` resets the high-water mark (doc says "call before the first execute", nothing enforces it); a backwards `now` then executes a token the same PEP already refused as `expired`. Same class: the mark is not persisted, so a restart plus a backwards host clock revives expired, unspent tokens (pre-existing, not E13-specific). | `rt_e13_06_with_max_skew_after_execute_cannot_revive_an_expired_token` |

No S0 or S1.

### Negative results (attacked, held)

| Class | What was tried | Result |
|---|---|---|
| Clock boundary | exactly `last + elapsed + skew` accepted, +1 ms refused (existing tests `exact_boundary...`, `one_ms_over...` cover it; re-read the code: `now > bound`) | held |
| Backwards then forwards | backwards `now` clamped to the mark, anchor not refreshed, then forward: bound measured from the last real advance, no extra headroom | held |
| Overflow | `now` at ±MAX_SAFE, skew `i64::MAX` and negative, mono `u64::MAX` and backwards: saturating adds, `try_from` clamps, no panic (reading of `read`; out-of-range `now` is `bad_time` before touching state) | held (but see 04) |
| Shared monotonic source | two `Pep`s over one source: anchors are per instance, readings are independent; no cross-instance effect | held |
| Monotonic going backwards | elapsed clamped to 0 | held (bound tightens; permanent, see 04) |
| clock_jump audit | refused entry written with the presented `now`; mark unchanged | held |
| Audit completeness | every refusal path goes through `refuse` (one `refused` entry, or `Err(Unavailable)` when the sink is the failure); spend failure writes `outcome` executed=false; effect panic writes `outcome` panicked; intent write failure: no spend, no effect; no path writes two outcomes; crash between intent and outcome is listed by `unknown_outcomes` (existing `crash.rs`) | held. Note: `unknown_outcomes` keys on an `entry_hash` field the PEP never writes into the entry; it relies on the caller merging the receipt hash into each parsed entry. Not a bug in this diff; worth a doc line. |
| Fingerprint coverage | every action field that reaches the effect (`tool` via the signed capability, `payload`) is in the fingerprint; unknown fields never reach the `Permit`; `action_ref` ignored only when `nonce` wins, and the PEP checks the same derived ref | held |
| Fingerprint forms | NFC vs NFD differ (no normalisation, by JCS); key order, nested key order and UTF-16 key order; `1`/`1.0` and `0`/`-0` collide by RFC 8785 (same JSON number, intended); duplicate keys, NaN, 1e400, unsafe ints, depth 129, lone surrogate refused | held |
| Oracle vs Rust | `fingerprint_from_oracle.py --check`: 64 vectors match, 34 divergences, 20000-action random differential agrees; Rust `fingerprint_vectors` passes | held |
| The 34 divergences | each reviewed: in all 34 either Rust refuses where the oracle hashes something loose (non-string fields, duplicate keys, payload non-object, NaN, unsafe ints, depth, capability/tool mismatch) or the bytes differ only by DM-2 encoding (ASCII escaping, Python float repr, `null` vs `""`, UTF-16 key order). None makes Rust accept something the oracle refuses or collide where the oracle does not | intended |
| Oracle-only collisions | the oracle maps `data_labels: {"a":1}` to `["a"]`, `payload: 0`/`[]` to `{}`; Rust refuses both | oracle gap only, Rust holds |
| Adapters, malformed input | oracle adapter: missing `action_json`, non-string `action_json`, non-object input, `op: null`, string input -> `invalid_input`; 100000-deep nesting -> `oracle_exception` (RecursionError caught), stream stays in sync, exit 0. Rust adapter: exact-keys and type checks, unit tests `wrong_shape_is_invalid_input` pass | held |
| Fuzz | not run: no cargo-fuzz on the Windows GNU toolchain here. The parser (`parse_strict`) is unchanged by this diff and has its own fuzz targets | not tried |
