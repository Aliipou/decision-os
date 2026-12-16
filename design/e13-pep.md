# Design: E13 decisions for `dos-pep` (audit pair, fingerprint area, bounded clock step)

Owner decision, 2026-12-02 (ESCALATION.md E13). Branch `task/e13-pep`.

## Goal

1. **Audit.** Keep two entries per executing call: `intent` before the spend, `outcome`
   after. A refusal is one `refused` entry. After a crash an intent without an outcome is
   listed by `unknown_outcomes`. U-AUDIT and `spec/MODEL.md` are reworded to say so.
2. **Fingerprint.** One implementation, `dos_core::fingerprint` (commit 884fc3f), no private
   copy anywhere else. New conformance area `fingerprint`, its vectors generated from the
   Python oracle, answered by the Rust adapter and the oracle adapter, and re-derived from
   the oracle in CI.
3. **Clock.** The PEP refuses a `now` more than `max_skew_ms` (default 5 minutes) ahead of
   `last accepted now + monotonic time elapsed since it was accepted`: refusal code
   `clock_jump` (class Denied), audited, high-water mark unchanged. A `now` behind the
   high-water mark is still clamped to it (a backwards clock cannot revive a token).

Out of scope: Kani, fuzz and Lean for dos-pep (`task/pep-formal`), the `executor`
conformance area, `RUST_REWRITE.md` (agent kit: it still says "one audit entry per
execute"; only the owner edits it, on main).

## Fingerprint area

Request `{"op":"fingerprint","action_json":"<text>"}`. The action is passed as text, not as
a JSON value, so the runner's re-serialization cannot change it (`1.0` stays `1.0`, a
duplicate key reaches the implementation). Answer `{"ok":"<64 lowercase hex>"}` or
`{"error":"malformed_action"|"ambiguous_action"}`, the PEP's codes for rows 11 and 12.
Rust: `parse_strict` then `fingerprint::view`. Oracle: `json.loads` then
`kernel.action_fingerprint`; an exception is `{"error":"oracle_exception"}`.

**Two approaches for the vectors.** (A) Write expected hashes from the Rust code: circular,
the vectors would only pin what Rust does today. (B) Generate them in Python: the oracle's
answer plus an independent spec model (strict parse, the field rules of `fingerprint.rs`,
RFC 8785 written out in the generator). **Choice: B.** `expected` is the spec model;
where the oracle differs (KNOWN_GAPS DM-2: `json.dumps` with ASCII escaping and Python
float repr; and the oracle's looser field typing) the oracle's answer is recorded as
`oracle_expected` with `gap`/`divergence`. Rust is checked against `expected`, so a Rust
and spec-model disagreement fails `cargo test` and the conformance run.

CI (`conformance.yml`) runs `conformance/gen/fingerprint_from_oracle.py --check`: every
vector is recomputed from the oracle and the spec model and must match the committed file
byte for byte, every committed `fingerprint` vector must come from the generator, and a
random differential (ASCII strings, integers: where DM-2 does not apply) requires the
oracle and the spec model to agree. The generator never overwrites a file (append-only).

## Clock step

**Two approaches.** (A) Bound against the host wall clock read inside the PEP: the PEP
would own a clock and its tests would depend on real time. (B) The PEP keeps the anchor
`(last accepted now, monotonic reading at that moment)` and refuses
`now > last + elapsed + max_skew`; the monotonic source is a trait object
(`MonotonicClock`) supplied by the caller (the gateway or kernel wraps `std::time::Instant`; tests use a fake). **Choice: B**, which
is the owner's wording.

- First call: no anchor, any in-range `now` is accepted and becomes the anchor.
- `now <= bound` and `now >= last`: accepted, anchor moves to `(now, mono)`.
- `now < last`: accepted for the clock check, effective time is the high-water mark, the
  anchor does not move (so elapsed keeps counting from the last real advance).
- `now > bound`: `clock_jump`, one `refused` entry (with the presented `now`), the anchor
  and the high-water mark do not move, no other check runs.
- Out of range `now`: `bad_time` as before, no clock state touched.

dos-pep itself reads no clock (U-CORE, ground rule 3; lead review 2026-12-04): `Pep::new`
takes the source as an argument, there is no default, and `tests/pure.rs` plus
`scripts/check-rust-policy.sh` fail if `Instant`, `SystemTime` or `std::time` appear in
`crates/dos-pep/src`.

Order: the clock is read before the check pipeline, so `clock_jump` comes before
`input_too_large` (new row 0 of the refusal table). The anchor is held under a `Mutex`;
a poisoned lock is recovered (the state is two integers, always consistent).

Arithmetic: elapsed is clamped to `[0, i64::MAX]` ms, `last + elapsed + skew` uses
saturating adds; `max_skew_ms` is clamped to `>= 0`.

## Failure modes (each must refuse or be bounded)

| Input | Result |
|---|---|
| `now` = year 2099 after a normal call | `clock_jump`, audited; later valid decisions still run |
| 2099 as the very first call | accepted (no anchor yet). Residual risk, see below |
| many calls each `+max_skew` ahead | each accepted, the mark advances `max_skew` per call. Residual risk |
| `now` behind the mark | clamped to the mark (unchanged behaviour) |
| monotonic source goes backwards | elapsed clamped to 0: the bound only gets tighter |
| host suspended longer than `max_skew` (monotonic time stops during sleep on some OS) | `clock_jump` until restart or until the wall clock is back within the bound: fail closed, documented |
| poisoned clock mutex | recovered; the state is never half-written |
| fingerprint vector missing, edited, or not from the generator | `--check` fails CI |

Residual risks go to ESCALATION E13 notes: the first `now` is trusted; an attacker who
controls `now` on many accepted calls can still walk the mark forward `max_skew` per call
(bounded, audited, needs real request volume); suspend on macOS/Linux.

## Test plan

- `crates/dos-pep/tests/clock.rs` (written first, seen failing): year-2099 jump refused
  with `clock_jump`, audited, and a later valid decision still runs; small forward drift
  (under the skew) accepted; jump refused does not raise the mark (a `now` just inside the
  old bound still passes); bound grows with monotonic elapsed time; backwards time still
  cannot revive an expired token; configurable skew; property test: over random step
  sequences, a call is refused `clock_jump` iff `now > last + elapsed + skew`, the effect
  never runs on `clock_jump`, and the mark never moves on a refused jump.
- `crates/dos-core/tests/fingerprint_vectors.rs`: replays `conformance/vectors/fingerprint`
  through `dos_core::fingerprint::view` against `expected` (minimum count, so it cannot pass
  empty).
- Adapter unit tests for the `fingerprint` area; the conformance run with both adapters.
- `grep` evidence that no second fingerprint implementation exists outside `dos-core`.

## Red-team fix round (findings/e13-redteam.md, RT-E13-01 to 06)

The clock section above is superseded where it differs. Two approaches were weighed:
(A) keep reading and committing the clock before the pipeline and add a cumulative bound
against the first anchor (still lets unauthenticated requests fill it, and still has no
recovery after a real step); (B) read the monotonic source first but commit clock state
only after the decision verifies, bound the unanchored cases by the signed validity
window, and add an audited resync. **Choice: B.**

- **Order (RT-E13-01/02).** `execute` reads the monotonic source first (`peek`, nothing
  stored). `check::run` calls `settle` after the signature and the signed fields are
  verified (rows 1 to 10). A request that fails earlier (no decision, bad signature,
  unknown key) never changes the anchor, the mark or the resync state. `clock_jump`
  therefore comes after row 10 (it was row 0). Rows 18 to 21 use the settled time.
- **Vouched readings.** A reading is vouched when `now <= token_expires_at_ms + max_skew`
  of the verified decision. The first anchor is set only by a vouched reading (it has no
  monotonic bound, so the signed window bounds it; a first call outside it is judged at
  its `now` and sets no mark). A forward reading within the bound that is not vouched
  moves the mark at most to `anchor.now + monotonic elapsed`: a replayed expired decision
  cannot walk the mark ahead of real time.
- **Resync (RT-E13-03).** After a jump larger than the skew that is real (suspend with a
  source that stops in sleep, NTP step, VM resume), `RESYNC_READINGS` = 5 consecutive
  vouched jump readings that agree with the first of them (wall advanced as much as
  monotonic time, within the skew), spanning at least `max(2 * max_skew, 1 min)` of
  monotonic time, resync. The reading that completes it is still refused `clock_jump`; its
  single `refused` entry carries `clock_resync: true` and `clock_resync_from_unix_ms`; the
  anchor moves to it only after that entry is written. An unvouched jump resets the count.
  U-AUDIT stays exact: one entry per refused call, two per executed call.
- **Bad monotonic readings (RT-E13-04).** Elapsed time that disagrees with the wall clock
  by more than the skew and exceeds `MAX_UNCONFIRMED_ELAPSED_MS` (24 h) is credited only
  24 h and is never adopted as the anchor's monotonic value. A reading behind the anchor
  re-bases it (no credit for that step) instead of being kept out by `max`.
- **Panicking source (RT-E13-05).** `now_ms` runs inside `catch_unwind`; a panic is the
  new refusal `clock_unavailable` (Indeterminate), audited, no state change.
- **`with_max_skew` (RT-E13-06).** Changes the skew only; the anchor, mark and resync
  state are kept.

| Input | Result |
|---|---|
| garbage / unsigned request at any `now`, first or later | refused at its row, clock state untouched |
| verified but long-expired decision at 2099 as first call | `expired`, no mark set |
| replayed expired decision, `now` creeping `+skew` per call | mark moves only by monotonic elapsed |
| real forward step > skew | `clock_jump` until 5 consistent vouched readings over `max(2*skew, 1 min)`; that one refused and audited with the resync, later calls run |
| resync entry cannot be written | `clock_jump` with `audit: Err`, anchor does not move |
| monotonic reading `u64::MAX` once | that call judged with at most 24 h credit; not adopted; later calls normal |
| monotonic source panics | `clock_unavailable`, one refused entry |
| `with_max_skew` after `execute` | mark kept |

Residual: an authority holder (or anyone with a currently valid decision) can still move
the mark up to that decision's `expires + skew`, and five consistent vouched readings over
real minutes can resync the mark forward within such a window. The mark is not persisted
across restarts (pre-existing). Tests: `tests/redteam_e13.rs` (the six repros, kept) and
`tests/clock_hardening.rs` (the rules above).