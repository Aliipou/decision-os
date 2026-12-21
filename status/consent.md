# Status: consent v2 (workstream B)

Branch `ws/consent` in `D:\dos-wt\consent`, based on `origin/task/td3-td8-td9` (PR #25, the
Formal Core v2 Lean the consent lemmas stack on), which is based on `rust/integrate` (7c82417).
Not pushed. Design `design/consent.md`, spec `spec/consent-v2.md`.

## What changed

- `crates/dos-consent` (new, `no_std`, no I/O, no clock): canonical request and scope
  (`request.rs`), typed disclosure manifest (`disclosure.rs`), signed records: consent, capacity,
  revocation, disavowal, k-of-n fraud finding (`record.rs`), deterministic legible rendering
  (`render.rs`), the gate and the use log (`gate.rs`), stable refusal codes (`error.rs`), one
  Kani harness (`revocation_is_future_only`).
- `crates/dos-gateway/src/consent.rs`: `ConsentEngine` (the consent gate in the gateway's
  decision path), `RequirementTable`, `MemoryConsent` backend, `canonical_action`;
  `build_proxy_with_consent` in `lib.rs` (`build_proxy` unchanged).
- `formal/core-v2/CoreV2.lean`: a third block `ConsentV2`, additions only: 38 theorems
  (122 to 160 in the file; 161 after review round 1).
- Docs: `design/consent.md`, `spec/consent-v2.md`, this file, `ESCALATION.md` (E-B1 to E-B6),
  `docs/PROJECT.md`, `formal/README.md`.

## Evidence (commands run on 2026-12-15/16, Windows, toolchain 1.96.0-gnu and 1.97.0-gnu)

```
cargo +1.96.0-x86_64-pc-windows-gnu test -p dos-consent -p dos-gateway --offline
  dos-consent: consent_props 22 passed; gate_vectors 1 passed (57 vectors)
  dos-gateway: unit 2, consent_gate 12, fixes 4, redteam_gateway 7, wire 8: all passed, 0 failed
cargo +1.97.0-x86_64-pc-windows-gnu test -p dos-consent --offline      22 + 1 passed
cargo +1.96.0-x86_64-pc-windows-gnu clippy -p dos-consent -p dos-gateway --offline --all-targets -- -D warnings   exit 0
cargo +1.96.0-x86_64-pc-windows-gnu fmt -p dos-consent -p dos-gateway -- --check   exit 0
bash scripts/check-rust-policy.sh       check-rust-policy: ok
bash scripts/check-protected.sh         protected paths: unchanged
C:\Users\admin\.elan\bin\lean.exe formal/core-v2/CoreV2.lean    exit 0, no output
#print axioms on all 38 new theorems (scratch copy): [propext, Classical.choice, Quot.sound] for all 38
grep sorry/admit/native_decide in the new block: 0
```

Tests: 22 unit/property tests (6 proptest properties, 256 cases each: rendering ignores
non-canonical fields and member order and is printable ASCII; different payloads render
differently; the canonical fingerprint is the dos-core fingerprint; revocation effective time is
future-only; tampered terms never allow and ALLOW only inside the term; no ALLOW without a
record), 57 gate vectors (`crates/dos-consent/tests/vectors/gate.json`, each a named mutation of
a world with one valid consent and its expected verdict, reason, detail and asks), 12 gateway
tests. Vectors live in the crate, not `conformance/vectors/`: a new conformance area without an
adapter fails the runner (same reason as `spec/core-v2-decisive.md` section 6).

## Mutants

Rust (script applies each, runs the crate's tests, restores): 54 mutants, 54 killed.
M01 needs inalienable ignored; M02 stale sources ignored; M03 model may be principal; M04 actor
may consent; M05 signature not checked; M06 fingerprint binding dropped; M07 standing scope
binding dropped; M08 standing allowed for irreversible; M09 expiry inclusive; M10 start ignored;
M11 manifest subject unchecked; M12 waiver in manifest allowed; M13 requester may be agent; M14
manifest signature unchecked; M15 completeness unchecked; M16 omission unchecked; M17
irreversible risk not required; M18 rendering unchecked; M19 capacity only now; M20 capacity
only at issue; M21 capacity issuer unchecked; M22 fraud ignored; M23 revocation backdatable; M24
revocation signature unchecked; M25 uses off by one; M26 disavowal ignored; M27 forged
disavowal ignored silently; M28 principal of irreversible not asked; M29 consent store error is
empty; M30 signed waiver just invalid; M31 at_will not required; M32 per-act several uses; M33
standing term uncapped; M34 backdated consent; M35 guardianship ignored; M36 minors may consent;
M37 revocation effective = stated; M38 disavow-all covers later consents; M39 disavowal
effective before receipt; M40 fraud attestor dedupe dropped; M41 unknown fraud attestor
counted; M42 bidi not escaped; M43 payload not shown; M44 literal bound off by one; M45 costs
not shown; M46 scope ignores payload; M47 depth unbounded; M48 gateway does not consume; M49
gateway DEFER passes the policy verdict; M50 gateway unknown requirement passes; M51 gateway
inexact integers accepted; M52 gateway consumes on Ask; M53 scan stops at first valid record;
M54 binding checked after inalienable.

First round: M06, M07, M11, M21, M46 survived (the test store filtered by binding; no forged
capacity; no standing test with another payload). Added the `all_records` store mode and the
vectors `binding_all_records`, `standing_binding_all_records`, `standing_other_payload`,
`manifest_other_subject`, `capacity_forged`, `valid_then_waiver_same_person`,
`waiver_for_other_request_all_records`; all killed in the second round. M17 and M26 were first
not applied / did not compile and were rewritten; both killed.

Lean (each on a scratch copy of the block): 16 mutants, 16 killed. L01 at_will not
inalienable; L02 inalienable action not denied; L03 rendering unchecked; L04 effective = stated;
L05 capacity at issue dropped; L06 disavow-all covers later (killed by `v_cv2_disavowal` after a
vector was added for it); L07 disavowal ignored; L08 model may be principal; L09 standing for
per-act; L10 omission unchecked; L11 fraud attestor dedupe dropped; L12 signed waiver not
denied; L13 standing binds anything; L14 principal of irreversible not needed; L15 term
uncapped; L16 uses unchecked.

## Review round 1 (bug-hunter, 2026-12-16): S3 B1-B3

Reviewer tests committed unchanged (rustfmt only) in 4a3ae21:
`crates/dos-gateway/tests/rv_consent_review.rs`, `crates/dos-consent/tests/rv_render_fields.rs`.

- **B1** (a refused multi-person `consume` burned the first consent): `UseLog::try_use_all`,
  all or nothing; `consume` uses it. `MemoryConsent` and a new durable `FileUseLog`
  (append-only, `fsync` per spend, torn last line dropped on open, any other bad line refuses
  to open) implement it. Tests `rv_b1_*`, `consume_is_all_or_nothing`,
  `a_restart_does_not_give_a_used_consent_a_second_use`.
- **B2** (a clock step back resurrected a revoked consent): `ConsentEngine` reads a
  `HighWaterClock`; `MemoryConsent::receive_revocation` / `receive_disavowal` stamp receipt
  at least at the high-water mark. Tests `rv_b2_*`,
  `received_revocations_are_stamped_at_the_high_water_mark`,
  `a_disavowal_is_not_undone_by_a_clock_step_back`.
- **B3** (render mutants survived the suite): the reviewer's three render tests pass unchanged.
- Found while fixing: the gate was scan-order dependent (one person's corrupt record and
  another's signed waiver gave DEFER or DENY by read order). Every record is now read before
  rules 4-6 apply, in the design and Lean order. Vectors `stale_with_waiver`,
  `corrupt_revocation_and_other_waiver`, `other_waiver_scanned_before_corrupt_revocation`,
  Lean `v_cv2_stale_before_waiver`. Waiver-before-stale is owner item E-B7.

No existing test, vector or theorem statement changed; the only edit to an existing test file
is the test `World` implementing the new trait method `try_use_all` (needed to compile).

Evidence (2026-12-16, Windows, toolchain 1.96.0-gnu, target D:\dos-target-shared\consent):

```
cargo test -p dos-consent --offline            exit 0: consent_props 23, gate_vectors 1 (60 vectors), rv_render_fields 3
cargo test -p dos-gateway --offline            exit 0: unit 2, consent_gate 15, fixes 4, redteam_gateway 7, rv_consent_review 2, wire 8
  (a second full run had rt_fail_one_approval_releases_one_call fail once (300 ms sleep race in
   dos-ui approvals, untouched here); 3 reruns of redteam_gateway: 7 passed each, exit 0)
cargo clippy -p dos-gateway --offline --all-targets -- -D warnings                      exit 0
cargo clippy -p dos-consent --offline --lib --test consent_props --test gate_vectors -- -D warnings   exit 0
cargo clippy -p dos-consent --offline --test rv_render_fields -- -D warnings           exit 101 (11 x indexing_slicing in the reviewer file, E-B8)
cargo fmt -p dos-consent -p dos-gateway -- --check                                     exit 0
lean formal/core-v2/CoreV2.lean                exit 0, no output (no lakefile for core-v2; formal/README: `lean <file>`)
grep -cE '^\s*(private |protected )?theorem ' CoreV2.lean   161
grep sorry|admit|native_decide                   0
#print axioms on all 161 (scratch copy)          148 [propext, Classical.choice, Quot.sound], 3 [propext, Classical.choice], 6 [propext], 4 none
```

cargo-mutants 27 (installed in a throwaway root), `--in-place -p dos-consent -f
crates/dos-consent/src/gate.rs --timeout 300`, toolchain 1.96.0-gnu (in-place is serial,
so `-j` does not apply):

```
run 1 (at 7a3ae02)   68 mutants in 16m: 50 caught, 6 missed, 12 unviable     exit 2
  missed: reason_text -> String::new() / "xyzzy" (line 141); issued_ms > t -> == / >=
  (217); t < since -> <= (220); revocation check `||` -> `&&` (288)
fix 16f305a: vectors issued_and_since_at_now, issued_in_future, revocation_wrong_person;
  test reason_text_names_verdict_reason_and_detail (new only)
cargo test -p dos-consent --offline   exit 0: consent_props 24, gate_vectors 1 (63 vectors), rv_render_fields 3
run 2 (at 16f305a)   68 mutants in 15m: 57 caught, 0 missed, 11 unviable     exit 0
```

## Review round 2 (bug-hunter, 2026-12-17 to 22): F1-F3, owner decisions E-B7, E-B8

Commits: ec1130c reviewer probes `crates/dos-gateway/tests/rv2_consent.rs` unchanged (rustfmt
only); a177f30 E-B8 (lint allow only); fb018b3 E-B7 rule order (gate.rs, Lean `decideN`,
`cv2_stale_defers`, `cv2_inalienable_record_denied`, design table); 0429817 E-B7 vector flips
(3 gate vectors and Lean `v_cv2_waiver_before_stale`, all DENY now); 6f14a3b F1-F3; the next
commit adds edge tests against mutant survivors.

- **F1** two `FileUseLog` handles on one file double-spent: every spend and count now takes
  an exclusive OS lock (std `File::lock`; no fs4/fd-lock in Cargo.lock), re-reads lines
  others appended, checks capacity, appends, fsyncs, unlocks. Lock failure refuses. An empty
  spend is a no-op. `broken` stays permanent per handle (fail closed, documented).
- **F2** a restart with an earlier clock revived a revoked consent: `HighWaterClock::persistent`
  (mark file written and fsynced, then renamed, before use; corrupt or unreadable refuses to
  start); `MemoryConsent::with_receipt_log` persists revocations and disavowals with their
  stamps (OS-locked, shared, fsynced; a failed write poisons the backend); and
  `ConsentBackend::time_floor`: no decision is earlier than the latest stored receipt.
- **F3** one `i64::MAX` reading pinned the clock: readings outside `0..=2^53-1` or more than
  5 min (E13.3) + 0.1% drift ahead of the trusted projection are refused, counted, named in
  the DEFER reason (audited) and never raise the mark. Receipt stamps are capped at trusted
  time + 5 min. Residuals: E-B9.

Evidence (2026-12-22, toolchain 1.96.0-gnu, target D:\dos-target-shared\consent):

```
cargo test -p dos-consent --offline   exit 0: consent_props 24, gate_vectors 1 (63 vectors), rv_render_fields 3
cargo test -p dos-gateway --offline   exit 0: unit 2, consent_durable 5, consent_durable_edges 5, consent_gate 15,
                                      fixes 4, redteam_gateway 7, rv2_consent 3, rv_consent_review 2, wire 8
  (rt_fail_one_approval_releases_one_call did not flake in these runs; PR #26 fixes it)
cargo clippy -p dos-gateway --offline --all-targets -- -D warnings   exit 0
cargo clippy -p dos-consent --offline --all-targets -- -D warnings   exit 0 (E-B8 resolved)
cargo fmt -p dos-consent -p dos-gateway -- --check                   exit 0
lean formal/core-v2/CoreV2.lean       exit 0, no output; 161 theorems; #print axioms (scratch copy):
  148 [propext, Classical.choice, Quot.sound], 3 [propext, Classical.choice], 6 [propext], 4 none
Each rv2 test fails with only its own fix reverted (script, then git checkout):
  F1 reverted: rv2_two_openers... FAILED (exit 101); F2: rv2_restart... FAILED (101);
  F3: rv2_one_absurd... FAILED (101); the other two pass in each case.
```

cargo-mutants 27.1 `--in-place -p dos-gateway -f crates/dos-gateway/src/consent.rs --timeout
300`, filtered with `--re` to the clock, use log, line file, receipt log and floor:

```
run 1 (at 6f14a3b)  121 mutants in 23m: 92 caught, 15 missed, 1 timeout, 13 unviable   exit 3
  timeout: Unlock::drop -> () (the next lock deadlocks; counted as caught)
  missed: try_now drift `/`->`%`, bound `>`->`>=`, rebase guard (3); load_mark NotFound
  guard, digit filter `&&`->`||`; hex_dec `||`->`&&`; ms_dec (4); trait default time_floor (3)
run 2 (with consent_durable_edges.rs, --re try_now|load_mark|hex_dec|ms_dec|time_floor)
                    50 mutants in 14m: 36 caught, 3 missed, 11 unviable                exit 2
  missed: ConsentBackend::time_floor default -> Ok(0) / Ok(1) / Ok(-1). Equivalent: the
  default is used only by backends other than MemoryConsent, decision times are >= 0 by the
  clock range, so a floor of 0, -1 or i64::MIN never changes max(t, floor) (1 only at t = 0).
```

## Rust and Lean agree on

The order of `check_record` was changed so that the Rust rule is the Lean rule: a record denies
(inalienable) only after it verifies and is bound to the request (`InalSigned`), and every
record of a person is scanned, so a signed waiver after a valid record still denies.

## Not done (and why)

- Kani harness `revocation_is_future_only` is written but not run: Kani does not run on this
  Windows host; CI only.
- Mint-time refusal of capabilities touching the inalienable class (E-B3): `dos-authority` is
  shared with workstreams A and D.
- A durable consent service, its file format, and the CLI switch that enables the gate for a
  gateway home (E-B4). `build_proxy_with_consent` and `MemoryConsent` are the seam.
- Differential test Lean model against the crate (formal README step 2).
- The verifier round on round 2 (lead). cargo-mutants on the rest of
  `dos-gateway/src/consent.rs` (ConsentEngine::decide, MemoryConsent stores) was not run.
- No real lock-failure test (a `File::lock` error is hard to provoke); the refusal path is
  by inspection. The Unix directory fsync after the mark rename is compiled only on Unix.
- `HighWaterClock::persistent`, `with_receipt_log` and `FileUseLog` are not wired into the
  shipped gateway (E-B4).

## Open risks

- `Needs` is only as good as its attested source; with no effect typing (C) and registry (F),
  the owner's `RequirementTable` is the source.
- The executor has no DEFER; a gate DEFER is a `Deny` whose reason starts with `DEFER(`
  (E-B1). Escalation to the asked persons is not wired.
- Clock residuals (first reading after a start, forward steps over 5 min, trusted files):
  E-B9.
