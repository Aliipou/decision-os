# Red team: dos-pep, dos-gateway, dos-exec (branch rust/integrate)

## First-pass hypotheses (written before reading design/ or status/)

Ranked by impact. Each becomes a test; results below.

H1. Concurrent identical Ask calls share one approval file (id derived from the call): one approve releases both (approval used more than once).
H2. Replay: same token from N threads must run the effect once. Crash/panic after spend must keep it spent.
H3. Effect panic: token stays spent, outcome recorded. Panic inside a store or sink (not the effect) must not leave a spent token without an audit entry.
H4. Clock: negative or huge `now`, expiry boundary now == expires_at, issued_at == now, high-water with a decision that expired then a rolled-back now (new PEP instance after restart).
H5. Deeply nested JSON in decision/action (stack overflow = crash) within the 64KiB / 1MiB size bounds.
H6. Fingerprint: tool vs capability ambiguity, nonce vs action_ref precedence, null vs missing, labels dedupe/ordering, duplicate labels, unicode, large payload ints.
H7. Evaluator composition: empty set, DEFER/unknown verdict strings, signed verdict missing -> deny; amplification (result more permissive than inputs).
H8. Epoch: decision with no epoch field vs min_epoch > 0; negative epoch; epoch from request (none expected).
H9. Gateway: NaN `ask_timeout_seconds` panics build_proxy; missing/dangling policy file yields default policy (permissive?) rather than deny.
H10. Learned file: planted allow outranking explicit deny; garbage; symlink. Approvals dir: stale/planted approved record; symlink write-through.
H11. dos-exec: duplicate keys, batch arrays, notification without id, id reuse, huge lines, tools/list vs tools/call mismatch.
H12. Approval id is 64 bits and ignores client/hints: collision or cross-context reuse.

## Results

Tests: crates/dos-pep/tests/redteam_pep.rs, crates/dos-gateway/tests/redteam_gateway.rs.
`rt_fail_*` fail today (reproduce the finding); `rt_hold_*` pass (attack held).

| id | sev | finding | failing test |
|---|---|---|---|
| RT-GW-05 | S1 | dos-exec forwards a nested array element unchecked: `[[{tools/call ...}]]` reaches the upstream with no decision and no audit (only top-level batch items are gated). Any server that unwraps nested batches executes a denied call. | rt_fail_nested_batch_and_duplicate_keys_do_not_reach_upstream |
| RT-GW-01 | S1 | learned.json that is BOM-prefixed, garbage or over 1 MiB loads as "no choices", so an "always deny" is lifted (read-only tool becomes allowed). Fail-open on corruption. | rt_fail_corrupt_learned_file_must_not_lift_an_always_deny |
| RT-GW-02 | S1 | Approval id is derived from the call; two identical in-flight Ask calls share one record and one approval releases both (4/15 rounds). | rt_fail_one_approval_releases_one_call |
| RT-GW-03 | S2 | 8 unanswered Ask calls occupy all workers; an allowed call gets no reply until the approval timeout (up to 24 h). | rt_fail_ask_flood_must_not_starve_allowed_calls |
| RT-GW-04 | S2 | Client line without newline is buffered unbounded (160 MiB read, no refusal). | rt_fail_oversize_client_line_is_bounded |
| RT-PEP-01 | S2 | Signed LIMIT (needs minimized payload) met with live CONTAIN = CONTAIN; raw payload runs. Documented non-claim in spec/verdict.md (obligations do not compose), but the PEP could enforce each input's obligation. | rt_fail_signed_limit_obligation_survives_live_contain |
| RT-PEP-03 | S2 | `unknown_outcomes` is quadratic: 80k entries took 41 s (recovery after a crash hangs on a big log). | rt_fail_unknown_outcomes_scales_linearly |

## Held (tried, no finding)

Concurrent replay (16 threads, one effect); effect panic keeps token spent and audits "panicked"; 30k-deep decision and 500k-deep action nesting refused without crash; duplicate keys in decision, action and exec JSON; uppercase kid and signature; composition with empty evaluator set, DEFER, DENY (never more permissive except RT-PEP-01); expiry boundary (now == expiry refused), negative now, absent/negative epoch vs min_epoch; clock does not go backwards; out-of-range now is refused AND audited; tool/capability ambiguity; planted "approved" record replaced; `../x` and `NUL` approval ids refused; broken policy (garbage, nan timeout, duplicate keys) denies even with a learned allow; id-less tools/call and duplicate "method" key dropped.

## Not tested (visible gap)

Fuzzing (5 min per parser) not run; no oracle differential run; learned/approvals symlinks (needs privilege on Windows); audit intent-vs-outcome in dos-exec (audit says executed:true before forwarding, no outcome entry; if upstream is closed the record is wrong; S3 hypothesis); revocation TOCTOU between check and effect (S3, by design); unbounded `cancelled`/`hints`/job queue growth in dos-exec (S3); lying `readOnlyHint` from servers feeding policy hints (S3); non-gated side-effect methods (prompts/get, resources/subscribe, tasks/*) relayed unchecked (S3, oracle parity).
