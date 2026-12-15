# E16 (capability v2: not_before_ms, remaining) red team

Target: PR #10, branch `task/e16-aps` at f090365. Reviewer branch `review/rt-e16`.

## First pass hypotheses (written after reading spec, invariant map and the source diff; before design/e16-aps.md and status/e16-aps.md)

Ranked by impact.

| # | Hypothesis | Class |
|---|---|---|
| H1 | A new member is outside the signed bytes: tampering `not_before_ms` or `remaining` on a signed link still verifies (signature binding). | S0 forge |
| H2 | A v1 chain (or a v1 root with v2 children, or v2 under v1) is accepted somewhere: another decoder or crate still uses its own version constant, or revocation notices and capabilities share a constant so `v:1` slips through one path. | S0 downgrade |
| H3 | `v` encoded oddly (`2.0`, `2e0`, `-0`, `2.0000000000000001`, a string `"2"`, missing) is accepted with a body_jcs different from the bytes signed, or a missing `v` is not `bad_version`. | S1/S3 |
| H4 | Depth counter wrap-around: parent `remaining = 0` lets a child with `remaining = 255` through (u8 subtraction wraps), or child equal to parent passes. | S0 amplification |
| H5 | `remaining` > 255 (256, 2^53-1, 1e3) decodes by truncation/wrap to a small value (`as u8`). | S0 |
| H6 | Missing `remaining` or `not_before_ms` defaults to 0 / max instead of refusing. | S0/S1 |
| H7 | not_before boundaries: `now == not_before` refused (off by one), `now == not_before - 1` accepted; child earlier than parent accepted; negative or > 2^53 values accepted; i64/f64 conversions lose precision near 2^53. | S1/S2 |
| H8 | A root whose interval is in the future (or empty, nb >= exp) is accepted because only the leaf is checked. | S0 |
| H9 | Root with `remaining = 255` and a chain longer than 16 links is accepted (MAX_CHAIN_LEN no longer enforced on some path, e.g. parse vs verify). | S2/S0 |
| H10 | JCS: extra member, duplicate key (`remaining` twice with different values) - the parser keeps the first, the signer saw the last, so verify and policy see different values. | S0 |
| H11 | The Lean theorems are vacuous: the new conjuncts are not part of the `valid` predicate used by the theorem, or the hypotheses are contradictory, or the depth theorem bounds something other than the chain length. | S3 (proof gap) |
| H12 | Conformance vectors: expected values wrong (an "ok" vector that should refuse), the oracle adapter crashes or reports a mismatch instead of `unsupported`, or the vectors depend on a generator that silently regenerates. | S2/S3 |
| H13 | Error ordering: spec order (expired before not_yet_valid, attenuation before liveness) differs from the code, so the reported code is wrong (S3) or a refusal is lost (S1). | S3 |
| H14 | `delegate` (minting) produces a child that the verifier refuses (legitimate flow broken), e.g. remaining clamp or not_before raise. | S2 |
| H15 | Existing tests in `tests/redteam.rs` were weakened by the PR while adapting to v2. | process |
