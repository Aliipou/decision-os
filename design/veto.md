# Workstream C: veto, floor, effect typing (design)

Spec: `spec/floor.md`. Code: `crates/dos-decision/src/floor/` (`table.rs`, `mod.rs`,
`resolve.rs`, `facilitation.rs`, `alert.rs`) and the `effect-table` signing domain in
`crates/dos-core/src/sign.rs`. Lean: `formal/core-v2/VetoFloor.lean`. Branch `ws/veto`, based
on `task/td3-td8-td9` (PR #25, Formal Core v2) so the Lean model sits next to `CoreV2.lean`.

## Goal

Close workstream C of `theory-read/JUDGE-SYNTHESIS.md`: E36 veto reasons, a reversibility class
on every effect with a registry-independent hard stop for irreparable effects, deterministic
signed effect typing (unknown means DEFER), facilitation chains, and E38 DEFER resolvers.

## Approaches considered

1. **Extend the gateway policy (`eval.rs`, `classify_tool`).** Rejected: `classify_tool` is
   oracle-matched, name-heuristic and takes server hints (`hint:readonly`), which is exactly the
   interpretation J7-11 forbids for rights classification. Changing it would also break oracle
   conformance.
2. **A separate evaluator, met with the core (chosen).** The floor reads only a signed table
   and verified facts and outputs a verdict on the `dos_core` lattice, so it composes with any
   decision through `meet` and can only lower it. The oracle path is untouched.

The floor lives in `dos-decision` (it already depends on `dos-core`, is pure apart from a mutex
around the ledger and an atomic clock, and is where decision semantics are). It uses
`dos_core::canon` for strict JSON and JCS, and `dos_core::sign` for strict Ed25519.

## Mechanism

- `table.rs`: `verify_table` (envelope, kid first, strict signature in domain `effect-table`,
  exact schema, anti-rollback), `seal_table` (schema-checks before signing), `lookup` (exact,
  refuses names with `/`, controls, spaces or non-ASCII, so keys cannot collide).
- `mod.rs`: `Floor::decide`, the row table of `spec/floor.md` section 4; `claim_effect` (E36);
  `with_core`.
- `alert.rs`: `AlertSink`; `MemoryAlerts`. One alert per hard stop, sequence from an atomic
  counter, no dedupe code path exists.
- `facilitation.rs`: bounded per-session ledger, in-order subsequence matching per composition,
  fail closed when full.
- `resolve.rs`: `DeferCase::open` (filters appointments), `resolve`, `on_timeout`.

## Threat model

| Threat | Defence | Evidence |
|---|---|---|
| Model or server relabels an effect as harmless | typing reads only the signed table by exact key; no hint input exists | vectors `model_hint_in_args_ignored`, `lookalike_tool_name_unknown`, `case_variant_unknown`; Lean `model_hint_irrelevant`; mutant R24 |
| Forged or downgraded table | strict Ed25519, kid check, domain separation, anti-rollback | `table_signature_key_domain_and_tamper`, `table_rollback_refused`; mutants R25, R30 |
| Typo disables a composition | a step no tool carries refuses the table | `table_schema_is_strict`; mutant R29 |
| Lethal or irreparable act with full authority | rows 2 and 3 before any registry or claim read | `floor_and_irreparable_ignore_the_registry`, vectors; Lean `floor_always_denies`, `irreparable_needs_prior_explicit_consent`, `hard_stop_registry_independent` |
| Victim not in the registry | irreparable: hard stop from the call's own arguments; otherwise DEFER, never ALLOW | vectors `unknown_party_*`, `irreparable_party_missing_is_hard_stop`; Lean `unidentified_party_never_allows` |
| Alert fatigue hides red-line events | no dedupe, no rate limit | `hard_stop_alerts_are_never_deduplicated` (1,500 alerts, 1,500 sequence numbers); mutant R23 |
| Flood of vague claims halts the agent | non-specific claims are ignored and counted | `ten_thousand_vague_claims_create_no_defer`; Lean `vague_claim_irrelevant` |
| Laundering a violation through benign steps | signed compositions per session and window | `two_benign_calls_compose_to_defer_on_the_second`, `subject_bound_chain_needs_the_same_person`, `window_boundary_is_exclusive` |
| Padding the ledger to evict a step | no eviction inside the window; DEFER when full | `padding_the_ledger_fails_closed`; mutant R21 |
| Clock rollback to escape the window | floor high-water clock | `clock_going_backwards_does_not_hide_a_chain`; mutant R20 |
| DEFER laundering by a party or the operator | per-side approval; operator never arbiter; arbiters appointed in advance, never parties | resolver tests and property; Lean `party_alone_never_resolves`, `operator_never_resolves` |
| DEFER expires into ALLOW | `on_timeout` is DENY | Lean `timeout_never_allows`; mutant R17 |

## What it does NOT do

- It is not wired into the live gateway or PEP path (see `spec/floor.md` section 8).
- It does not verify signatures on claims, consents, votes or registry entries; it takes them
  as verified inputs.
- It does not judge whether a claim's evidence is true; evidence is a reference, and the
  standing field carries the dispute state. A flood of *evidenced* claims by unidentified
  holders still produces DEFERs; bonding or rate limiting claim submission belongs to the claims
  service (J7-05 second half).
- Compositions are only as good as the table: a violation pattern the owner did not declare is
  not detected (the floor does not infer intent).
- No Kani harness: Kani is not installable on this machine; the pure functions are covered by
  property tests and the Lean model instead.
