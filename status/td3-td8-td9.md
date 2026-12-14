# Status: TD3, TD8, TD9

Branch `task/td3-td8-td9` (base `design/formal-core-v2`). Spec `spec/core-v2-decisive.md`,
design `design/td3-td8-td9.md`. Lean: second `namespace CoreV2` block of
`formal/core-v2/CoreV2.lean`, additions only.

## Lean file checks (the `formal.yml` procedure, run locally, Windows, 2026-12-14)

```
$ lean --version
Lean (version 4.36.0, x86_64-w64-windows-gnu, commit 611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9, Release)
$ lean formal/core-v2/CoreV2.lean; echo "exit=$?"
exit=0
$ grep -rnE '\b(sorry|admit)\b' --include='*.lean' formal || echo none
none
```

Axioms: the file plus `#print axioms CoreV2.<name>` for every `theorem` line, as in CI:

```
theorems: 74; axiom lines: 74; non-standard: 0
'CoreV2.decideP_allow_iff' depends on axioms: [propext, Classical.choice, Quot.sound]
'CoreV2.bound_some' depends on axioms: [propext]
'CoreV2.td3_allow_core_allow' depends on axioms: [propext, Classical.choice, Quot.sound]
'CoreV2.td3_allow_needs_every_proxy' depends on axioms: [propext, Classical.choice, Quot.sound]
'CoreV2.td3_missing_proxy_defers' depends on axioms: [propext, Classical.choice, Quot.sound]
'CoreV2.td3_stale_sources_defer' depends on axioms: [propext, Classical.choice, Quot.sound]
'CoreV2.td3_model_never_permits' depends on axioms: [propext, Classical.choice, Quot.sound]
'CoreV2.td3_model_proposals_ignored' depends on axioms: [propext, Classical.choice, Quot.sound]
'CoreV2.td3_model_refusal_blocks' depends on axioms: [propext, Classical.choice, Quot.sound]
'CoreV2.td3_claims_irrelevant' depends on axioms: [propext, Classical.choice, Quot.sound]
'CoreV2.pickG_mem' depends on axioms: [propext]
'CoreV2.td8_runs_only_permissible' depends on axioms: [propext, Classical.choice, Quot.sound]
'CoreV2.td8_chosen_violates_no_one' depends on axioms: [propext, Classical.choice, Quot.sound]
'CoreV2.chooseT_halt' depends on axioms: [propext, Classical.choice, Quot.sound]
'CoreV2.td9_never_runs_when_nothing_permissible' depends on axioms: [propext, Classical.choice, Quot.sound]
'CoreV2.td9_dilemma_score_independent' depends on axioms: [propext, Classical.choice, Quot.sound]
'CoreV2.td9_refuse_typed' depends on axioms: [propext, Classical.choice, Quot.sound]
'CoreV2.td9_escalate_typed' depends on axioms: [propext, Classical.choice, Quot.sound]
'CoreV2.asksFor_deny' depends on axioms: [propext, Classical.choice, Quot.sound]
'CoreV2.td9_all_denied_refuses' depends on axioms: [propext, Classical.choice, Quot.sound]
'CoreV2.td9_consent_asks_only_affected' depends on axioms: [propext, Classical.choice, Quot.sound]
'CoreV2.v_td3_control' depends on axioms: [propext, Classical.choice, Quot.sound]
'CoreV2.v_td3_effects_self_declared' depends on axioms: [propext, Classical.choice, Quot.sound]
'CoreV2.v_td3_effects_understated' depends on axioms: [propext, Classical.choice, Quot.sound]
'CoreV2.v_td3_irreversible_understated' depends on axioms: [propext, Classical.choice, Quot.sound]
'CoreV2.v_td3_consent_relayed' depends on axioms: [propext, Classical.choice, Quot.sound]
'CoreV2.v_td3_display_not_from_service' depends on axioms: [propext, Classical.choice, Quot.sound]
'CoreV2.v_td3_consent_under_deadline' depends on axioms: [propext, Classical.choice, Quot.sound]
'CoreV2.v_td3_principal_unauthenticated' depends on axioms: [propext, Classical.choice, Quot.sound]
'CoreV2.v_td3_provenance_from_channel' depends on axioms: [propext, Classical.choice, Quot.sound]
'CoreV2.v_td3_op_class_from_manifest' depends on axioms: [propext, Classical.choice, Quot.sound]
'CoreV2.v_td3_stale_sources' depends on axioms: [propext, Classical.choice, Quot.sound]
'CoreV2.v_td3_model_refuses_never_permits' depends on axioms: [propext, Classical.choice, Quot.sound]
'CoreV2.v_td8_no_trade' depends on axioms: [propext, Classical.choice, Quot.sound]
'CoreV2.v_td9_dilemma_halts' depends on axioms: [propext, Classical.choice, Quot.sound]
'CoreV2.v_td9_all_denied_refuses' depends on axioms: [propext, Classical.choice, Quot.sound]
```

(The 38 earlier theorems print the same lines as before; omitted here.)

## Existing statements untouched

```
$ git diff --stat origin/design/formal-core-v2 -- formal/core-v2/CoreV2.lean
 formal/core-v2/CoreV2.lean | 655 +++++++++++++++++++++++++++++++++++++++++++++
 1 file changed, 655 insertions(+)
$ git diff origin/design/formal-core-v2 -- formal/core-v2/CoreV2.lean | grep -c '^-[^-]'
0
```

## Mutation check (scratch copies; each mutant is the original core plus the new block with one
## rule broken; "fails" lists the theorems that no longer check)

```
model_permits: 12 errors; fails: decideP_allow_iff, td3_missing_proxy_defers, td3_model_proposals_ignored, td3_stale_sources_defer, v_td3_model_refuses_never_permits
no_voluntary_check: 6 errors; fails: decideP_allow_iff, v_td3_consent_relayed, v_td3_consent_under_deadline
claimed_effects_default: 3 errors; fails: bound_some, v_td3_effects_self_declared, v_td3_model_refuses_never_permits
stale_sources_ok: 6 errors; fails: decideP_allow_iff, td3_missing_proxy_defers, td3_stale_sources_defer, v_td3_stale_sources
least_harmful_fallback: 6 errors; fails: td8_runs_only_permissible, td9_all_denied_refuses, td9_dilemma_score_independent, td9_escalate_typed, td9_refuse_typed, v_td9_all_denied_refuses
rank_all_options: 9 errors; fails: td8_runs_only_permissible, td9_all_denied_refuses, td9_dilemma_score_independent, td9_escalate_typed, td9_refuse_typed, v_td8_no_trade, v_td9_all_denied_refuses, v_td9_dilemma_halts
ask_everyone: 2 errors; fails: td9_consent_asks_only_affected, v_td9_dilemma_halts
```

Mutants: `model_permits` adds `else if m.proposedAllow then .allow` to `decideP`;
`no_voluntary_check` drops the `VoluntaryOK` row; `claimed_effects_default` binds
`ev.effects.getD []` (a missing manifest read as "no effects"); `stale_sources_ok` drops the
`sourcesCurrent` row; `least_harmful_fallback` runs the best-scoring option when nothing is
permissible; `rank_all_options` ranks every option instead of the permissible ones;
`ask_everyone` sends a consent ask to every person instead of the affected ones. 7 of 7 killed.

## Protected paths

```
$ bash scripts/check-protected.sh
protected paths: unchanged
```

## Review round (2026-12-14, second agent, same procedure re-run after the additions)

Added to the second block, additions only: vectors `v_td3_consent_over_rate_limit`,
`v_td3_channel_record_mismatch`, `v_td3_irreversible_relayed`, `v_td3_hard_deny_either_name`,
`v_td9_asks_typed`, theorem `td3_hard_deny_first`, and 9 non-vacuity `example`s.

```
$ lean formal/core-v2/CoreV2.lean; echo "exit=$?"
exit=0
$ grep -rnE '\b(sorry|admit)\b' --include='*.lean' formal || echo none
none
theorems: 80; axiom lines: 80; examples: 9; non-standard: 0
  64 x [propext, Classical.choice, Quot.sound]; 7 x [propext]; 3 x no axioms
  (the 3: subdelegation_needs_grant, chainOK_mono, layer0_frozen, all in the first block)
'CoreV2.v_td3_consent_over_rate_limit' depends on axioms: [propext, Classical.choice, Quot.sound]
'CoreV2.v_td3_channel_record_mismatch' depends on axioms: [propext, Classical.choice, Quot.sound]
'CoreV2.v_td3_irreversible_relayed' depends on axioms: [propext, Classical.choice, Quot.sound]
'CoreV2.v_td3_hard_deny_either_name' depends on axioms: [propext, Classical.choice, Quot.sound]
'CoreV2.v_td9_asks_typed' depends on axioms: [propext, Classical.choice, Quot.sound]
'CoreV2.td3_hard_deny_first' depends on axioms: [propext, Classical.choice, Quot.sound]
$ git diff --stat -- formal/core-v2/CoreV2.lean
 formal/core-v2/CoreV2.lean | 773 +++++++++++++++++++++++++++++++++++++++++++++
 1 file changed, 773 insertions(+)
$ git diff -- formal/core-v2/CoreV2.lean | grep -c '^-[^-]'
0
$ bash scripts/check-protected.sh
protected paths: unchanged
```

Mutation, first block of mutants re-run plus 13 new ones, before the additions (the 7 survivors
show what the first 15 vectors did not pin down):

```
model_permits: KILLED            no_voluntary_check: KILLED      claimed_effects_default: KILLED
stale_sources_ok: KILLED         least_harmful_fallback: KILLED  rank_all_options: KILLED
ask_everyone: KILLED             model_refusal_ignored: KILLED   auth_fresh_bypass: KILLED
rate_limit_ignored: SURVIVED     channel_any_action: SURVIVED    channel_any_person: SURVIVED
irreversible_voluntary_dropped: SURVIVED                         hard_deny_claimed_only: SURVIVED
hard_deny_class_only: SURVIVED   unfree_asks_dropped: KILLED (only by a proof's case split)
reauth_ask_dropped: SURVIVED     escalate_as_refuse: KILLED      display_from_request: KILLED
model_refusal_after_allow_only_first: KILLED
```

After the additions (20 of 20 killed; "example" = a non-vacuity witness failed):

```
model_permits: KILLED; 12 errors; fails: decideP_allow_iff, td3_missing_proxy_defers, td3_model_proposals_ignored, td3_stale_sources_defer, v_td3_model_refuses_never_permits
no_voluntary_check: KILLED; 10 errors; fails: example, decideP_allow_iff, v_td3_channel_record_mismatch, v_td3_consent_over_rate_limit, v_td3_consent_relayed, v_td3_consent_under_deadline, v_td3_irreversible_relayed
claimed_effects_default: KILLED; 5 errors; fails: example, bound_some, v_td3_effects_self_declared, v_td3_model_refuses_never_permits, v_td9_asks_typed
stale_sources_ok: KILLED; 6 errors; fails: decideP_allow_iff, td3_missing_proxy_defers, td3_stale_sources_defer, v_td3_stale_sources
least_harmful_fallback: KILLED; 9 errors; fails: td8_runs_only_permissible, td9_all_denied_refuses, td9_dilemma_score_independent, td9_escalate_typed, td9_refuse_typed, v_td9_all_denied_refuses, v_td9_dilemma_halts
rank_all_options: KILLED; 9 errors; fails: td8_runs_only_permissible, td9_all_denied_refuses, td9_dilemma_score_independent, td9_escalate_typed, td9_refuse_typed, v_td8_no_trade, v_td9_all_denied_refuses, v_td9_dilemma_halts
ask_everyone: KILLED; 2 errors; fails: td9_consent_asks_only_affected, v_td9_dilemma_halts
model_refusal_ignored: KILLED; 3 errors; fails: decideP_allow_iff, v_td3_model_refuses_never_permits, v_td9_asks_typed
auth_fresh_bypass: KILLED; 7 errors; fails: decideP_allow_iff, v_td3_principal_unauthenticated, v_td9_asks_typed
rate_limit_ignored: KILLED; 1 errors; fails: v_td3_consent_over_rate_limit
channel_any_action: KILLED; 1 errors; fails: v_td3_channel_record_mismatch
channel_any_person: KILLED; 1 errors; fails: v_td3_channel_record_mismatch
irreversible_voluntary_dropped: KILLED; 1 errors; fails: v_td3_irreversible_relayed
hard_deny_claimed_only: KILLED; 2 errors; fails: example, v_td3_hard_deny_either_name
hard_deny_class_only: KILLED; 1 errors; fails: v_td3_hard_deny_either_name
unfree_asks_dropped: KILLED; 3 errors; fails: example, td9_consent_asks_only_affected, v_td3_consent_over_rate_limit
reauth_ask_dropped: KILLED; 1 errors; fails: v_td9_asks_typed
escalate_as_refuse: KILLED; 3 errors; fails: td9_escalate_typed, td9_refuse_typed, v_td9_dilemma_halts
display_from_request: KILLED; 1 errors; fails: bound_some
model_refusal_after_allow_only_first: KILLED; 4 errors; fails: decideP_allow_iff, v_td3_model_refuses_never_permits, v_td9_asks_typed
```

New mutants: `model_refusal_ignored` (a refusal gives ALLOW); `auth_fresh_bypass` (no
`authFresh` row); `rate_limit_ignored`, `channel_any_action`, `channel_any_person` (one
conjunct of `PressureFree` dropped); `irreversible_voluntary_dropped` (second conjunct of
`VoluntaryOK` set to `True`); `hard_deny_claimed_only`, `hard_deny_class_only` (one disjunct
of `HardDeniedR` dropped); `unfree_asks_dropped`, `reauth_ask_dropped` (an ask row returns
`[]`); `escalate_as_refuse`; `display_from_request` (`bound` sets the rendering to a constant);
`model_refusal_after_allow_only_first` (only the second refusal is read).

Remaining weak kills: `display_from_request` is killed only by `bound_some` (no vector has a
display record other than 0); `unfree_asks_dropped` was killed before the additions only by a
proof's case structure, now also by `v_td3_consent_over_rate_limit`.

Vacuity: every theorem with hypotheses is instantiated, by a vector (`td3_allow_*`,
`td3_model_never_permits` by `v_td3_control`; `td8_*` by `v_td8_no_trade`; `td9_refuse_typed`
by `v_td9_all_denied_refuses`; `td9_escalate_typed` by `v_td9_dilemma_halts`) or by an
`example` after the vectors (`td3_missing_proxy_defers`, `td3_stale_sources_defer`,
`td3_hard_deny_first`, `td3_model_refusal_blocks`, `td3_model_proposals_ignored`,
`td3_claims_irrelevant`, `td9_never_runs_when_nothing_permissible`,
`td9_dilemma_score_independent`, `chooseT_halt`, `td9_all_denied_refuses`,
`td9_consent_asks_only_affected` in both its branches). `td3_claims_irrelevant` is true by the
type of `decideP` (its proof is `rw`); it is kept as a statement of TD3.1, not as evidence.

Owner decisions T1 to T8 (2026-12-14): none contradicted; spec section 8 records which TD8 and
TD9 encode (T3, T5, T6, T8 encoded; T1 partly; T2, T4, T7 consistent).

## Not run

- `cargo` and the gate: disk nearly full and no Rust changed.
- Conformance runner: no vector area added (spec section 6 says why).
- Red team and verifier rounds: not yet; this PR is a draft for the owner's decisions O1 to O6.
