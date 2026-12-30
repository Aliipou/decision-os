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

(Correction, second review: "74" below was stale when it was written; the file as first pushed
for review had 80 theorems. Current numbers are in "Review round 2" at the end.)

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

After the additions (20 of these 20 killed; "example" = a non-vacuity witness failed). This
round's claim was too strong as a statement about the block: the second review found 7 of 15
further mutants surviving every theorem, vector and example (see "Review round 2").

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

## Review round 2 (2026-12-14, fixes for the review of PR #25 at 4755dcc)

Review findings (reviewer's evidence: `FINDINGS.md` and `work/` of the review worktree):
F1, 7 of 15 new mutants survived (the "20 of 20" above did not cover them); F2, TD8.3 was not a
theorem (consent keyed to `ev.fingerprint`, nothing tied the fingerprint to the request; the
same attestation ALLOWed amount 10 and amount 50); F3, TD3.2 prose and the TD3.3 order
contradicted each other on "no grant plus a missing proxy".

Changes (second `namespace CoreV2` block only; the core block before `## Extension` is
unchanged, 38 theorems):
- F1: the reviewer's 23 vectors (`work/extra.lean`) added as `v_td3_gap_*`, `v_td3_op_claimed`,
  `v_td3_clock_*`, `v_td3_purpose`, `v_td3_amount`, `v_td9_ask_registry`,
  `v_td9_ask_ownerpolicy`, `v_td3_chan_*`, `v_td3_stale_before_gap`, `v_td3_learned_not_hard`,
  `v_td3_order_*`, `v_td9_ask_irrev`, `v_td3_deny_res_scope`, `v_td8_tie_first`, adapted to the
  fingerprint binding (consents and channel records name `fp0 = reqFp a0.request`, not 900;
  `v_td3_amount` and `v_td8_tie_first` give each request the kernel's binding for it).
- F2: `reqFp` (injective encoding of `Request`: Cantor pairing `pair`, `reqFp_inj`);
  `bound` accepts the attestation only if `ev.fingerprint = some (reqFp r)`; `firstGap ev r`
  reports a binding for another request as `kernel_binding_missing`. Theorems
  `td8_fingerprint_of_request`, `td8_consent_not_transferable`,
  `td8_one_attestation_one_request`; vector `v_td8_consent_not_transferable` (the reviewer's
  `F_fp` case is now `DEFER(kernel_binding_missing)`, and with the kernel's own binding for
  amount 50 `DEFER(consent_missing)`).
- F3: owner decision 2026-12-14 (`ESCALATION.md` E35, decided, option 1): `NoGrantR` is row 2 of
  `decideP`, before stale sources and missing proxies. Theorems `td3_no_grant_denied`,
  `td3_no_grant_sound`, `bound_authorized_not_nogrant`; vector `v_td3_no_grant_before_gap` (the
  reviewer's `F_nogrant` case is now `DENY(no_grant)` with no ask).
  `td3_missing_proxy_defers` and `td3_stale_sources_defer` gained the hypothesis
  `¬ NoGrantR db r`; `bound_some` gained the conjunct `b.id = reqFp r`; `decideP_allow_iff`
  keeps its statement.

```
$ lean formal/core-v2/CoreV2.lean; echo "exit=$?"
exit=0
$ grep -rnE '\b(sorry|admit|native_decide)\b' formal/core-v2/CoreV2.lean || echo none
none
theorems: 122 (38 core + 84 in the second block); axiom lines: 122; examples: 11; non-standard: 0
  106 x [propext, Classical.choice, Quot.sound]; 9 x [propext]; 3 x [propext, Quot.sound]; 4 x no axioms
'CoreV2.tri_succ' depends on axioms: [propext, Quot.sound]
'CoreV2.tri_lt' depends on axioms: [propext, Quot.sound]
'CoreV2.pair_inj' depends on axioms: [propext, Classical.choice, Quot.sound]
'CoreV2.pair_eq_iff' depends on axioms: [propext, Classical.choice, Quot.sound]
'CoreV2.encInt_eq_iff' depends on axioms: [propext, Quot.sound]
'CoreV2.encBool_eq_iff' does not depend on any axioms
'CoreV2.encOpt_eq_iff' depends on axioms: [propext, Classical.choice, Quot.sound]
'CoreV2.encList_eq_iff' depends on axioms: [propext, Classical.choice, Quot.sound]
'CoreV2.encGrant_eq_iff' depends on axioms: [propext, Classical.choice, Quot.sound]
'CoreV2.encGrants_eq_iff' depends on axioms: [propext, Classical.choice, Quot.sound]
'CoreV2.reqFp_inj' depends on axioms: [propext, Classical.choice, Quot.sound]
'CoreV2.bound_authorized_not_nogrant' depends on axioms: [propext]
'CoreV2.td3_missing_proxy_defers' depends on axioms: [propext, Classical.choice, Quot.sound]
'CoreV2.td3_stale_sources_defer' depends on axioms: [propext, Classical.choice, Quot.sound]
'CoreV2.td3_no_grant_denied' depends on axioms: [propext, Classical.choice, Quot.sound]
'CoreV2.td3_no_grant_sound' depends on axioms: [propext, Classical.choice, Quot.sound]
'CoreV2.td8_fingerprint_of_request' depends on axioms: [propext]
'CoreV2.td8_consent_not_transferable' depends on axioms: [propext, Classical.choice, Quot.sound]
'CoreV2.td8_one_attestation_one_request' depends on axioms: [propext, Classical.choice, Quot.sound]
'CoreV2.v_td8_consent_not_transferable' depends on axioms: [propext, Classical.choice, Quot.sound]
'CoreV2.v_td3_no_grant_before_gap' depends on axioms: [propext, Classical.choice, Quot.sound]
```

Mutation (scratch copies, one edit each, `lean` on the whole file). The first 15 are the
review's mutants re-applied to the new file (7 of them survived the PR at 4755dcc); the last 8
are mutants of this round's new code. 23 of 23 killed:

```
firstGap_const: KILLED; 8 errors; fails: v_td3_gap_kernel, v_td3_gap_prov, v_td3_gap_opclass, v_td3_gap_purpose, v_td3_gap_irrev, v_td3_gap_display, v_td3_gap_order, v_td8_consent_not_transferable
firstGap_swap_prov_op: KILLED; 1 errors; fails: v_td3_gap_order
bound_op_claimed: KILLED; 2 errors; fails: bound_some, v_td3_op_claimed
bound_time_zero: KILLED; 3 errors; fails: bound_some, v_td3_clock_expired, v_td3_clock_early
bound_purpose_const: KILLED; 2 errors; fails: bound_some, v_td3_purpose
bound_amount_zero: KILLED; 2 errors; fails: bound_some, v_td3_amount
ask_ownership_wrong: KILLED; 1 errors; fails: v_td9_ask_registry
ask_ruleconflict_wrong: KILLED; 1 errors; fails: v_td9_ask_ownerpolicy
channel_not_relayed_only: KILLED; 2 errors; fails: v_td3_chan_counterparty, v_td3_chan_unknown
deniedop_layer2: KILLED; 2 errors; fails: v_td9_ask_ownerpolicy, v_td3_learned_not_hard
deniedop_ignores_res: KILLED; 1 errors; fails: v_td3_deny_res_scope
pickG_last_on_tie: KILLED; 3 errors; fails: pickG_mem, v_td8_tie_first
unfree_irrev_dropped: KILLED; 2 errors; fails: td9_consent_asks_only_affected, v_td9_ask_irrev
refusal_before_auth: KILLED; 5 errors; fails: decideP_allow_iff, v_td3_order_auth_before_refusal, v_td3_order_vol_before_refusal
stale_after_bound: KILLED; 6 errors; fails: decideP_allow_iff, td3_stale_sources_defer, v_td3_stale_before_gap
fp_check_dropped: KILLED; 2 errors; fails: bound_some, v_td8_consent_not_transferable
fp_ignores_amount: KILLED; 2 errors; fails: reqFp_inj, v_td8_consent_not_transferable
fp_ignores_chain: KILLED; 1 errors; fails: reqFp_inj
firstGap_fp_presence_only: KILLED; 1 errors; fails: v_td8_consent_not_transferable
nogrant_check_dropped: KILLED; 7 errors; fails: decideP_allow_iff, td3_missing_proxy_defers, td3_stale_sources_defer, td3_no_grant_denied, v_td9_all_denied_refuses, v_td3_no_grant_before_gap, example
nogrant_after_stale: KILLED; 3 errors; fails: decideP_allow_iff, td3_no_grant_denied, v_td3_no_grant_before_gap
nogrant_head_only: KILLED; 4 errors; fails: bound_authorized_not_nogrant, v_td3_no_grant_before_gap, example
nogrant_overreach: KILLED; 41 errors; fails: bound_authorized_not_nogrant, v_td3_control, v_td3_effects_self_declared, v_td3_effects_understated, v_td3_irreversible_understated, v_td3_consent_relayed, v_td3_display_not_from_service, v_td3_consent_under_deadline, v_td3_principal_unauthenticated, v_td3_provenance_from_channel, v_td3_stale_sources, v_td3_model_refuses_never_permits, v_td8_no_trade, v_td9_dilemma_halts, v_td3_consent_over_rate_limit, v_td3_channel_record_mismatch, v_td3_irreversible_relayed, v_td9_asks_typed, v_td3_gap_kernel, v_td3_gap_prov, v_td3_gap_opclass, v_td3_gap_purpose, v_td3_gap_irrev, v_td3_gap_display, v_td3_gap_order, v_td9_ask_registry, v_td9_ask_ownerpolicy, v_td3_chan_counterparty, v_td3_chan_unknown, v_td3_stale_before_gap, v_td3_learned_not_hard, v_td3_order_auth_before_refusal, v_td3_order_vol_before_refusal, v_td9_ask_irrev, v_td3_deny_res_scope, v_td8_tie_first, v_td8_consent_not_transferable, example
```

Weak kills left: `fp_ignores_chain` is killed only by `reqFp_inj` (no vector has two requests
that differ only in the chain); `bound_*` mutants are now killed by vectors as well as by
`bound_some`. The 20 mutants of the first rounds were not re-run one by one; the full file
including every vector they were killed by still checks.

Not proved, noted by the review: `td3_claims_irrelevant` and `td3_model_proposals_ignored`
hold by the types (proof is `rw`) and cannot catch a mutant; `rateLimit`, `authFresh` and
`sourcesCurrent` are attestation fields the model trusts (spec section 6).
