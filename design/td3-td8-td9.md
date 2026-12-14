# TD3, TD8, TD9: decisive predicates, no trade-offs, halting

Branch `task/td3-td8-td9`, base `design/formal-core-v2` (PR #14, unmerged). Spec:
`spec/core-v2-decisive.md`. Evidence: `status/td3-td8-td9.md`.

## Goal

- TD3: list every decisive predicate of Formal Core v2; give each a checkable proxy (display
  record, authenticated human, pressure-free channel, signed manifest, kernel binding, audit
  metric) or mark it for removal; a missing proxy gives DEFER; a model may propose or add a
  refusal reason, never permit.
- TD8: no trading one person's rights against another's; ranking only among permissible options.
- TD9: when nothing is permissible: refuse, halt, escalate, with typed reasons.

## What was wrong in the core as written

1. `CoreV2.evaluate` takes the agent's `Action`, which carries `effects`, `irreversible`, `src`,
   `rendering`, `purpose`, `op`, `id` and `time`. The spec says these come from a manifest, the
   kernel or the consent service, but the model reads them from the request. An agent that
   understates effects or reversibility, claims owner provenance, or supplies its own
   rendering digest gets ALLOW (vectors V1 to V9 in the spec, section 6).
2. Voluntary (own device, rate limit, no deadline) is prose in 4.5 and absent from the rules.
3. Negation over blocking facts assumes the revocation and consent sources are complete; a
   source that did not answer is read as "nothing revoked".
4. A model's role (D3, theory-gap section 6) has no formal statement.
5. `choose` already ranks only permissible options (`violation_never_chosen`), but the halt is
   one untyped `no_permissible_option`: no per-option reason, no one to ask, no difference
   between "refuse" and "ask a person".

## Approaches

A. Edit `evaluate` and `Action` in place: remove claim fields, add proxy fields and new reasons
   to `DeferReason`. Smaller model, but it changes definitions every existing theorem is about
   and the guard forbids editing statements; it would also re-open PR #14's review.

B. Add a layer over the core (chosen): a `Request` with no claims, an `Attest` of proxies, a
   `ModelOut` read only for refusals, `bound` building the core's `Action` from request plus
   proxies, and `decideP` = proxy checks around `evaluate`. Every ALLOW of `decideP` is an
   ALLOW of `evaluate` on the bound action (`td3_allow_core_allow`), so all existing theorems
   carry over unchanged. A new chooser `chooseT` returns `run`, `refuse` or `escalate` with
   typed asks. Costs: two outcome types (`Outcome`, `POutcome`) until the core is merged and
   can be folded.

Lean placement: appended to `formal/core-v2/CoreV2.lean` in a second `namespace CoreV2` block,
because `formal.yml` checks each file standalone with `lean <file>` (no lake project, so a new
file cannot import `CoreV2`) and prints axioms for `<first namespace>.<theorem>`. The diff to
that file is additions only (`git diff` shows 0 removed lines).

## Failure modes (each must refuse)

| Failure | Result |
|---|---|
| manifest missing or unreadable | `DEFER(effects_unattested)` / `op_class_unattested` / `irreversibility_unattested` |
| consent service did not produce a display record | `DEFER(display_record_missing)` |
| kernel fingerprint or clock missing | `DEFER(kernel_binding_missing)` |
| revocation or consent store stale or down | `DEFER(blocking_sources_stale)` |
| identity provider down or assertion old | `DEFER(principal_unauthenticated)` |
| consent relayed by the agent, counterparty deadline, or over the rate limit | `DEFER(consent_not_voluntary)` |
| model outputs an "allow", effects or consents | ignored; only refusals read |
| model refuses | `DEFER(model_refusal:<code>)` |
| every option DENY | `refuse`, no asks |
| some option DEFER, none ALLOW | `escalate`, typed asks, nothing runs |

## Test plan

- Lean: every new theorem checks; no `sorry`; axioms only `propext`, `Classical.choice`,
  `Quot.sound` (the `formal.yml` procedure, run locally).
- Vectors: 20 `decide` theorems pairing the old rule's answer with the new one (45 after
  review round 2, which pinned rows of the spec's tables as well).
- Mutation: seven mutants on scratch copies (model permits, voluntary check dropped, claimed
  effects defaulted, stale sources accepted, least-harmful fallback, rank all options, ask
  everyone); each must break at least one named theorem. Review round: 13 more mutants (model
  refusal ignored, freshness bypass, rate limit ignored, channel record for any action or
  person, irreversible voluntary check dropped, hard deny on one name only, asks dropped,
  escalate as refuse, display from request); the 7 survivors got vectors V12 to V16 and
  `td3_hard_deny_first`; non-vacuity `example`s for every theorem with hypotheses.
  The "20 of 20 killed" of that round did not mean the block was pinned: a second review found
  7 of 15 further mutants surviving (`firstGap` constant and order, the ownership and
  rule-conflict asks, non-own-device channels, learned deny read as hard, hard deny ignoring
  its resource scope). Review round 2 added the reviewer's 23 vectors; all 15 of those
  mutants and 8 mutants of the round's new code are killed (23 of 23, status file).
- Review round 2 also: TD8.3 made a theorem by binding the attestation to the request's
  fingerprint (`reqFp`, injective; `td8_consent_not_transferable`,
  `td8_one_attestation_one_request`); a known absence of a grant is DENY before any evidence
  check (owner decision E35; `td3_no_grant_denied`, `td3_no_grant_sound`).
- Count: 122 theorems (38 core, 84 in the second block), 11 examples; the first status
  section's "74" was stale (80 at the first review).
- `scripts/check-protected.sh`.
- Not run: cargo (disk full; no Rust changed), conformance runner (no vectors area added).
