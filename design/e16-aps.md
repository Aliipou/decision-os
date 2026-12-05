# Design: E16, validity interval and delegation budget (capability format v2)

## Goal

Adopt the two APS draft-04 section 4.2 facets approved by the owner on 2026-12-02
(ESCALATION.md E16), as one task:

1. **Interval.** `not_before_ms`: a child's interval lies inside its parent's
   (`c.not_before >= p.not_before`, `c.expires <= p.expires`), and every link must satisfy
   `not_before <= now < expires`.
2. **Depth counter.** `remaining` (0..=255): each delegation step needs
   `parent.remaining >= 1` and `child.remaining <= parent.remaining - 1`. `MAX_CHAIN_LEN`
   (16) stays a hard backstop.

Done means: capability body v2 with both members signed, the verifier and the minter enforce
both, new `authority` conformance vectors, Lean lemmas next to the existing attenuation
proofs, two Kani harnesses, and a mutant per new check that a test kills.

Out of scope: spend, reputation, reversibility, values (E16 "not adopted"); changing the
revocation notice format; making `verify_chain` owned-only (E15, separate task).

## Approaches

**A. Optional members, v stays 1.** Old capabilities keep verifying with
`not_before = 0`, `remaining = unbounded`. No break, but a v1 body would then carry no
budget, so a holder of an old capability could still delegate 16 deep; two encodings of
the same authority; "absent means unbounded" is fail-open.

**B. Required members, `v` = 2, v1 refused (chosen).** Every body states both values, they
are inside the signed bytes, and the version check is the first value check, so a v1 body
is `bad_version` before anything else is read. There are no external users of v1
(E16 recommendation), so nothing needs migrating. Fail closed.

Order of the new refusals: they come after every existing check in the same step, so no
existing refusal code changes for any existing input (attenuation: after `epoch_lowered`;
liveness: `not_yet_valid` after `expired`).

## Failure modes (each must refuse) and the test

| Failure | Code | Test |
|---|---|---|
| any link before its start (root, middle, leaf; boundary `now = nb - 1`) | `not_yet_valid` | `tests/aps.rs` `not_yet_valid_*`, `not_before_boundary_is_inclusive`; vectors `v2-not-yet-valid-*` |
| child starts before parent, both live | `not_before_lowered` | `child_starting_before_parent_refused_even_when_both_live`; vector `v2-not-before-lowered` |
| parent budget 0 | `depth_exhausted` | `exhausted_parent_cannot_delegate`, `budget_bounds_chain_length_below_the_hard_cap` |
| child budget not below parent's | `depth_extended` | `child_budget_equal_to_parent_refused`, `child_budget_above_parent_refused` |
| compromised holder re-mints itself with the same/larger budget or earlier start | `depth_extended` / `not_before_lowered` | `compromised_delegate_cannot_reset_its_budget_or_start` |
| tampered `not_before_ms` / `remaining` | `bad_signature` | `not_before_is_signed`, `remaining_is_signed`; vector `v2-not-before-tampered` |
| `remaining` > 255, negative, fractional, null, missing; `not_before_ms` bad | `bad_value` / `bad_shape` | `redteam.rs` `malformed_bodies_refuse_with_stable_codes`; vectors `v2-remaining-*` |
| genuinely signed v1 capability | `bad_version` | `old_v1_capability_is_refused_fail_closed`; vector `v1-capability-refused` |
| v1 body relabelled v2 | `bad_shape` | `v1_body_relabelled_v2_is_refused`; vector `v1-relabelled-v2-refused` |
| 17 links with budget to spare | `chain_too_long` | `hard_cap_still_applies_with_a_large_budget`; vector `v2-hard-cap-backstop` |
| minting from a not-yet-valid or exhausted parent, empty interval | `not_yet_valid` / `depth_exhausted` / `empty_after_attenuation` | `delegate_refuses_*` |

## Test plan

Unit and attack tests in `crates/dos-authority/tests/aps.rs`; property tests
`verifier_accepts_iff_interval_and_depth_narrow` and `delegate_never_widens_interval_or_depth`
(`props.rs`); existing suites updated only where the format itself changed (see status).
Conformance area `authority` (17 vectors, generator in the Rust adapter). Lean:
`interval_narrows`, `depth_bounds_chain` (+ `not_yet_valid_chain_invalid`,
`depth_exhausted_refused`, four witnesses). Kani: `interval_narrowing_keeps_parent_alive`,
`depth_strictly_decreases`. Manual mutants for every new check (status/e16-aps.md).
