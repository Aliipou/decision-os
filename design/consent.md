# Consent v2 (workstream B)

Branch `ws/consent`, based on `task/td3-td8-td9` (PR #25, Formal Core v2 Lean, which is based on
`rust/integrate`). Spec: `spec/consent-v2.md`. Code: `crates/dos-consent` (pure, `no_std`) and
`crates/dos-gateway/src/consent.rs` (wiring). Lean: the `ConsentV2` block at the end of
`formal/core-v2/CoreV2.lean`. Evidence: `status/consent.md`.

## Goal

The Rust stack had no consent record. A `dos-ui` approval says "a human clicked allow for this
call tag"; it is not evidence that the person whose right is touched agreed, to what text, with
which disclosed costs, with what capacity, for how long. Formal Core v2 4.3 and 4.5 make consent
a positive, signed fact the kernel looks up (closed world, silence is never consent). This
workstream builds that record and puts it in the decision path, with the findings of the theory
judges (J1-21, J2-06..09, J3-04/06, J3-32, J4-17..20, J5-02/03/38, J6-01, J6-16):

1. bound to the request fingerprint (TD8.3), so consent to one act is not consent to another;
2. what you see is what you sign: the text the person sees is rendered deterministically by the
   kernel from the canonical request only, its SHA-256 is in the signed record, and the kernel
   recomputes it at decision time; a legibility bound refuses anything too long or too deep;
3. a requester disclosure manifest (material risks, deferred costs, coupled obligations) that
   is typed (no prose), signed, attested complete; omission voids mechanically, falsity voids
   through a k-of-n fraud finding;
4. a right class: waivable or inalienable; the kernel refuses anything touching the inalienable
   class, even signed;
5. a capacity predicate (identity-provider attestation: human, adult, no guardianship) at
   consent time and at decision time; a model, machine or agent is never a principal;
6. term-bound standing consent with a termination clause (at will, always);
7. revocation future-only, fraud-voidable, and an out-of-band duress (disavowal) channel that
   turns pending and future uses into DEFER.

## Approaches

A. Extend `dos-ui` approvals with more fields. Rejected: an approval is bound to a call tag of
the executor, signed by nobody, collected on whatever screen the agent's host shows, and its
"yes" releases a call; adding fields would keep all four defects.

B. A separate consent record type, verified by a pure gate that every decision path calls, with
its own signing domain (`consent`, already reserved in `dos_core::sign::Domain`). Chosen. The
gate only lowers: its verdict is met with every other verdict, so a bug in it can refuse too
much, never allow more than the policy and the authority already do.

## Mechanism

`dos_consent::decide(action, needs, registry, sources, now)`:

| Order | Condition | Outcome |
|---|---|---|
| 1 | the action has no kernel fingerprint | `DENY(malformed_request)` |
| 2 | no attested requirement (`Needs` absent) | `DEFER(consent_needs_unknown)` |
| 3 | the action touches the inalienable class | `DENY(inalienable_right)` |
| 4 | a needed person signed a record bound to this request that touches an inalienable right | `DENY(inalienable_right)` |
| 5 | a blocking source not current or unreadable | `DEFER(consent_sources_stale)` |
| 6 | a needed person has no valid record; one reached the disavowal check | `DEFER(consent_disavowed)` |
| 7 | a needed person has no valid record | `DEFER(consent_missing)` with a typed detail |
| 8 | otherwise | `ALLOW`, naming the consents relied on |

The gate reads every record of every needed person before it applies rows 4 to 8, so the
verdict does not depend on the order of persons or records (review round 1). A verified,
bound waiver is decisive whatever else is unreadable: row 4 (waiver) comes before row 5
(stale), owner decision E-B7 (2026-12-17); the Lean `decideN` has the same order.

Needed persons: owners of touched resources other than the principal; for an irreversible action
also the principal, per-act only (core 4.3). The validity rule of one record is section 3 of the
spec (`ValidV2` in Lean). After ALLOW the caller spends one use per consent relied on
(`consume`: all or nothing over every consent relied on, `UseLog::try_use_all`) before the effect; a per-act consent has exactly one use.

Wiring: `ConsentEngine` wraps the gateway's `PolicyEngine` (`build_proxy_with_consent`). A gate
DEFER or DENY becomes the executor's `Deny` whose reason starts with `DEFER(` or `DENY(` and
names who must consent; it is never turned into an `Ask`, because an approval is not a consent.
A policy `Ask` with a valid consent stays `Ask`; the consent is spent only on the final `Allow`.
Observe mode does not relax the gate (E41). A call the requirement table does not know is
`DEFER(consent_needs_unknown)` (fail closed); `NotNeeded` is for a human acting on their own
domain (E40, deviation D5).

## Threat model

| Attack | Defence | Test |
|---|---|---|
| Agent or requester writes persuasive text onto the consent screen | Rendering reads only the fingerprinted fields; strings are escaped literals; no prose field exists in the manifest | `rendering_ignores_non_canonical_fields`, vector `prose_added` |
| Bidi override, newline or quote injection to fake a line | every non-printable-ASCII char escaped as `\u{..}`; quote and backslash escaped | `render_escapes_injection_and_bounds_legibility`, mutant M42 |
| Burying a term in a 10 000 line payload | legibility bound refuses (no truncation) | same, mutants M44, M47 |
| Consent for amount 10 replayed for amount 50 | fingerprint binding; scope includes the payload | vectors `payload_changed`, `binding_all_records`, `standing_other_payload` |
| Rendering digest from another text | kernel recomputes; mismatch is invalid | vector `rendering_forged` |
| Model or agent signs as the person | registry kind must be `Human`; person is not the actor | vectors `person_is_model`, `person_is_actor` |
| Minor, person under guardianship, forged capacity | identity-provider signature, `adult`, `!guardianship`, at issue and now | vectors `no_capacity`, `capacity_*` |
| Hidden cost or obligation | required disclosures from attested effects; `complete` attested; fraud finding | vectors `cost_omitted`, `manifest_incomplete`, `fraud_k` |
| "You waive your right to cancel" | `at_will = false`, inalienable tag, or a `waive_*` obligation is DENY | vectors `not_terminable`, `record_inalienable`, `manifest_waives_revocation`, `valid_then_waiver_same_person` |
| Coerced signature | duress key disavowal: DEFER from receipt, covering every earlier consent | vectors `disavowed_*`, `a_pending_decision_released_after_a_disavowal_defers` |
| Backdated revocation to void uses already made | effective = max(stated, received) | vector `revocation_backdated`, mutant M37 |
| Forged revocation or disavowal to grief | an unverifiable one is a corrupt source: DEFER, never silently ignored, never ALLOW | vectors `revocation_forged`, `disavowal_forged` |
| Unsigned waiver injected into the store to force DENY | only a verified record can deny | `an_unsigned_inalienable_record_does_not_deny` |
| Two concurrent calls spend one per-act consent | use log is atomic; the engine serializes decide-and-consume | `concurrent_decisions_spend_a_consent_once` |
| Approval click used instead of consent | gate DEFER is a `Deny`, never an `Ask` | `a_human_approval_is_not_a_consent` |
| Two gateway processes on one use log spend one use twice | exclusive OS lock per spend; new lines re-read before the capacity check | `rv2_two_openers_of_one_file_cannot_both_spend_the_last_use`, `two_handles_share_counts_both_ways` |
| Restart (or another process) with an earlier clock revives a revoked consent | mark persisted (fsync before use); receipts persisted; decision time is at least the latest receipt stamp (`time_floor`) | `rv2_restart_with_earlier_clock_does_not_revive_a_revoked_consent`, `the_high_water_mark_survives_a_restart`, `receipts_survive_a_restart_and_are_shared` |
| One absurd clock reading pins the time | readings outside `0..=2^53-1` or more than 5 min (E13.3) + 0.1% drift ahead of the trusted projection are refused, audited in the reason, never raise the mark; receipt stamps capped at trusted time + 5 min | `rv2_one_absurd_clock_reading_does_not_pin_the_engine_forever`, `a_reading_far_ahead_is_refused_and_does_not_raise_the_mark` |
| Store outage read as "nothing revoked" | `current` must be true; any store error is DEFER | vectors `sources_*`, `consent_store_error` |

## What it does NOT do

- Decide real free will, real understanding or the real absence of coercion (deviation D3). It
  checks proxies: a deterministic legible rendering, a typed disclosure, an identity provider's
  capacity attestation, and a duress channel. Whether a person who signed was in fact free is an
  assumption; the duress channel and the fraud finding are the remedies when it was false.
- Decide who is affected or which disclosures an effect requires: `Needs` comes from attested
  effect typing and the ownership registry (workstreams C and F). Until they exist, the
  gateway's `RequirementTable` is the attested source, configured by the owner.
- Run the voluntariness proxy of TD3 row 10 (own-device channel, rate limit, no counterparty
  deadline): that stays `decideP`'s `VoluntaryOK`, unchanged.
- Refuse a capability at mint time when it touches the inalienable class: the refusal is at
  decision time (every use is refused). Mint-time refusal belongs to `dos-authority`
  (workstreams A and D); recorded as owner item E-B3.
- Provide a consent service: the stores are traits. `MemoryConsent` is an in-process backend
  with three durable parts (review round 2): `FileUseLog` (uses), `with_receipt_log`
  (revocations and disavowals with their receipt stamps) and `HighWaterClock::persistent`
  (the time mark). The consent records themselves, the registry, and the CLI switch that
  turns the gate on for a gateway home are not built (E-B4).
- Undo effects of uses made before a revocation, a disavowal or a fraud finding. Those uses are
  incidents for the remedy ledger (core 4.11); the kernel never takes punitive action (E37).
