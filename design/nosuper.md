# Workstream D: no superuser

Branch `ws/nosuper`, stacked on `task/trusted-path-1` (PR #17, minter and spent store) with
`task/td3-td8-td9` (PR #25, Formal Core v2 Lean) merged in. Source rows: JUDGE-SYNTHESIS row D,
J1-05, J2-17, J5-20, J5-23, J6-03, J6-04, J6-05, J7-29, J4-26, J4-27. Decisions relied on:
E36 (unknown party gives DEFER), E41 (no irrevocable delegation; no override mode), both
PROVISIONAL (ESCALATION.md).

## Goal

No principal, the operator included, holds unbounded or unaudited authority. Concretely:

1. **k-of-n minting.** No single key, no single party and no coordinator can mint a decision
   the PEP runs. `k >= 2`, configurable. No break-glass.
2. **No operator override.** Operator, admin, gateway and model-vendor keys never root
   authority over an owner's objects and never attest an owner's consent.
3. **Owner-installed policy.** Only the owner installs or revokes the policy over its domain.
   No operator push, no freeze.
4. **Noninterference.** The decision has no input for identity or viewpoint attributes;
   identity matters only through rights facts.
5. **Aggregate caps; no earned authority.** Sums are capped across calls and sessions; no
   history, score or success count ever raises authority.
6. **Attested provenance.** `is_owner`, `consent_given`, `is_third_party` come from
   attestations by their authoritative source; model-asserted or unattested facts give DEFER.
7. **No covert channel.** Agent sessions share state only through owner-authorised, audited
   channels.

## Mechanism (by file)

| # | Where | What |
|---|---|---|
| 1 | `dos-core/src/quorum.rs` | `QuorumSet::new(k, members)`: refuses `k < 2`, `k > n`, `n > 16`, duplicate or invalid key, the conformance test key, a bad party label, and any party holding `>= k` keys (`party_rule`, Kani harness `k_keys_span_two_parties`). Id = SHA-256 over a domain-tagged JCS of `k` and the sorted members, 16 bytes hex. |
| 1 | `dos-pep/src/quorum.rs` | `Pep::execute_quorum(quorums, req, cosigs, effect)`: v2 decision only (`v = 2`, no `kid`, empty `req.signature`), the set from the trusted `QuorumSource` by id (id re-checked), every cosignature strictly verified in domain `decision`, duplicates refused, non-members refused, junk refuses the whole call, `>= k` distinct members required (`quorum_not_met`). Rows 10 to 23 are the v1 rows (`check::run_with`), so binding, expiry, revocation, one-time spend and audit are unchanged. The intent entry lists the counted cosigners. |
| 1 | `dos-kernel/src/quorum.rs` | `QuorumMinter` holds no key. It builds the action and the canonical v2 decision (`decision_v2`) and asks `Cosigner`s until `k` signed; it verifies each returned signature before counting it. `LocalCosigner` re-derives everything itself: the action is exactly the proposal's (rebuilt with the action's nonce), the decision bytes are exactly the canonical v2 decision under its own quorum id, the issue time is within 5 s of its own clock, its own policy says ALLOW, its own aggregate caps admit the call. Remote cosigners implement the same trait. |
| 2 | `dos-authority/src/sovereign.rs` | `verify_chain_sovereign`: `verify_chain_owned`, the leaf covers the resource, the resource has a registered owner (`Ownership`, else DEFER `owner_unknown`), and the chain root is that owner. A non-owner root that is an infrastructure key (`PrivilegedKeys`) is reported as `privileged_override`. `decide_sovereign` puts this in front of the builtin PDP. |
| 2, 6 | `dos-authority/src/attest.rs` | `verify_attestation` (strict JCS, `type = fact-attestation/v1`, domain `consent`, time window). `consent_given` only from the person's own key; `is_owner`/`is_third_party` only from a registry key for that kind; no infrastructure key ever, even if listed. `Attested` has private fields. `gate(inputs)`: any `ModelAsserted` or `Unattested` input gives DEFER and its value is never read. |
| 3 | `dos-decision/src/install.rs` | `PolicyRegistry::for_owner(key)`; `install(record, sig, text)` and `revoke(record, sig)` need an owner-signed record naming the SHA-256 of the exact text, with a strictly increasing `seq` (no replay or rollback). There is no freeze operation. |
| 5 | `dos-kernel/src/budget.rs` | `AggregateCaps` over a `BudgetLedger`: rules by capability prefix, scope `All` or `Actor` (never a session), measure calls or an integer payload field (missing or malformed measure refuses). Each cosigner charges its own ledger before signing. |
| 7 | `dos-kernel/src/isolation.rs` | `FlowGuard`: per object, the session that last wrote it; a read by another session is refused (`covert_channel`) unless an owner-signed `channel-grant/v1` covers it; authorised crossings are returned for the audit log. `objects_of` maps locator arguments to `<server>:<value>`, and a locator-free call to the server-wide medium `<server>:`. |
| all | `formal/core-v2/CoreV2.lean` (block "no superuser") | see the theorem list below. |

## Two approaches considered for (1)

- **Threshold signature (FROST Ed25519).** One standard signature; the PEP is unchanged. But
  the PEP cannot see who signed, key generation needs a DKG or a dealer (a single point at
  setup), and it adds a new cryptographic dependency to the TCB.
- **Multi-signature (chosen).** `k` ordinary Ed25519 signatures over the same bytes. The PEP
  sees and audits every signer, the independence rule is checkable by the verifier, and no new
  dependency. Cost: a v2 decision format and a second PEP entry point.

## Theorems (Lean, `formal/core-v2/CoreV2.lean`)

`minted_needs_k_keys`, `one_key_no_mint`, `compromised_below_k_no_mint`, `one_party_no_mint`,
`mint_needs_honest_signer`, `mint_needs_an_honest_allow`; `non_owner_never_principal`,
`allow_root_is_owner`, `stranger_consents_irrelevant` (with `validConsent_extra`,
`chainOK_consents`); `evaluate_rename` (with the `*_ren` lemmas), `equal_facts_equal_outcome`,
`attributes_noninterfering`; `caps_bound_total`, `admit_session_blind`, `history_never_grants`;
`unattested_never_allows`, `unattested_values_irrelevant`; `step_isolated`. All check with
`lean` exit 0, no `sorry`/`admit`/`native_decide`, and `#print axioms` lists only `propext`,
`Classical.choice`, `Quot.sound`.

Kani: `dos-core` `quorum::kani_proofs::k_keys_span_two_parties` (runs in the `formal` CI job;
Kani does not run on Windows, so it was not run locally).

## Threat model

| Role | Bound | Residual |
|---|---|---|
| Operator / gateway admin | Holds at most `k-1` minting keys (party rule); never a root over a resource it does not own; never attests consent or ownership; cannot install, replace, revoke or freeze an owner's policy; cannot open a channel between sessions. | It runs the process: it can refuse service (stop), and it can configure the trust stores (next row). |
| One compromised cosigner key | Signs anything; never reaches `k` (theorems `one_key_no_mint`, `compromised_below_k_no_mint`; test `one_compromised_key_yields_no_mint_and_no_execution`). | With `k` compromised keys of distinct parties, mint is possible: that is the assumption. |
| Coordinator | Holds no key; honest cosigners refuse an action that is not the proposal, a non-canonical decision, a skewed time. | It can withhold calls (liveness, not safety). |
| Model / model vendor | Proposes; its facts are `ModelAsserted` and give DEFER; its keys are infrastructure keys. | None in the decision path. |
| Configurer of trust stores | Whoever writes the `QuorumSource`, the `Ownership` registry, `FactAuthorities` and `PrivilegedKeys` lists is a root. | **Acknowledged residual root authority** (J5-20): these stores must themselves be owner-installed or federated; recorded as ESCALATION ND5. |

## What it does NOT do

- The gateway's trusted path (`TrustedPath`) still mints with the single kernel key. Wiring the
  quorum needs cosigners whose keys are not on the gateway's disk; in-process cosigners with
  key files next to `kernel.key` would be k-of-n in name only. ESCALATION ND2.
- `Pep::execute` (v1, one key) still exists for the existing tests and the current gateway.
  ESCALATION ND3.
- `PolicyRegistry` is not yet required by `load_policy` (the local `policy.toml` keeps working).
  ESCALATION ND4.
- The caps ledger and the flow ledger are in memory (one process). A persistent, shared ledger
  (sqlite in `dos-store`) is the next step; until then a gateway restart resets caps. ND6.
- `FlowGuard` and `gate` are libraries with tests; no gateway call site uses them yet (ND6).
- Timing channels, shared media reached without a tool call, and upstream services that mix
  users' data are outside the flow guard.
- Record types share domain `consent` with a `type` member; dedicated domains are a spec change
  (ND1).
- Revocation (workstream A) is not touched here.

## Test plan (all in new files)

`dos-core` unit test `quorum::tests::rules`; `dos-pep`/`dos-kernel` `tests/nosuper_quorum.rs`
(end to end through the real PEP, including a 64-case property test: accepted iff `>= k`
distinct members signed), `tests/nosuper_isolation.rs`; `dos-authority` `tests/nosuper.rs`
(including a property test: model values never flip the gate); `dos-decision`
`tests/nosuper_install.rs`. Mutants: `status/nosuper.md`.
