# TQ3 and TQ9: owner decision memo

Status: proposal, waiting for Ali (ESCALATION.md E34). Nothing in this memo changes code,
vectors or the oracle.

Sources: `design/theory-gap.md` Q3, Q4 and Q8 (PR #9), `RUST_REWRITE.md`,
`spec/CONFORMANCE.md`, PR #19 (`design/decide-tighten.md`, E17), PR #17 (E33), PR #10 (E16),
PR #11 (E13), sluicegate `origin/main` c731f31 and its open PRs #17 to #28,
`sg-rust-verif-lab`.

How numbers were measured (2026-12-14, read-only, no builds):

- Vector counts: every `conformance/vectors/**.json` on `task/decide-tighten` 6db6bb3 (the
  same eight areas are on every open Rust branch), plus `fingerprint` from `task/e13-pep` and
  `authority` from `task/e16-aps`. Parsed with a script, grouped by `input.op`, `source`,
  `oracle_expected`, `gap`, `supersedes`.
- Lines of code: non-blank lines that do not start with `//`, in `src/`, stopping at the first
  top-level `#[cfg(test)]` or `#[cfg(kani)]` module. `design/theory-gap.md` 6b counts raw lines,
  so its numbers are higher (dos-authority 1593 there, 1030 here).
- Tests: `#[test]` attributes. Kani: `#[kani::proof]`. Lean: `theorem`/`lemma` declarations.

## TQ3: should the Python oracle stop being the reference for decision semantics?

### Recommendation

Yes. Keep the oracle as the reference for wire formats and cryptography only. For decision
semantics the reference becomes the executable Formal Core v2 model (PR #14), and the
oracle-generated decision vectors become a "legacy parity" set: they keep running, they keep
testing `dos_decision::evaluate`, but they stop being the definition of what the live path
must allow.

Do it in two steps so the live engine is never left without a reference:

1. Now: approve the split in principle, plus E12 (supersession) and E17 (legacy `*` learned
   choices). PR #19 already follows this shape: the live path calls `evaluate_closed`, which
   can only move a verdict toward Ask, and `evaluate` stays the parity function.
2. When Formal Core v2 generates vectors: add a new area (`decision`) generated from the Lean
   or Datalog model, required for the live-path adapter. Only then is `policy` downgraded to
   legacy parity in the runner manifests. Existing vector files are never edited
   (CONFORMANCE.md "append-only"); status is changed by manifests and by `supersedes`.

### Areas and vectors: what changes status

Total today: 795 vectors in 8 areas, plus 64 (`fingerprint`, PR #11) and 17 (`authority`,
PR #10) on open branches.

**No change (format, crypto, infrastructure).** The reference for these is already the spec,
and the oracle is checked against `oracle_expected` where it differs.

| Area | Vectors | Why unchanged |
|---|---|---|
| `jcs` | 106 (48 with `oracle_expected`) | RFC 8785. The oracle is already not the reference (DM-2). |
| `sign` | 84 (72 sourced from `spec/sign.md`) | Ed25519, domains, `kid`. Spec-sourced. |
| `fingerprint` (PR #11) | 64 (34 with `oracle_expected`) | Format. Spec-sourced. |
| `audit` | 16 | Hash-chain format; Rust and Python must verify each other's logs. |
| `selftest` | 15 | Runner plumbing. |
| `authority` (PR #10) | 17 | Already spec-sourced (E16), no oracle source. Seeds the Formal Core v2 authority vectors. |

**Changes status: oracle reference to Formal Core v2 reference (decision semantics).**

| Area / op | Vectors | New status |
|---|---|---|
| `policy` / `evaluate` | 108 | Legacy parity for `evaluate` only. Not normative for the live path. |
| `policy` / `classify` | 34 | Legacy parity. Verb-in-tool-name classification is the heuristic Q2 rejects; the spec replaces it with declared effects, unknown means DEFER. |
| `policy` / `normalize_path` | 74 (37 posix, 37 nt) | Legacy parity. They encode Python `posixpath`/`ntpath` lexical rules and `$VAR` expansion (E2, E3). The replacement is the broker's beneath-only resolution (PR #18), not a vector of string rules. |
| `policy` / `pdp` | 23 | Re-derived from Formal Core v2 (closed world over grants). |
| `meet` / `meet`, `compose` | 53 | Reference moves to `spec/verdict.md` (normative 5x5 table) and `formal/audit/Verdict.lean`. Expected values should not change; any that do are a spec bug to escalate. |
| `llm` (gating part) | about 8 of 26 | Which `*_call` items are gated is decision semantics; moves to the spec. |

The specific vectors whose expected value is wrong under the theory, and which a
spec-generated `decision` vector will contradict:

| Vector | Oracle expects | Spec expects | Theory finding |
|---|---|---|---|
| `policy/classify-00-frobnicate` | `hint:readonly` makes an unknown tool `read` | unknown stays unknown | readOnlyHint is untrusted input (decide-tighten 2) |
| `policy/evaluate-048` | allow (`balanced`, unknown tool, `hint:readOnly`) | Ask | same |
| `policy/evaluate-011`, `evaluate-046` | allow (`balanced` auto-allows read-named tools) | Ask unless a grant exists | NAF-style default, Q2 |
| `policy/evaluate-098` | allow (`open` profile allows writes) | Ask unless a grant exists | closed world, F1 |
| `policy/evaluate-044`, `evaluate-105` | allow from a `*\|server\|tool` learned choice for any agent | not a grant for another agent | F12, E17 |
| `policy/normalize-*` with `$VAR` (36 vectors touch `$`/`%`) | expansion from the process environment | policy `[paths]` only | E3 |

**Kept as parity, but flagged at risk.**

- `meet` / `parse` (55): they measure the oracle's fail-closed coercion of arbitrary JSON
  types. If the spec defines refusal codes for bad verdict input, these flip.
- `policy` / `parse` (84) and `slug` (8): the policy file format. Format parity is fine, but
  new tables (`[paths]` in PR #19) have no oracle equivalent, so their vectors must be
  spec-sourced.
- `llm` passthrough and rewrite bytes (about 18): format, keep parity.
- `install` (109, 19 `oracle_expected`, 5 `supersedes`): not decision semantics. E4 already
  says byte parity with Python formatting (for example `json-numbers-python-format`) is not a
  requirement. Optional: move this area to an installer spec (round trip, backup, restore)
  under the same rule. Not part of this decision unless Ali wants it.

In numbers: 292 vectors (`evaluate` 108, `classify` 34, `normalize_path` 74, `pdp` 23,
`meet`/`compose` 53) change reference, plus the gating part of `llm`. 7 of them are known to
encode behaviour the theory rejects. 221 format, crypto and infrastructure vectors (plus 81 on
open branches) are unchanged. 274 stay oracle parity but are flagged above (`meet` parse 55,
`policy` parse and slug 92, `llm` bytes about 18, `install` 109).

### Risks

1. **Coverage gap.** The 331 policy vectors are the broadest test of `dos-decision`, the crate
   that decides every live call and has the weakest test ratio (0.18). Downgrading them before
   Formal Core v2 produces vectors would leave the live engine with almost no reference.
   Mitigation: the two-step order above; keep the PR #19 property "closed is never more
   permissive than parity".
2. **Spec bugs replace oracle bugs.** The oracle had users and red-team rounds; the Lean and
   Datalog model is new and unreviewed. Mitigation: run the spec against the oracle
   differentially and classify every disagreement as intended tightening (with `gap` text) or
   spec bug. An unclassified disagreement blocks.
3. **Plan conflict.** `RUST_REWRITE.md` ground rule 6 ("a behavior the oracle has and Rust
   lacks is a bug") and Phase 4 "done when the binding passes the same tests the oracle
   passes" contradict this decision for the decision area. Both need Ali's edit (agents may
   not edit `RUST_REWRITE.md`).
4. **User-visible change.** Tightening means more Ask prompts (read-named tools under
   `balanced`, unknown tools under `open`, other agents' learned choices). Approval fatigue can
   push users to `open` or blanket "always". Mitigation: per-agent learned choices with
   expiry, and grants created from the dashboard.
5. **Two semantics in one crate.** `evaluate` and `evaluate_closed` can drift, and the
   dashboard explains decisions with parity reasons. Mitigation: `evaluate` is deleted with the
   oracle at Phase 7; until then it has no caller on the live path (checked in CI).
6. **Process dependencies.** E12 (supersession) and E17 must be decided first; the
   `oracle-v*` tag protection (E7) still matters because the oracle stays the format
   reference.

## TQ9: one kernel, one spec. Which absorbs which?

### Comparison

| Measure | sluicegate `authgate-kernel` | decision-os `dos-authority` (+ `dos-pep`) |
|---|---|---|
| Trusted core LOC | `tcb/` 408 (types 137, consent 88, engine 69, dag 55, sequence 39, call_gate 15, mod 5). Own budget 600. | dos-authority 1030. dos-core 994 + dos-pep 520 = 1514, already at the 1,500 budget, which counts only dos-core + dos-pep. With dos-authority: 2544. |
| Rest of crate | about 4,600 more lines outside `tcb/` (registry, verifier, planner, compass, semantic gate, sandbox, ffi, wasm, pyo3) | none; the crate is only the authority layer |
| Tests | `tcb/` 213 (tests.rs 105, hardening 31, call_gate 22, consent_redteam 18, consent 17, engine 11, dag 7, sequence 2); whole crate about 330 | 129 integration tests (redteam 31, chain 34, pdp 24, owner_domain 18, attenuation 16, props 6 with proptest) |
| Kani | 11 in `kani_proofs.rs` (on the registry `engine::verify`, not on `tcb/`), 5 in `tcb/sequence.rs`, 7 in `formal/kani/` (chain, confinement, revocation); lab: `dag_kani.rs` on the real `dag.rs` | 9 on real code (`cap.rs` 5, `chain.rs` 4) |
| Lean | 83 theorems (FreedomKernel, Authgate), 0 `sorry`; models of the design, not linked to the Rust | `formal/authority/Authority.lean` 27 theorems, plus Pep 21 to 33 and Verdict 12 (PR #7, #14); models |
| Verus | PR #20 pilot on a copy of the `dag.rs` logic (not the code) | none |
| Other | TLA+ with TLC (sluicegate PR #19, 3.57M states), Tamarin pilot (#21), Iris/Rocq and RefinedRust extraction of `validate_chain` in `sg-rust-verif-lab` | none |
| Ed25519 | non-strict `verify` in `tcb/dag.rs`, `engine.rs`, `consent.rs` on main (fix in sluicegate PR #18, open). Forbidden by CLAUDE.md. | `verify_strict` only, domain-separated, via dos-core |
| Rules | I1 to I9, consent anchor, call gate, session sequence rules | newer chain rules: OWNER-DOMAIN, expiry and DELEGATE on every link, `not_before`, remaining-depth budget (E16), computed ids, revocation |
| Live path | none. PyO3 exposes the registry verifier, not `tcb/`; sluicegate Python falls back to `_pure` when the extension is absent. `tcb/` is used only by `sandbox.rs` (feature `sandbox`) and `seccomp.rs`. | none. No crate depends on it on any branch. The trusted path (PR #17) passes `authority: Verdict` as "local policy until owner provisioning". |
| API fit with dos-pep / gateway | own types (`Bytes32`, bitmask rights, own wire format), std, `pyo3` on by default, edition 2021; `CallGate` duplicates the PEP role | `no_std`, dos-core types (JCS, `Verdict`, `KeyStore`, `RevocationSource`); `BuiltinPdp::decide` returns `AuthorityDecision`, which maps directly to `dos_pep::Request::authority` |

Neither kernel protects a live request today (theory-gap Q1). The deepest proofs are on
sluicegate, but they are on models or copies, not on the `tcb/` code that would ship, except
the lab's Kani on `dag.rs`.

### Recommendation

**`dos-authority` absorbs sluicegate's consent and sequence modules. `authgate-kernel` is
frozen and becomes a reference, not a second kernel.** Sluicegate's proofs are re-targeted at
`dos-authority`.

Reasons:

- The diff is smaller this way. Into `dos-authority` go consent (88 lines) and sequence
  (39 lines); call_gate (15 lines) is not ported as code because `dos-pep`'s private-field
  `Permit` already gives the same guarantee (U-MEDIATE at the type level). About 130 lines.
  The reverse means porting OWNER-DOMAIN, per-link expiry and DELEGATE, `not_before`, the
  depth budget, strict and domain-separated verify, JCS and the dos-core types into `tcb/`,
  which is most of dos-authority's 1030 lines plus a wire-format change that breaks the Go
  port and the Python binding.
- API fit decides it: the gateway and PEP already speak dos-core types, and only
  `dos-authority` plugs into `dos_pep::Request::authority` without an adapter layer.
- The proofs that matter most (Kani on the chain walk, Verus, RefinedRust) target a chain
  walk. Re-targeting them at the chain walk that has the newer rules is better than proving the
  older one.
- Sluicegate's smaller `tcb/` is smaller partly because it lacks the newer rules. The
  1,500-line budget is a real problem either way and is handled in step 9.

Condition: the Biscuit spike (theory-gap B2, `spike/biscuit`) and the derivation-checker
spike (B1, `spike/derivation`) are still running. If Biscuit is adopted, both chain walkers
retire and only steps 1, 3, 4, 8 and 10 below still apply.

### Migration plan

1. **Freeze.** No new rules in `authgate-kernel/src/tcb/`. Merge sluicegate PR #18
   (`verify_strict`) anyway, so the frozen reference has no forbidden call sites. Add a
   README note in sluicegate pointing to `dos-authority`.
2. **One spec.** In Formal Core v2, write the authority section as the union of
   `dos-authority`'s rules and sluicegate I1 to I9. Update `spec/INVARIANT_MAP.md`. An
   invariant that does not map is a stop condition. E6 question 1 (consent in the core or as
   a policy input) must be answered here.
3. **Port the attacks first.** Turn `tcb/tests.rs` (105), `hardening_tests.rs` (31) and the
   18 wire attack classes into `authority` conformance vectors (RUST_REWRITE 1d already asks
   for them). Run them against `dos-authority`; each failure is a gap to close, tests first.
4. **Consent.** Port `consent.rs` into `dos-authority::consent` on dos-core signing, with
   `consent_redteam.rs` (18) and `consent.rs` (17) tests translated and failing first.
5. **Sequence.** Port `sequence.rs` session accumulation. It is state across calls, so it
   belongs next to the spent store in `dos-pep`, not in the pure authority check. Bring its
   5 Kani harnesses.
6. **Call gate.** No code port. Translate its 22 tests into `dos-pep` tests to show the
   `Permit` type gives the same closure (AT-7.5).
7. **Proofs.** Re-target `formal/kani/prop_*` and the lab's `dag_kani.rs` to
   `dos_authority::chain::verify_chain`; move the Verus pilot (sluicegate #20) and the
   RefinedRust extraction to the same function; link FreedomKernel `Chain.lean` and
   `Scope.lean` to `formal/authority/Authority.lean`; update the TLA+ model to the unified
   rules. Any change to a theorem statement or TLA+ property is a stop condition. Record what
   is proved, bounded or model-only in `formal/STATUS.md`.
8. **Live path.** The trusted path (PR #17) takes its `authority` verdict from
   `BuiltinPdp::decide_owned` instead of local policy, behind a flag first, default after a
   red-team and verifier round.
9. **Budget.** Define the trusted core as dos-core (the decision-relevant modules) +
   dos-pep + dos-authority (`cap`, `chain`, `pdp`, `revocation`), count it in CI with the
   method above, and either set an honest number or shrink toward the B1 proof checker.
   Today's 1,500 is already met only by excluding dos-authority.
10. **Retire.** `authgate-kernel`, the Go port and the sluicegate Python layer become
    conformance adapters for wire formats only (same rule as TQ3), then archived at Phase 7.
    The sluicegate name is credited in `dos-authority` docs, as RUST_REWRITE already says.

## Open questions for Ali

- TQ3: approve the split (formats and crypto by oracle parity, decision semantics by Formal
  Core v2) and the two-step order. Edit RUST_REWRITE ground rule 6 and Phase 4 to match.
- TQ9: approve "dos-authority absorbs", subject to the Biscuit and derivation spikes.
- Both depend on E6 (consent placement), E12 (supersession) and E17 (legacy `*` choices).
