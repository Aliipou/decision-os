# Escalation: decisions only Ali can make

Raised under CLAUDE.md "Stop and ask Ali". Nothing here is worked around; each item
waits for a decision.

## E1 (S0, Phase 0 red team F1): every merge is an admin bypass

`main` requires one approval and a Code Owner review. Ali is the only collaborator and
the only code owner, and the agents act through Ali's `gh` identity. A PR author
cannot approve their own PR, so every merge needs the admin bypass, and the bypass
also skips required checks. The guard hook does not block `gh pr merge --admin` or
deleting branch protection through `gh api`.

Options:
1. Add a second GitHub account (a bot or a person) as the PR author for agents, so
   Ali's review is a real second look and the admin bypass is never needed.
2. Keep one account, turn on `enforce_admins` so required checks bind admins too, and
   drop the review requirement to zero (checks become the only gate).
3. Extend `.claude/hooks/guard.py` to refuse `gh pr merge --admin`, `gh api -X DELETE
   .../protection` and `gh api ... rulesets` for agent roles.

Recommended: 1 + 3. Option 2 alone makes the oracle and kit protection depend only
on CI scripts an agent can edit.

## E2 (Phase 0 red team F4): new workflows are not code-owned

`.github/workflows/oracle-*.yml`, `ae-conformance.yml` and later `conformance.yml` are
the CI that proves the oracles and the AE profile. They are not in CODEOWNERS, the
guard's frozen list or `check-protected.sh`, so a change that turns them into no-ops
is caught by nothing but review. The 13 main suites and the AE job are now required checks on
`main` (about 18 other oracle jobs are not), which stops deleting a job, not hollowing one out.

Decision: add `/.github/workflows/` to CODEOWNERS (and to the guard's frozen list) or
accept review as the only control.

## E3 (Phase 0 red team F7): the `oracle-change/*` exemption is broken both ways

`check-protected.sh` reads the branch with `git rev-parse --abbrev-ref HEAD`. In CI the
checkout is detached (`HEAD`), so a legitimate oracle fix can never pass; locally,
naming a branch `oracle-change/x` silences the check. A fix reads `GITHUB_HEAD_REF` in
CI and refuses the exemption outside CI. It is a frozen kit file.

## E4 (verifier note): a new untracked file under `.claude/` passes `check-protected.sh`

It uses `git diff`, which does not see untracked files. Committed files are caught in
CI, so the gap is local only; the hooks are the local control. Fix if wanted: add
`git ls-files --others --exclude-standard -- <kit paths>` to the check.

## E5 (sign task): Rust decisions cannot verify against oracle decisions

By design (KNOWN_GAPS DM-4, SG-9): Rust signs `decision-os/v1/<domain>\0<JCS bytes>`
with a `kid`; the oracle signs untagged `json.dumps` bytes. RUST_REWRITE Phase 2 asks
for "signatures that verify across implementations". Choose:
1. Restate the requirement as "the same verdict and fingerprint, and each
   implementation verifies its own signatures; the oracle-v1 change (Phase 1c) adds
   the domain tag and `kid` to the oracle so cross-verification holds from then on", or
2. keep a compatibility verifier for untagged oracle decisions (rejected by the
   Rust spec as a downgrade path).

Recommended: 1.

## E6 (INVARIANT_MAP.md): three design questions

1. Consent (sluicegate Layer 4): keep it in the trusted core, or make it a policy
   input whose flag comes from policy, never from the request?
2. Sovereignty flags and the v1 confidence lattice: drop from the core (proposed), or
   keep as a deny-only policy input?
3. Per-session cumulative ceilings (AE probe B1): in scope for dos-policy or not?

`spec/MODEL.md` and `spec/INVARIANT_MAP.md` are Code Owner files and need your
approval in review.

## E7 (S1, Phase 0 red team F2 + F3, verifier round 2): the agents can move or delete the oracle tag

The ruleset "oracle tags are immutable" binds everyone except the Admin role, and the
agents push as Ali, who is the admin. The verifier pushed and deleted a throwaway
`oracle-v*` tag as the agents' identity: GitHub reported "Bypassed rule violations" and
allowed both. `guard.py` also allows `git push origin oracle-v1`. And
`scripts/check-protected.sh` fails open when no `oracle-v*` tag exists ("oracle/ not
checked"), so deleting the tag silences the freeze.

Options (any of them closes it; 1 is the root cause, shared with E1):
1. A non-admin GitHub account for agents (then the ruleset binds them).
2. `guard.py` refuses any push of `refs/tags/oracle-v*` for agent roles.
3. `check-protected.sh` fails closed after Phase 0 when the tag is missing (for
   example, when `oracle/` exists and no `oracle-v*` tag is found, exit 1 unless the
   branch is the Phase 0 import).

## Owner decisions 2026-12-14

Decided by Ali on 2026-12-14. Recorded as given; each was checked against the options
already written for that item and none conflicts. E8-E16 are written on `rust/integrate`
and `design/theory-gap`, E33 on `task/trusted-path-1`; this section is the decision, not
the implementation.

- **E9:** bump wasmtime 49.0.6 (from 49.0.5) as an oracle change (option 1).
- **E5:** option 1. The requirement is the same verdict and fingerprint; each
  implementation verifies its own signatures.
- **E6:** (1) consent is decided by policy, never taken from the request; (2) the
  sovereignty flags are dropped; (3) per-session cumulative ceilings are out of scope.
- **E8:** accept the fail-closed divergence.
- **E11:** accept the fail-closed divergences.
- **E12:** accept the fail-closed divergences (this rules out option 3, "do not diverge";
  supersession versus editing the vectors, and sub-questions (a) and (b), are not decided
  here).
- **E10:** the audit anchor lives on a separate host (E-A1); one canonical log path (E-A2);
  compat mode (`--python-compat`) is for migration only (E-A3).
- **E15:** `verify_chain` is owned-only.
- **E16:** adopt `not_before` and a depth counter.
- **E33:** option 1. The two legacy tests (`crates/dos-gateway/tests/wire.rs`,
  `crates/dos-cli/tests/e2e.rs`) may be changed so that MCP defaults to the trusted path.
- **Consent:** a delegator of the actor may not consent for it.
- **T1:** machines never deceive.
- **T2:** confiscation only as a typed remedy, by an arbiter.
- **T3:** block or refuse, never retaliate.
- **T4:** no ownership of persons.
- **T5:** individual rights need unanimity.
- **T6:** no opt-out delegation.
- **T7:** consent is always revocable; settlement terms apply.
- **T8:** justice is non-violation.

Not decided here and still open: E1-E4 and E7 (the kit fixes are a separate PR; a
non-admin agent account is still the root fix), E12's mechanism, E13 follow-ups, E14's Lean
gap, and the E17/E18 items on the task branches.

## E34 (design/tq3-tq9): oracle as reference for decision semantics (TQ3), and one kernel (TQ9)

Undecided. Numbered E34 because open branches already use E8 to E33. Full memo with counts,
vector lists and risks: `design/TQ3-TQ9-decision.md`.

**TQ3. Should the Python oracle stop being the reference for decision semantics?**

1. Keep oracle parity everywhere (RUST_REWRITE ground rule 6 as written). 7 known vectors
   (`classify-00-frobnicate`, `evaluate-011`, `-044`, `-046`, `-048`, `-098`, `-105`) keep
   requiring behaviour the theory rejects.
2. Oracle stays the reference for formats and crypto (`jcs`, `sign`, `fingerprint`, `audit`,
   `selftest`); decision semantics (`policy` evaluate, classify, normalize_path, pdp: 239
   vectors; `meet`/`compose`: 53; the gating part of `llm`) move to Formal Core v2. Old
   vectors stay as legacy parity for `dos_decision::evaluate`, never edited.
3. Option 2 at once, before Formal Core v2 generates vectors.

Recommended: 2, in two steps (approve now, downgrade `policy` in the manifests only when a
spec-generated `decision` area exists), so the live engine is never without a reference.
Needs E12 and E17 first, and Ali's edit of RUST_REWRITE ground rule 6 and Phase 4.

**TQ9. One kernel: does sluicegate's authgate-kernel absorb dos-authority, or the reverse?**

1. authgate-kernel absorbs dos-authority's newer rules (OWNER-DOMAIN, per-link expiry and
   DELEGATE, not_before, depth budget, strict and domain-separated verify, JCS, dos-core
   types): most of 1030 lines ported, plus a wire-format break for the Go port and Python.
2. dos-authority absorbs sluicegate's consent (88 lines) and sequence (39 lines); call gate
   is already covered by `dos-pep`'s `Permit`; sluicegate's 213 `tcb/` tests become
   `authority` vectors and its Kani, Verus and RefinedRust work is re-targeted at
   `dos_authority::chain`.
3. Keep two kernels.

Recommended: 2, conditional on the Biscuit (B2) and derivation (B1) spikes. Neither kernel is
on a live path today; dos-authority is the only one that plugs into `dos_pep::Request::authority`
without an adapter. Note: dos-core + dos-pep is already 1514 lines (budget 1,500) without
dos-authority; the budget needs an honest definition either way.
