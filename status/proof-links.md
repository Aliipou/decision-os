# proof/links: status

Branch `proof/links`, based on `proof/closed-discharge` (PR #53, 6f0f67d), which merges `rust/integrate` 6a0bbc4. Every live-path blob in LINKS.toml is unchanged since ad3bda0.
Design: `design/proof-links.md`. Obligation ids: `assurance/obligations.toml` (PR #54).

## What exists

| Item | File |
|---|---|
| 17 boundary rows, 9 layers, 10 side paths, 5 guards | `proofs/LINKS.toml` |
| link theorems (8) over the same constants as the per-layer proofs | `formal/links/Links.lean.in` -> `Links.lean` (generated, = `formal/stack/Closed.lean` verbatim + source) |
| F1 re-derived, named hypotheses in the header (3) | `formal/links/Stack.lean.in` -> `Stack.lean` |
| generator | `formal/links/assemble.py` (`--check`) |
| checker + 10 planted mutants | `scripts/check-links.py` (`--lean`, `--self-test`) |
| CI | `.github/workflows/proof-links.yml` |

## Rows by status (check-links)

OPEN 8, MODEL-ONLY 6, TESTED 2, ASSUMED 1. PROVED 0, REFINED 0: no layer on the live path has a
refinement proof on this branch (refine/pep, refine/authority, refine/audit, refine/trace-spentstore
are unmerged; the PEP refinement targets `crates/dos-pep/src/gate.rs`, absent from the shipped tree).

## Findings

- G-AUTH-LIVE (= obligation L1-CL-FALS-2), now machine-checked: `Links.link_ticket_pep_gap`. On the
  live trusted path the PEP's authority input is `Ticket.authority`, the minted POLICY verdict
  replayed; no dos-authority call is on the path. With that input `AuthOblig` fails and a reachable
  trace violates `NoUnauthorizedEffect` (`LinksStack.live_authority_mapping_breaks_f1`).
- G-LEGIT: Rust `Minter::mint` passes evaluators = [authority] + extra; the model's `mint` takes a
  separate legitimacy verdict. On the live path legitimacy and authority are the one policy verdict.
- G-LEGACY: `Proxy::release` without a mediator forwards with no kernel, PEP or spend (side path
  `legacy_forward`).
- `SpentStore::try_spend_at` default in dos-core keeps no durable mark (side path
  `store_trait_default`); the shipped wrappers forward the real one, tested only.
- The Rust intent record is written before `try_spend_at`; the model's `prepare` follows the grant
  (row `pep_intent`, A-LOGSHAPE): no theorem maps this call.

## Evidence

Local (Windows, Python 3.13): `python scripts/check-links.py` exit 0, `result=pass`;
`python scripts/check-links.py --self-test` exit 0, `SELF-TEST 10/10 killed` (control copy passes
first). Obligation ids validated against PR #54's registry (copied in temporarily): pass.
`formal/stack/Closed.lean` elaborates locally with Lean 4.36.0 (exit 0, 44 s).

NOT run locally (disk full, owner rule: builds in CI only): elaboration of `formal/links/*.lean`,
the axiom gate on them, `#print axioms` (`check-links --lean`). Theorem floors 489 / 492 are
computed (Closed 481 + 8; + 3), to be confirmed by CI. CI run ids: see the PR.

## Not covered

Refinement of any layer (R-PEP, R-AUTH, R-AUDIT, R-STORE, R-FDK, R-KERNEL, R-CANON); the gateway,
proxy and dos-decision have no model; Sluicegate links (other repository); the store's cross-process
recheck (G-CHAIN-RACE). No independent red-team or verifier has reviewed this branch.
