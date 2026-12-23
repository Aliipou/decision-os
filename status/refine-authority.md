# Refinement: the authority attenuation core (dos-authority)

Branch `refine/authority`. Workflow `.github/workflows/refine-authority.yml`. Lean model
`formal/authority/Authority.lean` (unchanged).

## What is proved, exactly
The decisions of chain validation and of the PDP grant check now come from one module,
`crates/dos-authority/src/attn.rs`, which stays inside the Aeneas subset:
- `covers`, `is_prefix`, `bytes_eq`: coverage on parsed resources;
- `scope_covers`, `scope_within`: scope checks;
- `rights_subset`: the rights subset;
- `attenuation`: DELEGATE, rights, resources, expiry, epoch, in the Rust error order;
- `link_binding`: the context binding (parent id, issuer key, parent subject);
- `any_expired`, `any_stale`: the liveness and epoch scans.

The shell (`chain.rs`, `pdp.rs`, new `facts.rs`) reads the facts and takes every verdict from
`attn`. Those facts are flags per right, resources in normal form (`p*` becomes `Pat p`), the
three binding comparisons, and each link's expiry and epoch. Ed25519, SHA-256 ids, the key
store, the revocation source and the chain structure checks (length, root link, cycle) stay in
the shell, as `Authority.lean` assumes.

1. **Lean, model side** (`formal/authority-aeneas/AuthCore.lean`, core Lean, checked locally):
   - one function per `attn` function over plain data;
   - `sCovers_eq`, `sScopeCovers_eq`, `sScopeWithin_iff`, `sRightsSubset_iff`;
   - `sAttn_none_iff`: the core accepts a link exactly when `Authority.attenuates` holds;
   - `shell_links_ok`: what the shell accepts satisfies `linksOk`;
   - `shell_verify`: what the shell accepts satisfies `verify`;
   - `shell_grants`, `shell_grants_within_root`, `shell_attenuates_monotone`;
   - witnesses.
2. **Lean, code side** (`formal/authority-aeneas/Refinement.lean`, CI only, on the Aeneas
   extraction of the shipped `attn.rs`). Every extracted function returns `ok` of its `AuthCore`
   counterpart: no panic, no divergence, and the same value. Both directions, since these are
   equalities. On the extracted code this gives:
   - `rust_attenuates_monotone`;
   - `rust_links_ok`;
   - `rust_grants_within_root`: what the extracted checks grant is within the root's rights,
     scope and expiry;
   - witnesses.
3. **Verus** (second method, same file): attribute-style specs in `attn.rs`, erased in a normal
   build (`cfg(verus_keep_ghost)`), plus `lemma_attenuation_monotone`. Local:
   `verification results:: 25 verified, 0 errors`.

## Behaviour unchanged
`chain::equiv` (cargo test, local: 6 passed) compares the old checks, kept verbatim as references,
with the new path:
- `covers` on every pair of valid resources over {a,b,*} up to 5 bytes;
- 20 000 generated scope checks;
- all 256 x 256 rights pairs;
- 40 000 generated `check_attenuation` pairs, where all six outcomes are reached;
- 20 000 generated expiry/epoch scans;
- every binding case.

Scope of the equality: resources valid under `resource_is_valid` (`*` only as the last byte),
which `Capability::new` enforces; a request resource has no `*`. Every dos-authority test is
green (local).

## Mutants (`verif-inputs/authority/mutate.py`, one exact replacement each)
| Mutant | What it changes |
|---|---|
| `drop_rights_subset` | the rights subset check is dropped |
| `drop_expiry` | expiry is dropped from the liveness scan |
| `flip_attenuation_expiry` | the child-outlives-parent comparison is flipped |
| `skip_context_binding` | the parent-id binding is skipped |

- **Verus**, local: 4/4 killed, each with a postcondition failure.
- **Lean**: each must fail the refinement proof in CI. Gating is copied from FDK round 5:
  - a mutant is evaluated only with a clean base proof (`base_proof_ok`: build exit 0, no
    `sorry`, `no_holes.py` clean, axioms check);
  - its `Refinement.lean` must equal the base apart from the library rename;
  - its extraction must be clean;
  - its first error must be in its own `Refinement.lean` at a line where the base passes.
- **Local mock**: a hand-written guess of the Aeneas output, compiled against a mock of the
  Aeneas library. It gives a clean base and 4/4 kills. **It is not the CI result**: the real
  generated shapes may differ, and `Probe.lean` prints them.

## The 100/100 bar
| # | Point | Status |
|---|---|---|
| 1 | SPEC | MET: `Authority.lean` (existing) + `AuthCore` bridge, checked locally |
| 2 | REFINEMENT both directions | needs CI (equalities on the extraction) |
| 3 | SECOND METHOD | Verus 25 verified locally; needs CI |
| 4 | NO HOLES | model: 24 AuthCore theorems, standard axioms; Refinement axioms need CI. Shell faithfulness (`Faithful`, signatures, ids, store) is assumed, as in `Authority.lean` |
| 5 | BITES | Verus 4/4 locally; Aeneas 4/4 needs CI |
| 6 | NON-VACUOUS | witnesses in AuthCore and Refinement |
| 7 | GATED | branch protection (owner) |
| 8 | REPRODUCIBLE | one workflow, pinned tools |
| 9 | COMPOSED | not yet wired into `formal/stack` |
| 10 | INDEPENDENTLY REVIEWED | no red-team round yet |
