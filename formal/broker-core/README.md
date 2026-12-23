# formal/broker-core: the broker's pure decision core, checked twice

`crates/dos-broker/src/pure.rs` holds the two decisions of the effect broker with no I/O:

- `route(hits)`: `hits` are the indices of the connectors whose signed manifest declares the
  tool. None: `Defer` (unknown effect). One: `Run(i)`. Several: `Refuse`. Never `Forward`.
- `guard(root, home)`: identity chains (the directory's file identity first, then every
  ancestor's). `Allow` only if both are non-empty, no identity in the root's chain is the
  home's (the root is not the home and not inside it) and no identity in the home's chain is
  the root's (the home is not inside the root).

`route.rs` and `control.rs` only gather inputs (manifest name matching; opening handles and
reading volume serial + file index, or dev + ino) and act on the verdict. This crate compiles
that same file by `#[path]`, so the proofs are about the code the broker runs.

## Method 1: Verus (`.github/workflows/broker-refine.yml`, job `verus`)

Contracts are inline in `pure.rs` (`cfg(verus_keep_ghost)`, set only by the Verus driver;
cargo builds drop them). Proved, for all inputs (no bound):

- `route`: `!(r is Forward)`; `Defer` iff no hit; `Refuse` iff two or more; `Run(i)` iff
  exactly one, and then `i == hits[0]`.
- `guard`: `(r is Allow) == spec_guard_allows(root, home)` (both directions).
- `same`: `r == (a == b)` (both fields); `chain_contains`: `r == exists i. chain[i] == x`.
- No panic: Verus checks every index and arithmetic operation.

Trusted base: none in `pure.rs` (the job greps for `external_body`, `uninterp`, `assume`,
`admit`). Verus itself and its pinned toolchain are trusted.

## Method 2: Kani, not Aeneas

Aeneas + a Lean spec was the other option. Not chosen here: it needs a pinned Charon/Aeneas
build plus the Aeneas Lean library with Mathlib in CI (hours per cold run), and the closest
prior attempt (sluicegate `refine/aeneas-validate-chain`) is still at extraction only
(its `status/REFINEMENT_AENEAS.md`: "NOT DONE"). This branch can only be checked in CI. Kani is
already pinned in this repo (`formal.yml`, 0.68.0), so the second method is the Kani harnesses
in `pure.rs` (`cfg(kani)`): bounded (chains and hit lists of length <= 3, all u64 values),
the same properties as above stated independently, plus absence of panics.

## Mutants (each must fail the proofs; they run only after the clean base passed)

`scripts/broker_mutate.sh <name>` (each pattern must match exactly once):

| mutant | where | must be killed by |
|---|---|---|
| `unknown_to_forward` | `route`: no hit returns `Forward` | Verus, Kani |
| `no_ancestor_walk` | `guard`: only the two heads are compared | Verus, Kani |
| `identity_index_only` | `same`: the file index only, not the volume | Verus, Kani |
| `path_text_compare` | `control.rs` (I/O): identities hashed from canonical path text, UNC accepted | RT test `rt_cee_fix1_control_spelling` (Windows) |

A mutant counts as killed only on a verification (or test) failure, never on a build error.

## Not covered

The I/O layer is not proved: that canonicalize / `Dir::open_ambient_dir` / the by-handle
metadata return the true identity, that the ancestor walk reaches the volume root, and the
window between reading the root path's identity and the effect. These are tested
(`cee_control_plane`, `rt_cee_fix1_control_spelling`, the path-text mutant), not proved.
`tests/refine_broker_equiv.rs` checks that the core decides exactly what the pre-split code
(e1b0a58) decided, on generated inputs (the core also refuses an empty chain, which the old
code never built).
