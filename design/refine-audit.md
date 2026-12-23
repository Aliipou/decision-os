# F3-AUDIT: the audit chain's code refines formal/audit/Audit.lean

Same method as F3-PEP (design/refine-pep.md): one small pure core in the shipped crate, proved
twice (Aeneas/Lean and Verus), every mutant must break both, gated on a clean base proof.

## What is proved

`crates/dos-audit/src/chain.rs`, called by the shipped code:

| function | shipped caller | what it decides |
|---|---|---|
| `hashed(key)` | `entry::hash_of`, `legacy_hash_of` | the entry hash covers every field except `entry_hash` |
| `link(i, prev, line)` | `verify::verify_line` | seq = index, prev_hash = head, stored hash = hash of the fields (in that order) |
| `anchor_check(i, hash, anchor, hit)` | `verify::verify_bytes` | the anchored entry carries the anchored hash |
| `finish(anchor, hit, n)` | `verify::verify_bytes` | an anchored log contains the anchored entry |
| `step`, `check_chain` | (proof object) | the walk: `link` then `anchor_check` per line, `finish` at the end |

`check_chain` is `verify_bytes`' loop without parsing and signatures. The `chain_equiv` test
pins the two together on signed logs and 40 tamperings times 4 anchors: on acceptance and on every
chain refusal (seq, prev_hash, entry_hash, anchor, truncation) they agree exactly, and every
outcome occurs.

Lean (`verif/audit-refine`):
- `Refinement.lean`, about the extraction: `hashed_covers`, `link_eq`, `anchor_check_eq`,
  `step_eq`, `finish_eq`, `check_chain_eq` (the loop IS `AuditLines.runM`, never panics or
  diverges), then `check_chain_accepts_iff_valid`, `check_chain_fork_free`,
  `check_chain_anchor_binds`, and witnesses run on the extracted code.
- `AuditLines.lean`, pure Lean: `accepts_iff_valid` (the walk accepts a strict log iff its entries
  are `Audit.Valid`), `accepted_fork_free`, `accepted_anchor_binds`, `run_anchor`, witnesses.

Verus (`chain.rs`, `cfg(verus_keep_ghost)`): each function `ensures` its spec (`link_spec`,
`anchor_spec`, `finish_spec`, `step_spec`, `run_spec`); lemmas `lemma_accepted_is_linked`,
`lemma_linked_is_accepted`, `lemma_anchor_present`.

## Hypotheses (the trusted base)

- `Digest::same` is equality (`Lawful` in Lean, the trait spec in Verus). Shipped: `==` on the
  hex string.
- `HashOK`: a line's computed hash is `M.h seq prev body`. The code computes SHA-256 over the JCS
  of the fields `hashed` selects; `hashed_covers` proves that selection is every field except
  `entry_hash` (so seq, prev_hash and the body), which is what makes the hash a function of
  exactly those. SHA-256 and JCS themselves are not modelled.
- `NoCollision` (per log, Audit.lean; the shape of F1's `JNoCollision`) for fork_free and
  anchor_binds. It is a hypothesis about the hash, not a property of the code.
- `Strict`: strict mode (`legacy_ok = false`). Compat mode accepts the oracle's ASCII-escaped
  hash as a second hash function; the theorems are about strict logs.

Not covered: JSON parsing, canonical form, signatures, I/O and locking (tests: the rest of the
dos-audit suite).

## Mutants (verif/audit-refine/mutate.py)

The three named: `drop_prev_check`, `hash_skips_seq`, `seq_off_by_one`. And: `hash_skips_prev`,
`hash_skips_body`, `drop_seq_check`, `drop_hash_check`, `anchor_hash_ignored`,
`no_truncation_check`, `walk_starts_at_one`, `walk_skips_last`.
