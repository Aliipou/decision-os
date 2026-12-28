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

## Round 2 (2026-12-26): append, tail head, poisoning, the F1 link, Kani

The gating refinement is now Verus (it runs locally on the pinned release and in CI); the Aeneas
job is non-gating until its extraction of `check_chain`'s loop works (Aeneas internal error
"Found an already registered mapping", CI run 51837678010) and Refinement.lean is redone against
the real extraction (it was written against a mock). Status of the Aeneas route: OPEN.

The branch merges `fix/audit-append-rollback` (#45, the poison flag): merge #45 first.

New in `chain.rs`, called by `sink.rs`:

| function | shipped caller | what it decides |
|---|---|---|
| `tail_head(genesis, last, before)` | `sink::scan_tail` (via `head_state`) | the head an append continues: first line seq 0 on genesis, last line chained to the one before, next seq = last + 1 (refuses at `u64::MAX`) |
| `may_append(poisoned)` | `FileSink::append_locked` | a poisoned sink refuses |
| `poisoned_after_failure(poisoned, rolled_back)` | `FileSink::append_locked` | a failed rollback poisons; the flag is never cleared |

Verus lemmas (spec level, about `run_spec`, the walk `check_chain` and `verify_bytes` run):
- `lemma_tail_is_head`: on an accepted log the sink's head is the verifier's (next seq = number
  of entries, last hash = `head_at`); so the sink writes seq = length, prev_hash = head.
- `lemma_append_preserves`: the verifier accepts (anchored or not) the log plus the appended
  line, and the new head is its hash.
- `lemma_reorder_rejected`: in two accepted logs a line sits at one index only (its seq).
- `lemma_truncation_rejected`: accepted against anchor (k, h): more than k entries, entry k is h.
- `lemma_poison_final`, `lemma_at_most_one_orphan`: over any sequence of append I/O outcomes,
  once poisoned nothing is written or reported Ok; from a fresh sink the log holds the Ok appends
  plus at most one entry whose append reported Err.

Seq numbering, exactly: the first entry has seq 0 (prev_hash = 64 zeros) and entry i has seq i:
strictly increasing by one FROM 0, not from 1.

Lean link (`formal/refine/audit/AuditRefine.lean`, assembled verbatim from Stack.lean, Audit.lean,
AuditLines.lean and `AuditRefine.lean.in`; checked by formal.yml's axiom gate, floor 170):
`audit_verify_sound`, `audit_verify_complete`, `audit_verify_anchor`, `audit_append_ensures`,
`audit_tail_is_head`, `sink_write_ok/err`, `sink_poisoned_refuses`, `sink_at_most_one_orphan`,
`audit_oblig_code` (F1 `Stack.AuditOblig` for the code's sink under A-ROLLBACK, via
`auditOblig_iff`), `audit_oblig_needs_rollback`. The hash mapping (the model's hash is coarser)
is stated exactly in the file's header. The Lean definitions transcribe the Verus specs; that
step is checked by reading (trusted), which the Aeneas route would remove.

Kani (`src/kani_proofs.rs`): seq encode/decode round trip and refusal above 2^53-1,
`seq_field` only returns safe integers, `parse_tail_line` never panics on 0..6 arbitrary bytes,
JCS round trip of one entry (seq < 1000, one-char body). Written; not yet run (CI blocked).

Not covered by a proof: JSON parsing/JCS in general (Kani bounded only), SHA-256, Ed25519, file
I/O, locking, that `append_locked` calls the core at the right point (tests: rollback_tests,
crash_points, chain_equiv), that `AtomicBool` is only ever stored `true` (code review; one store).
