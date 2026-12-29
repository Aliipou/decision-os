# F3-AUDIT status (branch refine/audit)

Design: design/refine-audit.md. Workflow: .github/workflows/refine-audit.yml (`bash -eo pipefail`).

## Round 1 (2026-12-23): local evidence, CI not yet run

- Rust: `crates/dos-audit/src/chain.rs` (pure core), called by `entry.rs` (`hashed`) and
  `verify.rs` (`link`, `anchor_check`, `finish`); check order unchanged. All existing dos-audit
  tests pass; the new `chain_equiv` test: 160 cases agree, every outcome occurs.
- Lean, pure: `AuditLines.lean` checked locally on Lean 4.36.0, 0 errors; 20/20 theorems with
  standard axioms only (`check_axioms.py`, which also reads wrapped axiom lists).
- Lean, extraction: `Refinement.lean` checked against a LOCAL MOCK (a hand-written guess of the
  Aeneas output and a stub library, never shipped). 0 errors; the only non-standard axioms are the
  mock's two stand-ins (its `scalar_tac` and `loop.spec_decr_nat`). The real extraction's shapes
  are unknown until CI: the Probe step prints them.
- Verus: not run locally (no Verus on this machine); CI is the first run.
- Mutants: 11, each applies exactly once (`mutate.py`).

## The 10-point bar

| # | item | state |
|---|---|---|
| 1-2 | both directions, real code | written; awaiting CI (Aeneas, Verus) |
| 3 | no panic/divergence | `check_chain_total` (Lean); Verus proves no overflow and in-bounds indexing |
| 4 | mutants break both proofs | 11 mutants; awaiting CI |
| 5 | non-vacuity | witnesses in AuditLines.lean and Refinement.lean; chain_equiv covers every outcome |
| 6 | axioms | checker in CI; local pure part standard only |
| 9 | composed | not yet: F1's audit obligations can now cite `check_chain_*` |
| 10 | independent review | not yet |

## Round 2 (2026-12-26 .. 12-29): local evidence; CI run linked in the PR

Branch merges #45 (fix/audit-append-rollback, still OPEN): merge #45 first.

Local, Windows, same Verus release as CI (0.2026.12.20.7c69201, toolchain 1.100.1), chain.rs as a
standalone crate (it has no dependencies; CI runs it inside the real dos-audit crate):
- base: `verification results:: 37 verified, 0 errors`
- mutants (verif/audit-refine/mutate.py, 17 = 11 round 1 + 6 new), counted after the clean base:
  17/17 killed, each by a verification error (not a compile error)
- the round-1 CI failure (run 51837678010: `step`'s ensures compared `&H` with `H`; and
  `linked_from` lacked `computed.is_some()`, which made `lemma_linked_is_accepted` false) is fixed

Lean 4.36.0, formal/refine/audit/AuditRefine.lean (assembled; `assemble.py --check` up to date):
- `lean` exit 0, 0 errors
- repo axiom gate (`scripts/proof-gates/lean-axiom-gate.sh --floor 1`): `theorems=170 result=pass`
  (standard axioms only, leanchecker replay); floor 170 added to formal/theorem-floors.txt
- mutants.py: base checks, 5/5 killed

Rust (`cargo +1.96.0-x86_64-pc-windows-gnu`, -p dos-audit): test exit 0 (all suites ok, incl.
rollback_tests, chain_equiv), clippy --all-targets -D warnings exit 0, fmt --check exit 0.

Kani: harnesses written (src/kani_proofs.rs); Kani has no Windows build, so first run is CI.
Aeneas: OPEN, job non-gating (see design/refine-audit.md, round 2).

| layer claim | status |
|---|---|
| verify accepts iff linked (seq = index from 0, prev = head, hash = computed) | REFINED (Verus, shipped chain.rs) once CI is green; locally verified |
| append preserves the invariant; sink head = verifier head | REFINED (Verus: lemma_append_preserves, lemma_tail_is_head on tail_head called by scan_tail) |
| failed rollback poisons; poisoned = no further append | REFINED for the decision functions (Verus); the call sites in append_locked: TESTED |
| truncation / reordering rejected (anchor) | REFINED (lemma_truncation_rejected, lemma_reorder_rejected) |
| code contract -> F1 AuditOblig | PROVED in Lean under A-ROLLBACK (audit_oblig_code); Verus-spec -> Lean transcription: by reading |
| byte encoding of one entry | Kani written, NOT RUN until CI |

### CI on 7d80605 (PR #55)

refine-audit run 52410258863 (and 52413825376 on de63e8e):
- verus: `verification results:: 37 verified, 0 errors` on the real crate; mutants 17/17 KILLED
  (counted after the clean base in the same run)
- link: `assemble.py --check` up to date; axiom gate `theorems=170 floor=170 result=pass`;
  Lean link mutants 5/5 killed
- model, tests: success
- aeneas (non-gating): Aeneas internal error "Found an already registered mapping: abs@37 ->
  borrow@4" on check_chain, as in round 1: Aeneas route OPEN
- kani: cancelled at the 90-min job timeout inside `entry_line_roundtrip` (symbolic seq through
  the shortest-double formatter). Round 3: that harness now fixes seq (every safe seq is covered
  by `seq_encode_decode_roundtrip`), and each harness runs alone with a 20-min limit.
- rust-strict on 7d80605 failed the advisory guard (aeneas job lacked the fiat RUSTFLAGS): fixed
  in de63e8e. rust-strict / oracle dosmin on de63e8e: macOS jobs "not acquired by Runner"
  (infrastructure), all other jobs green.

### Proof target = shipped blob

`verif/audit-refine/proof_target.py` records the git blob SHA of every proved file
(`proof-target.txt`; chain.rs `083e38830a57a0732c53087627df7ffb81cfcc0a`, the blob Verus verified
in run 52410258863) and the verus job fails if a file differs. The workflow also runs on pushes
to rust/integrate touching these paths, so after the merge the same check runs on the SHIPPED
blobs: proof target SHA == shipped SHA becomes a CI fact, not a claim. Before the merge
rust/integrate has no chain.rs (the core is new in this PR), so nothing on rust/integrate is
REFINED yet.
