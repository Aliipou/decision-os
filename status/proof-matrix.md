# Proof matrix: what is proved, at which level, and what is left

Base: `rust/integrate` @ ad3bda0. Written 2026-12-25 with `formal/stack/Closed.lean`.

Three levels. MODEL: a Lean theorem about a definition. LINK: how the shipped Rust is tied to that
definition. TOP: the layer is used in `StackClosed.closed_no_unauthorized_effect`.

| Layer | MODEL | LINK to the Rust code | TOP |
|---|---|---|---|
| Canonical JSON, fingerprint | proved here: `Canon.jcs_eq_iff`, `binding_determines_action` | tested here: escaping on all 1,111,998 characters; 6000 whole values. Not a proof for whole values | yes |
| Kernel (mint) | proved here: `mint_spec`, `kernel_closed` | tested here: 5425 rows, complete for the verdicts of up to two extra evaluators and the time boundaries. Not a proof | yes |
| Executor | proved here: `exec_closed`; `transformed_escapes` limits it | `refusals.rs`, `lean_mint.rs` (the kernel signs no transformed payload) | yes |
| Mediation | proved here from eleven facts about the deployment: `mediation_closed` | the facts are properties of a machine; PR #37 enforces some of them for tool processes | yes |
| PEP decision table | `Pep`, `PepDurable`, `pep_oblig` | `refine/pep`: Verus 20 verified, 15/15 mutants. Aeneas proof: round 7 fixed the last error, no green CI run recorded | model only |
| Authority chain | `Authority`, `auth_dos_oblig` | `refine/authority`: Verus 25 verified. Aeneas proof: no green CI run recorded | model only |
| Audit chain | `Audit`, `audit_oblig`, `journal_chain_anchor` | `refine/audit`: written, CI not yet run | model only |
| Legitimacy (CoreV2) | `fdk_core_oblig` | `refine/fdk` (not in this checkout) | model only |
| Spent store on disk | `persist_model` | `refine/trace-spentstore`: trace validation. A-ATOM, A-DUR (fsync, rename) are assumptions | model only |
| Policy (`dos-decision`) | none | vectors only. E-CLOSED-1 item 3 is a hole in it | no |
| Gateway, MCP and model proxies | none | vectors and tests | no |
| `dos-cell` (second lock for irreversible effects, D-09; not wired in) | proved here: `Cell`, `Principles` | `allowed`: proved on the machine code for all inputs. The rest: tests and mutants. Shell (`main.rs`): TESTED on Linux only, `tests/shell.rs` (run 52448380257 at 509df84), `tests/rv53_shell.rs` and `tests/hardening.rs` (review rv53 round). One kernel per log is the named assumption A-ONE-KERNEL of `Cell.lean`, enforced by an exclusive `flock` on the log | separate from the stack |

## What the top theorem still assumes

| Name | Meaning | Can it be proved? |
|---|---|---|
| `EufCma` | Ed25519 signatures are not forged | no: a cryptographic assumption |
| `FpNoCollision`, `JNoCollision` | no SHA-256 collision occurs in the run | no. `Canon.binding_determines_action` shows that nothing else can cause a fingerprint clash |
| `TokNoRepeat` | no two of the kernel's 128-bit random tokens are equal | no: a probability statement |
| `NoLateRemote` | an effect stops when its process dies | no in general: a property of the remote service |
| `Bypass.Holds` (11 facts) | the deployment | each one can be checked on the machine; `every_fact_is_needed` shows none can be dropped |
| A-NUM | `write_number` gives different numbers different texts | yes, open: needs a proof of shortest round-trip printing |
| compiler, OS kernel, hardware, `ed25519-dalek`, `sha2` | correct | outside this repository |

## Checks

```
python3 formal/stack/assemble.py --check
bash scripts/proof-gates/lean-axiom-gate.sh --floors formal/theorem-floors.txt --allowlist formal/axiom-allowlist.txt --all formal
python3 formal/stack/closed_mutants.py            # 21 mutants of the new proofs
bash verif/closed-refine/gen.sh --check           # tables = what the Lean definitions compute
cargo test -p dos-core --test lean_canon -p dos-kernel --test lean_mint
```

## What is left, in order

1. Get `refine/pep`, `refine/authority`, `refine/audit` green in CI. They need Aeneas and Verus,
   which this work did not have.
2. F3-composition: replace the `Pep`, `Authority`, `Audit` models in `closedImpl` by the extracted
   functions. After that the theorem speaks about the Rust code of those three layers.
3. Kernel and canonicalization: extract `Kernel::decide_in_context` and `write_string` /
   `write_value` with Aeneas and prove them equal to `mint` and `Canon.jcs`. The statements are
   ready: the definitions here follow the Rust line by line.
4. Policy: a model of `dos_decision::evaluate`, with `Bypass.Holds .sound` as its obligation.
5. A-NUM.

Not run for this file: an independent red team and a verifier (CLAUDE.md steps 3 and 5).
