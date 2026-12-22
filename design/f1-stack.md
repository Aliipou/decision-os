# F1/F2: stack-wide specification of "No Unauthorized Effect"

**A proof is valid only for the exact implementation and assumptions it covers.** Everything
below is a statement about Lean models at named commits. None of it is a proof about the Rust
code. A model proof is never reported as an implementation proof (see the three independent
statuses in `status/f1-stack.md`).

## What was asked

One stack-wide spec in Lean of the end-to-end property No Unauthorized Effect. It must be
decomposed into one obligation per layer (FDK, Sluicegate chain, decision signing, PEP spend,
executor mediation, audit), with the top theorem proved from those obligations. Each obligation
must be shown satisfiable and non-vacuous, discharged by an existing model theorem where one
exists, and otherwise marked OPEN with the F3 task it needs.

## Files

| File | What | Checked with |
|---|---|---|
| `formal/stack/Stack.lean` | state machine, obligations, top theorem `Stack.no_unauthorized_effect`, demo instance, two necessity counterexamples | Lean 4.36.0, plain `lean`, standalone (CI `formal.yml` picks it up) |
| `formal/stack/Discharge.lean.in` | discharge of FDK, authority (dos-authority), PEP, persistence, fail-closed and audit obligations by the existing DOS models; composed theorem `StackDischarge.model_no_unauthorized_effect` | assembled, then Lean 4.36.0 |
| `formal/stack/Discharge.lean` | GENERATED: byte-for-byte concatenation of Stack.lean, CoreV2.lean, Authority.lean, Pep.lean, Audit.lean and Discharge.lean.in | Lean 4.36.0, standalone (CI) |
| `formal/stack/SgBridge.lean.in` | discharge of the authority obligation by the Sluicegate chain model (`chainOk_sound`) | assembled with FreedomKernel sources, then Lean 4.14.0 (local only) |
| `formal/stack/assemble.py` | the assembler; `--check` fails if Discharge.lean is stale | python |

## The four definitions the reviewer asked for

**(a) Real effect.** An `Ev.effect a o` event in the trace. Every action has a kind
(`Spec.kind : Act → EffectKind`): tool/API call, file write, command execution, external state
change. The theorem covers every effect event whatever its kind. An effect that never becomes
an event is outside the model. Closing that gap is exactly what complete mediation (b) has to
do.

**(b) Complete mediation.** This is not built into the transition relation. The environment
field `Impl.direct : Act → Bool` says which effects the agent can cause without the executor,
and the transition `direct` lets it do so. The obligation `Mediation` (`∀ a, direct a = false`)
is a hypothesis on the execution boundary. The model can only assume it. Task Q1 (the OS
boundary: sandboxing, broker, no ambient tool or network authority) must discharge it.
`Stack.without_mediation` is the concrete counterexample: with a direct path, a reachable trace
has an unauthorized effect.

**(c) Exactly-once spend.** The model covers the following:
- crash and restart (`crash`, store recovery `pRecover`);
- retry and replay (the same or any known decision presented any number of times);
- several PEP processes (`pid`) over one shared store;
- store faults (`Fault.storage`) and the other faults.

Each `spend` is one atomic step. That is the linearizability assumption on the store's
test-and-set, and it is part of the persistence/concurrency obligation. `PersistOblig` is the
other half: the spent set survives a crash.

Out of scope: several PEP instances with separate stores (multi-node, E2E-77), and a store that
loses a spent record outside the expiry rule.

"Exactly once" in the theorem: the effect's token has a granted spend before the effect
(`∃ pid t, spend pid d t none true ∈ pre`), and no other granted spend of that token exists
anywhere in the trace (`GrantedOnce`). An effect can also happen zero times: after a crash
between the audit entry and the effect, the executor never retries (at most once).

**(d) Audit completeness.** Three executor paths are modelled:
- `execWal`: the intent entry is written ahead, then the effect runs;
- `execCrashBeforeEffect`: an entry is written and no effect happens;
- `execAuditFail`: the effect runs, the audit write fails, and a reconciliation record
  (`Ev.recon`) is written. In the Rust code this corresponds to `dos-pep/src/audit.rs::intent`,
  `outcome` and `unknown_outcomes`.

The theorem states honestly: **effect ⇒ exactly one matching audit entry OR a recorded
reconciliation obligation**. If a crash falls between an effect and both of its records
(`execCrashWindow`), the effect has no record at all. Only the named hypothesis `CrashModel`
excludes that path.

## Cross-cutting obligations

- **Persistence/concurrency**: `PersistOblig` (durability across crash), plus the atomic
  `spend` step (linearizable test-and-set). Out of scope: separate stores per instance.
- **Serialization/canonicalization/hashing across languages**: `CanonOblig` requires that the
  executor's fingerprint (`Impl.fpExec`, the implementation's JCS + SHA-256) equals the spec
  fingerprint `Spec.fp`. `FpCR` (named hypothesis) requires that the fingerprint is collision
  resistant. The decision's signed bytes are abstracted as `Body`; their canonical encoding is
  inside `EufCma`.
- **Failure semantics**: `FailClosed` requires that a timeout, storage failure or crypto
  verification error yields DENY in the FDK, false in the authority check, and no grant in the
  PEP. `Stack.without_failclosed` is the concrete counterexample: a timed-out check that answers
  ALLOW leads to an effect on an illegitimate action.

## The state machine

States:
- Principal, Ownership, Consent (`Spec`);
- Legitimacy (event `legit a f v`);
- Authority (event `auth a cred t f ok`);
- Decision (signed `Body`: fingerprint, legitimacy, authority and overall verdicts, token id,
  expiry);
- Token (the PEP store `PSt`, `Held`);
- Execution (the `exec*` transitions);
- Effect, AuditEntry (event `audit` and log `LSt`), Reconciliation (`recon`).

Transitions: request, legitimacy check, authority check, sign, spend, tick (other store
operations), crash, execWal, execCrashBeforeEffect, execAuditFail, execCrashWindow, direct.

The adversary is symbolic (Dolev-Yao). It may request anything, choose any clock value and any
fault, and present any decision whose signature it knows. A known signature is either copied
from a signed decision in the trace or made with a key the adversary holds.

## Obligations and hypotheses

| Name | Layer | Kind |
|---|---|---|
| `FdkOblig` | FDK legitimacy | obligation |
| `AuthOblig` | Sluicegate / dos-authority chain | obligation |
| `KernelOblig` | decision signing (issuer) | obligation |
| `PepOblig` | PEP spend (verify, DENY absorbing, single use) | obligation |
| `PersistOblig` | persistence (exactly-once across crash) | obligation (cross-cutting) |
| `FailClosed` | failure semantics | obligation (cross-cutting) |
| `ExecOblig` | executor (fingerprint binding, once per token) | obligation |
| `Mediation` | execution boundary (E2E-56) | obligation, assumption until Q1 |
| `CanonOblig` | canonicalization across languages | obligation (cross-cutting) |
| `AuditOblig` | audit (append-only) | obligation |
| `EufCma` | signatures | named crypto hypothesis |
| `FpCR` | fingerprint hash | named crypto hypothesis |
| `CrashModel` | crash window | named crash hypothesis |

## Two approaches, and the choice

**A. One Lake package that imports every model.** Stack.lean would `import pep.Pep`,
`authority.Authority` and the others, and the Sluicegate models through a `require` on the
sluicegate repository.
- For: true reuse by import; no text is duplicated.
- Against, (1): CI checks every `formal/**/*.lean` on its own with plain `lean`, so any file
  with an import fails CI. The workflow would have to change.
- Against, (2): the Sluicegate FreedomKernel models are Lean 4.14. Under the pinned Lean 4.36
  they do not build: `decide_True` and `Option.map_some'` are gone, which we checked. A 4.36
  package cannot import 4.14 modules.
- Against, (3): `ChainBundle.lean` lives on an unmerged lab branch of a different repository,
  so a `require` would pin the stack to a private lab commit.
- Against, (4): `lake build` writes `.lake` build output, and the disk has under 2 GB free.

**B. A standalone abstract Stack.lean, plus assembled discharge files (chosen).**
- Stack.lean states the machine, the obligations and the top theorem against abstract layer
  interfaces. It is standalone, it is checked by CI as it stands, and it does not depend on
  any model.
- The discharge is built by a script that concatenates the existing model files byte for byte
  with a small hand-written discharge part. No proof is restated by hand, so the reused proofs
  cannot drift; `assemble.py --check` fails CI-style if the generated file is stale.
- The DOS discharge (`Discharge.lean`, 4.36) is committed and CI checks it like every formal
  file.
- The Sluicegate discharge is assembled from Stack.lean's specification part (sections 1-6,
  plain definitions that build under both 4.14 and 4.36), and Chain.lean and ChainBundle.lean
  copied as they stand. It is checked with Lean 4.14. Because it needs a sluicegate checkout,
  it is not committed or run in decision-os CI.
- Cost: Discharge.lean is large (4129 lines). The CI's per-file axiom printer prefixes every
  theorem with the first namespace (`Stack.`). Theorems from the other namespaces in the
  generated file are therefore not axiom-checked by that loop. The file prints the axioms of
  its own discharge theorems explicitly (see the status file).
- The legitimacy-verdict lattice is restated in Stack.lean (five values plus `permitting`).
  `StackDischarge.toPep`/`ofPep` prove it is the same lattice as `Pep.Verdict`: a bijection
  that preserves `permitting`.

B keeps the top-level spec free of any one model. The layers are interfaces, so the per-layer
F3 refinement tasks can each target one obligation.

## Modelling choices that limit what is proved

- The authority obligation is existential in the root. It needs: the leaf view grants the
  action, and some anchored root view contains the leaf view. The leaf view (`Impl.leaf`) is an
  abstraction function. Its faithfulness to the Rust capability is part of the F3 refinement of
  that layer, not of this proof.
- The fingerprint of the CoreV2 instance is the action id. CoreV2 consents bind to `a.id`.
  `FpCR` for that instance is a hypothesis, not a theorem.
- Facts (ownership, consent) are fixed for the duration of a trace. Revocation during a trace
  is out of scope at this level. CoreV2 handles it inside one evaluation.
- Time in the authority check is the time of the `auth` event, not the time of the effect.
  Expiry between the check and the effect is the token expiry's job (the PEP refuses expired
  tokens), and the stack theorem does not restate it.
- FDK here means the legitimacy semantics the repository models: CoreV2, ownership plus
  consent. The FDK repository's own `formal/Fdk.lean` (freedom-decision-kernel at 5de945ef) is
  not available locally and is not linked (E2E-07/08 stay OPEN). The baseline does not
  establish whether the FDK result is a PEP input in Rust (E2E-15 note).
- The Sluicegate discharge covers the bundle model of `dag.rs::validate_chain`, with rules as
  of sluicegate c3db4f0, at refine/aeneas-validate-chain@1cb4a93. It does not cover dag.rs on
  sluicegate main, which the reviewer reports differs (relabelled or shadowed parents).
