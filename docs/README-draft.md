# Decision OS + Sluicegate: a containment kernel for AI agent actions

*Draft of the top-level README (ws/docs, 2026-12-15). It does not replace `README.md` until
the owner accepts it and the merged state matches every claim below.*

Decision OS is an AI governance project built as software. It sits between AI agents and the
tools they use (MCP servers, model APIs, files, HTTP) and decides, for each proposed action,
whether it may happen: **ALLOW**, **LIMIT** (run a minimised payload), **CONTAIN** (run in a
sandbox), **DEFER** (wait for the people affected) or **DENY**. Its kernel, Sluicegate, holds
the rules; the executor runs an effect only on a signed permitting decision, once, after
writing it to a tamper-evident log.

The rules come from one idea: people own themselves and their property, and an agent may act
only on what its owner explicitly delegated. The project's claim is **containment**: agent
effects stay within delegated authority. It makes no claim about agent values.

## Trust model

| party | trusted for | not trusted for |
|---|---|---|
| The model / agent | nothing. It may propose actions | permitting anything, asserting facts that decide a verdict, approving its own rules |
| The kernel (Sluicegate) and PEP | deciding the decidable fragment from signed inputs, failing closed | judging coercion, fairness, capacity or intent |
| The resource owner | granting, narrowing and revoking authority over their own resources | anyone else's resources |
| The operator of an installation | running the software | overriding an owner's grants or consent; relaxing enforcement in any mode (E41, planned D) |
| Approvers / arbiters | answering DEFER for the parties that appointed them (E38, planned B/D) | deciding a conflict they are a party to |
| Crypto and stores | Ed25519 `verify_strict`, SHA-256; stores answer honestly or fail (refusal on error) | n/a: their failure modes are listed in [`../formal/README.md`](../formal/README.md) |

Everything that is not machine-checkable is listed in [`ASSUMPTIONS.md`](ASSUMPTIONS.md),
with what breaks if it is false.

## How to run

Rust, from the repository root (Linux CI is authoritative; Windows needs the GNU toolchain,
see [`PROJECT.md`](PROJECT.md) section 2.3):

```text
cargo build --release -p dos-cli
decision-os install --dry-run              # show how MCP client configs would be wrapped
decision-os install                         # wrap every stdio MCP server behind the gateway
decision-os approvals                       # list pending asks
decision-os approve <id> | deny <id>        # answer one ask (single use, bound to the call)
decision-os audit verify <log> --key <pubkey-hex>
decision-os uninstall                       # restore client configs byte for byte
```

Run the checks:

```text
cargo test --workspace --locked             # CI: rust-strict.yml job test
lean formal/pep/Pep.lean                    # CI: formal.yml job lean (all formal/**/*.lean)
cargo kani -p dos-core; cargo kani -p dos-authority   # CI: formal.yml job kani
```

## Evidence

Every enforcement claim links the test, proof or CI job that backs it, or is marked planned
with its workstream (A-G, listed in [`AXIOM_TABLE.md`](AXIOM_TABLE.md)). Only merged work on
`rust/integrate` is cited.

| claim | evidence |
|---|---|
| ALLOW needs a grant; constraint inputs only lower a verdict | [`Pep.lean`](../formal/pep/Pep.lean) `final_allow_needs_authority` `final_rank_evaluator`; [`props.rs`](../crates/dos-pep/tests/props.rs) `effect_runs_only_if_every_input_permits` |
| DENY absorbs; verdicts combine by meet | [`Verdict.lean`](../formal/audit/Verdict.lean) `deny_absorbs`; Kani [`verdict.rs`](../crates/dos-core/src/verdict.rs) `deny_is_absorbing`; CI [`formal.yml`](../.github/workflows/formal.yml) |
| Delegation never amplifies | [`Authority.lean`](../formal/authority/Authority.lean) `grants_within_root`; Kani [`chain.rs`](../crates/dos-authority/src/chain.rs) `rights_subset_does_not_amplify` |
| Revoked, expired or stale links invalidate a chain | [`Authority.lean`](../formal/authority/Authority.lean) `revoked_chain_invalid` `expired_chain_invalid`; [`chain.rs`](../crates/dos-authority/tests/chain.rs) `sg1_revoked_leaf_middle_and_root_each_refuse` |
| Machine trust anchors are refused; chains stay in the owner's domain | [`Authority.lean`](../formal/authority/Authority.lean) `machine_anchor_refused` `owned_chain_within_domain`; [`owner_domain.rs`](../crates/dos-authority/tests/owner_domain.rs) `machine_anchor_is_refused` |
| A decision runs at most once, also under concurrency | [`Pep.lean`](../formal/pep/Pep.lean) `second_spend_refused`; [`props.rs`](../crates/dos-pep/tests/props.rs) `sixteen_threads_one_decision_exactly_one_effect` |
| The audit log shows edits, reordering and forks; tail truncation only against the anchor, which today sits next to the log (an attacker who rewrites both is not detected) | [`Audit.lean`](../formal/audit/Audit.lean) `fork_free` `truncation_visible`; [`audit.rs`](../crates/dos-audit/tests/audit.rs) `edit_field_detected` `tail_truncation_needs_anchor` |
| Truncation detected against an anchor on a separate host (E10 AnchorSink) | planned (PR #12) |
| No audit write, no effect (gateway and shipped binary) | [`proxy.rs`](../crates/dos-exec/tests/proxy.rs) `audit_failure_refuses_before_the_effect`; [`e2e.rs`](../crates/dos-cli/tests/e2e.rs) `proxy_fails_closed_when_the_audit_log_is_unusable` |
| Unanswered asks are refused; one approval releases one call | [`proxy.rs`](../crates/dos-exec/tests/proxy.rs) `ask_times_out`; [`redteam_gateway.rs`](../crates/dos-gateway/tests/redteam_gateway.rs) `rt_fail_one_approval_releases_one_call` |
| The trusted path: PEP and delegation chains on the shipped binary; the model never permits | planned (D), open PR #17 |
| Holder-only immediate revocation beating minted-unspent tokens | planned (A) |
| Consent v2: WYSIWYS approval text, consent records, waivable vs inalienable rights | planned (B) |
| E36 veto list, reversibility classes, unknown effect gives DEFER | planned (C) |
| No superuser: k-of-n minter, no break-glass, no mode relaxes enforcement | planned (D) |
| Write-ahead audit, owner-held replicas | planned (E) |
| Ownership registry with provenance and disputed states | planned (F) |
| Closed axiom core, amendment gate, constitution-hash handshake | planned (G) |
| Formal Core v2 decision semantics (TD3, TD8, TD9) | planned (PR #14), which now includes PR #25 |

## Status (measured on `rust/integrate` 7c82417)

- 14 Rust crates; 629 of 634 tests pass on Windows (5 environment failures that pass in Linux
  CI); 68 Lean theorems in 4 files with standard axioms only; 20 Kani harnesses; 795
  conformance vector files. Source: [`PROJECT.md`](PROJECT.md), sections 3-6.
- The shipped `decision-os` binary uses the gateway policy, executor and audit log. The PEP
  and delegation crates are proved and tested but **not yet on the shipped path** (planned D).
- The gateway still trusts server-provided tool hints and has an `observe` mode that logs
  instead of enforcing; both are being removed (open PR #16; E41).
- Open owner decisions: [`../ESCALATION.md`](../ESCALATION.md).

## Limits

The kernel decides a fragment. It cannot detect coercion, deception or incapacity behind a
valid signature; cannot decide economic predicates (related-party deals, fair prices) without
an accountable attestation; cannot prevent collusion between agents of different owners that
stays within each grant; cannot verify that a key holder is a free human; and its proofs are
about models, linked to the code by tests, vectors and bounded checks, not by a refinement
proof. See the three worked scenarios in [`vision/SCENARIOS.md`](vision/SCENARIOS.md).

## Theory and normative layer

The rules derive from a book that grounds liberty in three theological axioms (A0). No code or
proof uses them; the core is A0-free and can be accepted on religious, natural-rights or
contractarian grounds ([`AXIOM_TABLE.md`](AXIOM_TABLE.md)). Where the stack departs from the
book, [`DEVIATIONS.md`](DEVIATIONS.md) says so. The vision pack is in [`vision/`](vision/README.md).

## Claims we make and do not make

We say: **contained** (agent effects stay within delegated authority, for the checked
fragment); **relative consistency** of the formal model (if Lean's logic is consistent, the
modelled rules do not contradict each other); **decidable safety fragment**. We do not say
the system or theory is finished or gap-free, that it solves general AI, or that agents are
made good. These rules are checked by `tests/docs/test_claims.py`: forbidden wording, every
evidence link resolves, every named theorem or test exists in the linked file, and every
evidence cell has a link or a `planned (X)` marker.

## License

Apache-2.0 for the code. The theory documents' license is an owner decision (open).
