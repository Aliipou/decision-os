# Agent execution contract

Every agent that takes a task from `TASK_REGISTRY.yaml` works under this contract. Sources:
- AGENT-BRIEF (2026-12-16 session);
- `CLAUDE.md`;
- `docs/PROJECT.md` §2;
- the owner brief (todonow.md, lines 1163-1234).

## Core rule

An agent may investigate a claim and report a finding. **No claim moves to PROVED, MODEL_CHECKED or TESTED on an agent's word.** A status changes only when reproducible evidence is entered in `EVIDENCE_REGISTRY.md`. That evidence is one of:
- a CI run URL that anyone with repo access can open;
- or a committed artifact (path@commit) that names the exact command, the tool version and the exit code.

The status change itself is made by the lead or a verifier, never by the agent that did the work.

## Before starting

1. Read the task entry: `base_commit`, `branch`, `baseline`, `scope.files`, `change_policy` and `stop_conditions`.
2. Work in your own worktree and branch off `base_commit`. Record `git rev-parse HEAD`.
3. Reproduce the `baseline` first and quote the output. If the baseline does not match the registry, stop and report the difference. Do not continue on a different baseline.

## While working

- **audit_only** tasks:
  - change no product code, test, spec or vector;
  - output is findings with file:line references, plus command output;
  - a suspected bug may be shown by a **new** failing test file, committed separately and marked as a repro.
- **remediate** tasks:
  - start only from a confirmed audit finding;
  - write the test first and show it fail, then fix;
  - each repro stays as a permanent test.
- Never:
  - edit `oracle/`, `.claude/`, `docs/agents/`, `CLAUDE.md`, `RUST_REWRITE.md` or the gate scripts;
  - edit existing tests, `spec/`, conformance vectors or findings to get green;
  - skip or delete tests, or remove assertions.
- Stay inside `scope.files`. No unrelated refactoring, and no public API change unless the task names it.
- Inspect before you modify. A change to an invariant, a theorem or the wire format goes to `ESCALATION.md` first, and work stops on that item.
- Build environment (Windows): use the toolchain, `CARGO_TARGET_DIR`, job limits and memory and disk rules in AGENT-BRIEF.
  - Build one crate at a time.
  - On os error 1455 or 112, reduce the load. Do not loop.

## Stop conditions (always, in addition to the task's own)

- An S0 finding.
- The oracle and the Rust code disagree on a security case.
- An invariant does not map.
- Three fix rounds pass without an independent APPROVE.
- The evidence the task needs is unreachable (private or 404 repo, CI blocked by billing). Report it and do not guess.

## Delivering

- Commit locally on the task branch. Do not push, open PRs or publish to any public repo; the lead does that after review.
- Final report:
  - commit hashes;
  - every command run, with its exit code and the quoted output (never counts from memory);
  - the evidence files named in the task;
  - what was NOT done;
  - open owner questions.
- Label local-only evidence `(local, unpushed)`.
- Where two sources conflict, report both. The item stays at most PARTIALLY_VERIFIED.
- Update `status/<task>.md`, `docs/PROJECT.md` and `ESCALATION.md` as AGENT-BRIEF requires.
- Propose registry status changes in the report. Do not apply them.

## Acceptance by the lead

A new, independent verifier re-runs the task's `commands` on the reported commit and compares the output.
- Only if the output matches does the lead register the evidence (EV-nn) and update the claim's status in `ASSURANCE_BASELINE.md`.
- A mismatch sends the task back with status TODO.
