# Decision OS: project guide

Measured on 2026-12-30 on `rust/integrate` @ `40b281a`, the default branch. The laptop
numbers in section 4.2 are older and carry their own date. Every number was measured by a command in
the last section or read from the CI run named next to it. Where something was not measured, the text says so.

## 1. What this is

Decision OS is security infrastructure for AI agents. A Rust core signs a decision that is
bound to the exact action, enforces one-time tokens, and keeps a tamper-evident audit log.
A gateway sits in front of every MCP server and model API and sends each tool call
through that core.

The design rule comes from the theory this project started from: constraints can only
narrow authority, never grant it. A check may refuse. Only an explicit, signed, auditable
grant may allow. Everything that needs judgment (is this coercive, is this deceptive)
stays outside the trusted core and can only veto.

```
identity -> evaluators (veto only) -> authority (the grant) -> PEP: verify, bind, expire,
revoke, spend once, audit, then run the effect
```

The Python implementations (`oracle/`) are frozen. They are the reference the Rust code is
checked against, and they are never shipped again.

## 2. The guideline

### 2.1 Rules that never change
1. Never edit `oracle/`, `.claude/`, `docs/agents/`, `CLAUDE.md`, `RUST_REWRITE.md` or the
   gate scripts.
2. Never edit an existing conformance vector or finding. Add new files.
3. Never skip or delete a test to get green.
4. No `unsafe`, `unwrap`, `expect` or `panic!` in `dos-core` or `dos-pep`. Ed25519 is
   `verify_strict` everywhere.
5. Time is a parameter. The core reads no clock and does no I/O.
6. Never say something works without pasting the command output.
7. A change to an invariant, a theorem or the wire format needs an entry in
   `ESCALATION.md` first.

### 2.2 How one task runs
1. `design/<task>.md`: goal, two approaches and the choice, failure modes (each must
   refuse), test plan.
2. Implementer: tests first, see them fail, then code, then `status/<task>.md` with
   evidence.
3. Red team, a new agent: attacks the change and writes failing tests for what it finds
   (`findings/<task>.md`).
4. Implementer fixes every finding. Each repro stays as a permanent test.
5. Verifier, a new agent: re-runs everything and says APPROVE or CHANGES.
6. Merge only on APPROVE, green gates and no open S0 or S1.

### 2.3 Build and test on this machine (Windows, no MSVC)
```
export PATH="/c/TDM-GCC-64/bin:/c/TDM-GCC-64/x86_64-w64-mingw32/bin:/usr/bin:$PATH"
export CFLAGS="-D_WIN32_WINNT=0x0A00 -DWINVER=0x0A00"
cargo +1.96.0-x86_64-pc-windows-gnu test --workspace --no-fail-fast
```
Linux is only checked in CI. There is no Python, Docker or WSL here, so the oracle
cross-checks run in CI only.

## 3. The parts

Code lines are non-blank, non-comment lines outside `#[cfg(test)]` and Kani blocks. Test lines are
the Rust files under `tests/`. The last column counts `#[test]` functions in the crate.

| Crate | Role | Code | Test lines | Test functions |
|---|---|---:|---:|---:|
| `dos-core` | canonical form (JCS), fingerprint, verdict lattice, Ed25519 | 1,038 | 2,517 | 129 |
| `dos-pep` | policy enforcement point: verify, bind, expire, spend once, audit, run | 581 | 2,347 | 61 |
| `dos-kernel` | mints the signed decision for one action | 311 | 813 | 16 |
| `dos-authority` | signed capabilities, attenuation, delegation, builtin PDP | 1,030 | 2,645 | 129 |
| `dos-audit` | hash-chained, signed audit log, verifier, anchors | 926 | 3,267 | 97 |
| `dos-store` | one-time spend of token ids (memory, file, sqlite), durable clock mark | 1,015 | 1,522 | 53 |
| `dos-consent` | consent v2: bound records, disclosure, capacity, revocation, fraud, duress | 1,404 | 1,604 | 28 |
| `dos-decision` | gateway policy: TOML rules, profiles, learned choices | 2,116 | 494 | 32 |
| `dos-exec` | stdio MCP proxy that gates every `tools/call` | 1,510 | 1,318 | 37 |
| `dos-gateway` | wiring: policy engine, approvals, trusted path, signed audit | 2,556 | 4,643 | 100 |
| `dos-llm` | model gateway: OpenAI chat, Responses, Anthropic Messages | 1,908 | 292 | 7 |
| `dos-install` | MCP client config wrap, unwrap, byte-exact restore | 2,573 | 914 | 35 |
| `dos-ui` | loopback dashboard, approvals, shared home formats | 924 | 881 | 25 |
| `dos-cli` | the `decision-os` binary | 453 | 1,043 | 19 |
| `dos-conformance` | runs vectors against any adapter and diffs | 2,086 | 1,935 | 44 |
| `dos-core-adapter` | Rust adapter for the conformance runner | 902 | 0 | 8 |
| **Total** | | **21,333** | **26,235** | **820** |

CI run [52677888321](https://github.com/Aliipou/decision-os/actions/runs/52677888321): Linux 809
passed, Windows 806 passed, 0 failed, 10 ignored on each. The macOS job had not started when this was
written.

### Reading the table
- **Trusted core** is `dos-core` plus `dos-pep`: 1,038 + 581 = **1,619** code lines. The budget in
  `RUST_REWRITE.md` is 1,500, so it is **119 lines over**. No CI job enforces the budget yet
  (KNOWN_GAPS SG-15).
- **Largest crates** are `dos-install` (2,573) and `dos-decision` (2,116). Both reproduce
  Python behaviour byte for byte, which is why they are large. They are outside the trusted
  core.
- **Least tested for its size:** `dos-llm` has 7 test functions for 1,908 code lines, and
  `dos-decision` has 32 for 2,116. They also have vectors (section 5). Review has found real
  problems in both; the fixes are in PR #61 and PR #58.

## 4. Benchmarks

### 4.1 End to end (measured in CI)

The real `decision-os mcp-proxy` binary in front of a stub MCP server, one call at a time, 1,000 calls
per series after warm-up. GitHub Linux runners, commit `384128b` (parent `ad3bda0`), runs
[52415092396](https://github.com/Aliipou/decision-os/actions/runs/52415092396) and
[52448903013](https://github.com/Aliipou/decision-os/actions/runs/52448903013). The ranges cover six
runner jobs on three CPU types.

| Path | Median (p50) | p99 |
|---|---:|---:|
| Trusted path, allowed | 2.1 to 3.3 ms | 3.4 to 180 ms |
| Trusted path, denied | 0.8 to 1.2 ms | 1.4 to 77 ms |
| Legacy path, allowed | 0.9 to 1.3 ms | 1.2 to 5.3 ms |
| No gateway (stub alone) | 0.02 to 0.03 ms | 0.03 to 0.06 ms |

An allowed call on the trusted path writes two audit entries. One audit append with its anchor takes
about 0.8 to 1.1 ms, so disk writes are probably the main cost. That is not profiled. Many calls at
once, Windows and macOS were not measured. PR #71 is the first speed change for the audit log.

### 4.2 Crypto and canonical form (laptop, 2026-11-29)
Machine: Intel Core i5-7300U, 2 cores, 4 threads, 7.9 GB RAM, Windows 10. Release build,
Rust 1.96.0 GNU toolchain. Median of 7 runs. One thread. Cold CPU boost is not controlled.

| Operation | Median | Per second |
|---|---:|---:|
| Ed25519 sign, domain separated | 25,989 ns | 38,477 |
| Ed25519 `verify_strict` | 59,904 ns | 16,693 |
| Strict JSON parse, 190-byte action | 4,970 ns | 201,195 |
| JCS (RFC 8785) of that action | 2,863 ns | 349,296 |
| Fingerprint (JCS + SHA-256) | 5,766 ns | 173,424 |
| Verdict compose, 4 evaluators | about 1 ns (the compiler folds it) | not meaningful |
| PEP crypto path (parse + fingerprint + verify) | 54,746 ns | 18,266 |

Reading: one signature check dominates the per-call cost. A call costs about 55 microseconds
of crypto, so the crypto alone would allow about 18,000 calls per second on one core of this
laptop. The real limit is far lower; see section 4.1.

The benchmark program is a throwaway outside the repo. It is not committed.

### 4.3 Size and quality gates

| Gate | Target | Measured | State |
|---|---|---|---|
| Trusted core code lines | 1,500 | 1,619 | over by 119, not enforced in CI |
| Tests | all pass | 0 failed on Linux and Windows | macOS job still queued |
| Conformance vector files | n/a | 795 | see section 5 |
| Kani harnesses in CI | all verify | 20 of 20 | one more, in `dos-consent`, is not run in CI |
| Lean theorems | no `sorry`, standard axioms | 915 in 9 files | checked in CI |
| Weakened-hypothesis mutants of the top theorem | all must fail to prove | 15 of 15 | checked in CI |
| Fuzz targets | build and run briefly | both fuzz jobs pass | short runs only |
| Dependencies | no open advisory | `cargo-deny` and `cargo-audit` pass | checked in CI |
| Bypass attacks as the agent's own Linux user | all refused | pass | `gate-user` workflow |

## 5. Conformance vectors

Vectors are language neutral cases in `conformance/vectors/<area>/`. An adapter reads one
case per line and the runner diffs the answers. Where the Rust code deliberately differs
from the oracle, the vector records both: `oracle_expected` and `expected`.

| Area | Files | What it covers |
|---|---:|---|
| `policy` | 331 | gateway policy rules, profiles, errors |
| `install` | 109 | client config wrap, unwrap, restore |
| `meet` | 108 | the verdict lattice, parse, compose |
| `jcs` | 106 | RFC 8785 canonical form |
| `sign` | 84 | domain tags, `kid`, strict verification, small-order keys |
| `llm` | 26 | model gateway rewrites |
| `audit` | 16 | chain, truncation, fork, anchors |
| `selftest` | 15 | the runner itself |
| **Total** | **795** | |

Not yet covered: the `executor` area (every refusal of the PEP, KNOWN_GAPS CS-1), `mcp`,
`fingerprint`, `authority`, `attenuation`, `guardrails`. The Rust adapter answers
selftest, audit, jcs, meet, sign, policy, llm and install (merged from `task/adapters`).

## 6. Proofs

**The full table, layer by layer, is in [PROOF_STATUS.md](PROOF_STATUS.md).**

| File | Models | Theorems |
|---|---|---:|
| `formal/audit/Audit.lean` | hash chain of `dos-audit` | 10 |
| `formal/audit/Verdict.lean` | verdict lattice of `dos-core` | 12 |
| `formal/authority/Authority.lean` | attenuation, delegation, expiry, epoch, revocation | 27 |
| `formal/core-v2/CoreV2.lean` | legitimacy and consent rules | 161 |
| `formal/pep/Pep.lean` | verdict composition and one-time spend | 21 |
| `formal/pep/PepDurable.lean` | durable clock mark and restart | 20 |
| `formal/stack/Stack.lean` | the whole stack and the top theorem | 116 |
| `formal/stack/Discharge.lean` | the layer models connected to the top theorem | 387 |
| `formal/stack/Regressions.lean` | red-team attacks on the model, each refuted | 161 |
| **Total (Lean 4.36.0, in CI)** | | **915** |

The two generated files repeat theorems of the layer files, so the total is not a count of
different theorems. 20 Kani harnesses check pure functions of the real code for bounded inputs. The
Rocq/Iris models in `formal/iris/` are not built in CI.

These are proofs of the design. Proofs of the Rust code itself exist for the enforcement point, the
authority chain and the consent gate, on the branches `refine/pep`, `refine/authority` and
`refine/fdk`. They are not merged. For the current code, the link between model and code is tests,
vectors and Kani.

Known limit: the lattice proofs cover the final verdict, not the obligation of each input. A signed
LIMIT could get lost next to a live CONTAIN (E14). The enforcement point handles this, and a test
pins it, but `Pep.lean` does not state it.

## 7. State and open work

State on 2026-12-30. `rust/integrate` is the default branch. `main` holds the older, mostly Python
state, and all its commits are also in `rust/integrate`.

**Merged since the last version of this page:** the trusted path (#17), consent v2 (#35), the audit
lock (#39), the restart double-spend fix (#42), the audit key id (#44), the durable clock mark (#46)
and CI on this branch (#68). #44 and #46 still need the owner's review after the fact.

**Open security work:**
- #58: automatic allow of reads only with safe arguments. Review found more cases; being fixed.
- #60: make the trusted path the only MCP path. In review.
- #61: refuse model answers and arguments that cannot be read exactly. Being fixed.
- #45, #62: audit log behaviour after a failed write, and log text that cannot be faked.
- #38, #64: revocation on the trusted path. #38 was rejected in review and #64 depends on it.
- #57: the signing key in its own process.
- #37: an OS sandbox for tools and for the agent.
- The signed delegation chain is not called on the live path. There is no PR for this yet.

**Open proof work:** see [PROOF_STATUS.md](PROOF_STATUS.md).

**Notes on parts that are merged:**
- **PR #17** (`task/trusted-path-1`): red-team round 1 (RT-TP1-01..04: forged and reused
  approval ids, float arguments, model route variants) fixed with the repros kept; approvals
  lift an Ask only through a human-resolved record and are spent once. Verifier round 1
  (2026-12-22) asked for changes; round-2 fixes: consent v2 merged in and the minter asks
  the consent-wrapped engine (S1-1), the kernel key gets an owner-only ACL on Windows,
  decisions bind the hints (`context_digest`, PEP `context_mismatch`), docs corrected (no
  Kani harness for mint; proptest). rt_tp1_03 as changed: owner accepted 2026-12-22. Needs
  verifier round 2. See `status/trusted-path-1.md`.
- **The gate as its own Linux user:** the
  agent never holds the credential. Mode 1: `deploy/systemd/`
  (socket 0660 group `dos-agent`, `Accept=yes` so the unchanged `mcp-proxy --path trusted`
  serves each connection; token via `LoadCredential=`; hardening). Mode 2: `deploy/ssh/`
  (gate on a separate Linux host, sshd `ForceCommand`; also serves Windows agents).
  `scripts/close_bypass.sh` runs every bypass attack as the agent; CI
  `.github/workflows/gate-user.yml` on `ubuntu-latest` under real systemd. Guide:
  `docs/gate-setup.md`; gap row MED-1 in `spec/KNOWN_GAPS.md`; evidence `status/gate-user.md`.

**Not done:** the `executor` and `mcp` vectors, `dos-py` (Phase 4), signed release binaries
(Phase 5), speed under many calls at once, and long fuzz runs.

## 8. Reproduce every number

| Number | Command |
|---|---|
| Tests passed | the `rust-strict` CI run; sum the `test result` lines of one OS |
| Test functions | `grep -rhcE '#\[(tokio::)?test\]' crates/<crate>`, summed |
| Code lines | non-blank, non-comment lines in `crates/*/src/*.rs`, minus text from the first `#[cfg(test)]` or `#[cfg(kani)]` |
| Vectors | `find conformance/vectors -name '*.json' \| wc -l` |
| Lean theorems | `grep -cE '^(theorem\|lemma) '` over `formal/**/*.lean` |
| Kani harnesses | `grep -rn '#\[kani::proof\]' crates \| wc -l` |
| End-to-end speed | branch `ci/perf-baseline`, its workflow |
| Crypto speed | a release build that loops each `dos-core` call, median of 7 runs of N iterations |
| Escalations | `grep -cE '^## E[0-9]+' ESCALATION.md` |
