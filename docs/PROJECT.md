# Decision OS: project guide

Measured on 2026-11-29 on branch `rust/integrate` after merging the gateway and pep fixes, owner-domain and the standards task (PR #2, draft).
Every number below was measured, not estimated. "Measured" means a command in the last
section was run. Where something was not measured, the text says so.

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

Code lines are non-blank, non-comment lines outside `#[cfg(test)]` and Kani blocks. Test
lines are everything under `tests/`. Tests are the results of one full workspace run
(9 min 27 s).

| Crate | Role | Code | Test lines | Tests passed | Failed | Ignored |
|---|---|---:|---:|---:|---:|---:|
| `dos-core` | canonical form (JCS), fingerprint, verdict lattice, Ed25519 | 994 | 2,517 | 125 | 0 | 4 |
| `dos-pep` | policy enforcement point: verify, bind, expire, spend once, audit, run | 520 | 1,428 | 49 | 0 | 0 |
| `dos-authority` | signed capabilities, attenuation, delegation, builtin PDP | 1,030 | 2,645 | 137 | 0 | 0 |
| `dos-audit` | hash-chained, signed audit log, verifier, anchors | 839 | 2,822 | 74 | 0 | 4 |
| `dos-store` | one-time spend of token ids (memory, file, sqlite) | 624 | 1,232 | 32 | 0 | 0 |
| `dos-decision` | gateway policy: TOML rules, profiles, learned choices | 2,116 | 494 | 32 | 0 | 0 |
| `dos-exec` | stdio MCP proxy that gates every `tools/call` | 1,437 | 1,014 | 35 | 0 | 0 |
| `dos-gateway` | wiring: policy engine, approvals, signed audit | 350 | 848 | 21 | 0 | 0 |
| `dos-consent` (ws/consent, 2026-12-15, not in the totals) | consent v2: fingerprint-bound records, WYSIWYS rendering, disclosure, right class, capacity, revocation, fraud, duress | 1,416 | 2,124 | 28 (63 vectors) | 0 | 0 |
| `dos-llm` | model gateway: OpenAI chat, Responses, Anthropic Messages | 1,908 | 292 | 9 | 0 | 0 |
| `dos-install` | MCP client config wrap, unwrap, byte-exact restore | 2,573 | 914 | 30 | 0 | 0 |
| `dos-ui` | loopback dashboard, approvals, shared home formats | 883 | 881 | 25 | 0 | 0 |
| `dos-cli` | the `decision-os` binary | 396 | 959 | 16 | 0 | 0 |
| `dos-conformance` | runs vectors against any adapter and diffs | 2,076 | 1,861 | 36 | 5 | 0 |
| `dos-core-adapter` | Rust adapter for the conformance runner | 902 | 0 | 8 | 0 | 0 |
| **Total** | | **16,648** | **17,907** | **629** | **5** | **8** |

The 5 failures are Windows-only environment failures in `dos-conformance`
(`orphan_holding_stderr_does_not_hang`, `rt_h3`, `rt_h10`, `rt_h11` twice, `rt_h14`). They need
a working `python` or `yes` on the host, which this machine does not have. They are not
skipped. They run in Linux CI.

### Reading the table
- **Trusted core** is `dos-core` plus `dos-pep`: 994 + 520 = **1,514** code lines. The
  budget in `RUST_REWRITE.md` is 1,500. It is **14 lines over**, and no CI job enforces the
  budget yet (KNOWN_GAPS SG-15). Moving the fingerprint into `dos-core` (commit 884fc3f)
  added 26 lines net. Open item: trim it or measure it by a script in CI.
- **RT-4 fix (`fix/pep-durable-clock`, not merged, not in the counts above):** the spent
  store keeps a durable high-water mark (`design/pep-durable-clock.md`). It adds about 25
  code lines to `dos-core` (two defaulted `SpentStore` methods) and about 15 to `dos-pep`,
  which widens the trusted-core overrun.
- **Largest crates** are `dos-install` (2,573) and `dos-decision` (2,116). Both reproduce
  Python behaviour byte for byte, which is why they are large. They are outside the trusted
  core.
- **Least tested for its size:** `dos-llm` has 9 tests for 1,908 code lines, and
  `dos-decision` has 32 tests for 2,116 lines. They have vectors (section 5) but no
  red-team round beyond `dos-decision`.

## 4. Benchmarks

### 4.1 Speed (measured)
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
of crypto, so one core of this laptop can admit about 18,000 calls per second before spend,
audit and store I/O. Those three were **not measured**. The spend store and audit append
are fsync-bound and will be far slower than the crypto. No end-to-end latency number exists
yet. That is an open item.

The benchmark program is a throwaway outside the repo. It is not committed.

### 4.2 Size and quality gates

| Gate | Target | Measured | State |
|---|---|---|---|
| Trusted core code lines | 1,500 | 1,514 | over by 14 |
| Tests passing, Windows run | all | 629 of 634 | 5 environment failures (pass in Linux CI) |
| Conformance vector files | n/a | 795 files, 941 named cases | see section 5 |
| Kani harnesses | all prove | 20 (11 `dos-core`, 9 `dos-authority`) | all verify in CI |
| Lean theorems | 0 `sorry`, standard axioms | 68 in 4 files | checked locally with Lean 4.36.0, CI pending |
| Fuzz targets | build in CI | 5 written in `fuzz/` | build and CI run not verified (the audit target was never built, status/audit.md) |
| Locked dependencies | no open advisory | 104 packages | 1 open: RUSTSEC-2026-0573 in the frozen oracle (E9) |
| Workflows | n/a | 11 | all green on `ecb093b` except supply chain |
| Red-team rounds | each crate | 8 findings files | none yet on store, exec, llm, ui, cli |
| Verifier rounds | each crate | 0 | not started |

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

| File | Models | Theorems |
|---|---|---:|
| `formal/audit/Audit.lean` | hash chain of `dos-audit` | 8 |
| `formal/audit/Verdict.lean` | verdict lattice of `dos-core` | 12 |
| `formal/authority/Authority.lean` | attenuation, delegation, expiry, epoch, revocation | 23 |
| `formal/pep/Pep.lean` | verdict composition and one-time spend | 21 |
| `formal/core-v2/Revocation.lean` (ws/revocation) | holder-only revocation, cascade, staleness bound, irrevocability, sequenced determinations (replay never lifts, as a state result and tied to `Allow`), the clock bound on a determination's sequence, future-only | 29 |
| **Total (Lean 4.36.0)** | | **97** |

Plus the TLA+ model of the mint/revoke/spend race and of replayed determinations,
`formal/revocation/RevocationRace.tla` (TLC: the safe config passes; the no-re-check and
no-sequence-gate mutant configs fail as intended).

On `ws/consent` (not merged): `formal/core-v2/CoreV2.lean` gains a `ConsentV2` block of 39
theorems (161 `theorem` declarations in the file, 2026-12-16) (consent v2 validity rule, `decideC_allow_iff`, WYSIWYS, inalienable, fraud,
future-only revocation, duress), axioms standard only (`status/consent.md`).

Plus 20 Kani harnesses on the real code (bounded), and Rocq/Iris models of the old
delegation walk in `formal/iris/` (prior art, not built in CI).

What is proved is a model of the design. What links the model to the Rust code is tests,
vectors and Kani on the pure functions. There is no refinement proof yet. The route to one
is in `formal/README.md`: differential tests, then Aeneas to Lean, then Verus if needed.

Known limit of the lattice proofs: they cover the final verdict, not each input's obligation.
That gap let a signed LIMIT be lost against a live CONTAIN (E14). It is fixed in the PEP
(a LIMIT from any input owes a minimized payload) and pinned by `rt_fail_signed_limit_obligation_survives_live_contain`,
but the Lean model of composition still does not state it.

Stack level (F1/F2, branch `formal/f1-stack`, local): `formal/stack/Stack.lean` states
No Unauthorized Effect for the whole stack and proves it (`Stack.no_unauthorized_effect`) from
10 per-layer obligations and 3 named hypotheses (EUF-CMA, fingerprint collision resistance,
crash model). FDK (CoreV2), authority (dos-authority and the sluicegate chain model), PEP and
audit are discharged by the existing models (model proofs only). Kernel signing, executor,
canonicalization and complete mediation are OPEN. Status and the F3 list are in
`status/f1-stack.md`.

## 7. State and open work

- **Consent v2 (`ws/consent`, local, not pushed):** `dos-consent` and the gateway's
  `ConsentEngine`; owner items E-B1 to E-B9 in `ESCALATION.md` (E-B7, E-B8 decided
  2026-12-17). Review round 1 (bug-hunter, S3 B1-B3) fixed on 2026-12-16: all-or-nothing
  consume with a durable `FileUseLog`, a high-water clock for consent decisions and
  receipts, scan-order independent gate. Review round 2 (F1-F3) fixed on 2026-12-17: the use
  log is OS-locked and re-read per spend (shared by processes), the high-water mark and the
  received revocations/disavowals are persisted, decisions never precede the latest receipt,
  and out-of-window clock readings are refused. A verified waiver now denies even with a
  stale source (E-B7).
- **PR #2** (`rust/integrate`) is a draft. Every check is green except the supply chain job.
- **Open escalations** (16 entries, E1 to E16): E1 to E7, E9, E10, E13, E15 (when `verify_chain`
  becomes owned-only) and E16 need an owner decision. E14 is fixed (option 1, 9b92e58). The one
  that blocks the merge is E9: the supply-chain job in the frozen oracle's CI fails on
  RUSTSEC-2026-0573. A time-boxed ignore under `conformance/oracle-locks/` is prepared but not
  wired in, because it weakens a security gate and the owner decides that.
- **Merged into `rust/integrate` (local, not pushed):** `fix/pep-gateway`, `task/owner-domain`
  (with its Lean theorem), `task/strict`. `review/rt-pep` is inside `fix/pep-gateway`.
- **PR #17** (`task/trusted-path-1`): red-team round 1 (RT-TP1-01..04: forged and reused
  approval ids, float arguments, model route variants) fixed with the repros kept; approvals
  lift an Ask only through a human-resolved record and are spent once. Verifier round 1
  (2026-12-22) asked for changes; round-2 fixes: consent v2 merged in and the minter asks
  the consent-wrapped engine (S1-1), the kernel key gets an owner-only ACL on Windows,
  decisions bind the hints (`context_digest`, PEP `context_mismatch`), docs corrected (no
  Kani harness for mint; proptest). rt_tp1_03 as changed: owner accepted 2026-12-22. Needs
  verifier round 2. See `status/trusted-path-1.md`.
- **Complete mediation at the OS boundary (`task/gate-user`, pushed, no PR):** the gate as
  its own Linux user so the agent never holds the credential. Mode 1: `deploy/systemd/`
  (socket 0660 group `dos-agent`, `Accept=yes` so the unchanged `mcp-proxy --path trusted`
  serves each connection; token via `LoadCredential=`; hardening). Mode 2: `deploy/ssh/`
  (gate on a separate Linux host, sshd `ForceCommand`; also serves Windows agents).
  `scripts/close_bypass.sh` runs every bypass attack as the agent; CI
  `.github/workflows/gate-user.yml` on `ubuntu-latest` under real systemd. Guide:
  `docs/gate-setup.md`; gap row MED-1 in `spec/KNOWN_GAPS.md`; evidence `status/gate-user.md`.
- **`ws/revocation`** (workstream A, E41, PR #38; rust/integrate (with #17, #39, #42, #48, #51) merged in on 2026-12-29): holder-only
  revocation of a capability subtree, k-of-n attested disqualification with cascade, the
  append-only and audited `RevocationRegistry`, the minter's `mint_with_chain`, the PEP's
  re-check after the spend, and the `StalenessBound` fail-closed wrapper. Review round 1
  (RV-1 to RV-4) is fixed: per-subject determination sequence, one verified acceptance rule
  on every path, a sync time clamped to the local clock, a hash-chained log, signed attestor
  rotation, and a minter high-water clock. Review round 2 (RV2-1 to RV2-4 and four
  suspicions) is fixed locally: a determination's `at_ms` is bounded by the trusted clock
  plus 5 minutes (audited refusal), the first sequence must be positive, out-of-range clock
  readings are ignored, holder and anchor revocations use the trusted clock, anchor
  revocations need a registry anchor key, and sync clamps are coalesced and fail closed;
  the sequenced Lean model is now tied to `Allow`. See `design/revocation.md` and
  `status/revocation.md`. Owner items E-A1 to E-A7 are in ESCALATION (E-A6 and E-A7 decided by the owner on 2026-12-17; the owner-signed sequence reset of E-A6 is follow-up work, not built).
  Merge of 2026-12-25: one kernel signing path (`decide_full`) signs both the hints
  (`context_digest`, #17) and the chain binding; `mint_with_chain` now signs the hints too;
  the PEP reads the revocation epoch after #42's durable clock and re-checks revocation after
  the spend at the raised mark; `TrustedPath::with_revocations` gives the gateway trusted
  path a live revocation source (default still `NoRevocationStore`; tests
  `crates/dos-gateway/tests/tp_revocation.rs`).
- **Not done:** the `executor` and `mcp` vectors; `dos-py` (Phase 4); the signed release
  binaries (Phase 5); an end-to-end latency benchmark; fuzz targets in CI; any verifier
  round; the `dos-pep` Kani and fuzz targets.

## 8. Reproduce every number

| Number | Command |
|---|---|
| Tests | `cargo test --workspace --no-fail-fast`, sum the `test result` lines |
| Code lines | non-blank, non-comment lines in `crates/*/src/*.rs`, minus text from the first `#[cfg(test)]` or `#[cfg(kani)]` |
| Vectors | `find conformance/vectors -name '*.json' \| wc -l` |
| Lean theorems | `grep -cE '^(theorem\|lemma) '` over `formal/**/*.lean` |
| Kani harnesses | `grep -rn '#\[kani::proof\]' crates \| wc -l` |
| Speed | a release build that loops each `dos-core` call, median of 7 runs of N iterations |
| Escalations | `grep -cE '^## E[0-9]+' ESCALATION.md` |
