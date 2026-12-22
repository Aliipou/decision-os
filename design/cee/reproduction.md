# Reproduction: CEE gap analysis

Date 2026-12-22. Read-only inspection: no `cargo`, `lean`, `lake` or test was run (disk: C: 1.3 GB
free, D: 3.1 GB free at start). Every class in `findings.md` rests on file:line reads at the
SHAs below; "PROVED" rows cite CI runs or the F1 status document, not a re-run by me.

## Tools

- git 2.56.1.windows.1 (Git Bash on Windows 10 19045)
- gh CLI (PR list, run list)
- Python 3.13 (`-I`) only to write `status.json` from a table (script kept in the session
  scratchpad, `mkstatus.py`; the table is reproduced in `status.json` itself)

## Refs

| Ref | SHA |
|---|---|
| decision-os `origin/rust/integrate` (base of `design/cee`) | faf0415bf685cdc801d2c512925736766471bdd3 |
| `origin/task/trusted-path-1` (PR #17) | caaf5011f68ae2914eaed73f62be8cb55ddd5a84 |
| `origin/task/broker` (PR #18) | a6627d52b4ba2e2567e3ff7347f6ed13a870a9a9 |
| `origin/infra/effect-mediation-ready` (PR #29) | fd2e1e46a79be0471d76f5d2b32a3bb473558f3c |
| `origin/task/os-boundary` (PR #37) | ecee7ab5c91125ca312f2e6f4dfd464897a289c9 |
| `origin/fix/pep-durable-clock` (PR #42) | a88da633850c5c273b7def7908d8a0935e64db22 |
| `origin/verif/methods-a` (PR #43) | 3f65b3728c935dcf73f324a1abd007ab3a4c48e7 |
| `origin/task/constitution` (no PR) | 37ae394139238f19e49f2fe3d6f24753ca6a18a0 |
| `formal/f1-stack` (LOCAL ONLY, D:\dos-wt\f1; `origin/formal/f1-stack` does not exist) | 41578fcd28ae6a729d524beefee4d140459416a7 (worktree has uncommitted edits to Stack.lean / Discharge.lean*; only the commit was read, via `git show 41578fc:`) |
| sluicegate `origin/main` (C:\Users\admin\sluicegate) | 80b28edadd42caa034290198e7567620fcdd866e |
| CI formal.yml on rust/integrate faf0415 | run 51035675911, success (gh run list) |

## Commands

```sh
git -C C:/Users/admin/decision-os fetch origin
git -C C:/Users/admin/decision-os worktree add D:/dos-wt/cee -b design/cee origin/rust/integrate
cd D:/dos-wt/cee

# mediation gap: dependency edges and code references
for c in crates/*/; do grep -nE '^dos-[a-z-]+ *=' $c/Cargo.toml; done
grep -rn "dos_pep\|dos_store\|dos_authority" --include=*.rs --include=Cargo.toml crates \
  | grep -v "^crates/dos-pep\|^crates/dos-store\|^crates/dos-authority"     # -> no output
grep -n "fn gate_call\|fn release\|self.engine.decide" crates/dos-exec/src/proxy.rs  # 591, 737, 783, 842

# PEP, fingerprint, audit
sed -n 1,176p crates/dos-pep/src/lib.rs; sed -n 1,210p crates/dos-pep/src/check.rs
sed -n 1,124p crates/dos-pep/src/audit.rs; sed -n 1,113p crates/dos-core/src/fingerprint.rs
grep -rnE "fn (halt|stop|kill|isolate|quarantine)" crates      # only test helpers

# Lean models on the base
grep -n "^theorem" formal/pep/Pep.lean formal/authority/Authority.lean formal/audit/*.lean formal/core-v2/CoreV2.lean
sed -n 585,626p formal/core-v2/CoreV2.lean; sed -n 1400,1440p formal/core-v2/CoreV2.lean
sed -n 356,421p formal/authority/Authority.lean
gh run list --repo Aliipou/decision-os --branch rust/integrate --workflow formal.yml --limit 3

# docs
cat oracle/decision-os-min/docs/BYPASS_INVARIANTS.md oracle/decision-os-min/docs/THREAT_MODELS.md
cat spec/INVARIANT_MAP.md spec/KNOWN_GAPS.md design/executor.md

# F1 model (local)
git -C D:/dos-wt/f1 show 41578fc:formal/stack/Stack.lean | sed -n 1,420p
git -C D:/dos-wt/f1 show 41578fc:status/f1-stack.md

# PR branches
for b in task/os-boundary task/trusted-path-1 task/broker infra/effect-mediation-ready fix/pep-durable-clock; do
  git diff --stat origin/rust/integrate...origin/$b; done
git show origin/task/trusted-path-1:crates/dos-gateway/src/lib.rs | sed -n 76,90p   # GatePath::Legacy default
git show origin/task/trusted-path-1:crates/dos-exec/src/proxy.rs | sed -n 880,890p
git show origin/task/broker:design/broker.md; git show origin/task/broker:crates/dos-broker/src/lib.rs
git show origin/task/os-boundary:formal/os-boundary/Boundary.lean | sed -n 184,250p
git show origin/task/os-boundary:design/os-boundary.md
git show origin/task/constitution:design/constitution.md
git show origin/infra/effect-mediation-ready:status/effect-mediation-ready.md
git show origin/fix/pep-durable-clock:design/pep-durable-clock.md

# sluicegate
git -C C:/Users/admin/sluicegate show origin/main:authgate-kernel/src/sandbox.rs | sed -n 95,215p
git -C C:/Users/admin/sluicegate show origin/main:THREAT_MODEL.md | grep -n "^#"

# gap inventories
grep -nE "^E2E-[0-9]+" C:/Users/admin/Desktop/claude.md          # 104 rows
grep -nE "mediat|manifest|reconcil|constitution|halt" D:/dos-wt/gap-ledger/docs/GAP_LEDGER.md
```

## Proved / tested / assumed / unknown (contract item 9)

- Proved (model, CI): Pep.lean, Authority.lean, Audit.lean, CoreV2.lean theorems cited, formal
  run 51035675911 on faf0415.
- Proved (model, no CI): F1 Stack.lean and PepDurable.lean @41578fc (local); #37 Boundary.lean
  (PR branch; its CI run not checked by me).
- Tested (by others, CI cited in KNOWN_GAPS / PR status docs): fingerprint binding, refusal
  audit, spent store race, broker fs/http adversarial tests.
- Assumed: A-ATOM (spend atomicity), EUF-CMA, FpNoCollision (F1 ledger); #37 `Enforces`
  hypotheses about the Linux kernel.
- Unknown / not verified by a run: the control-plane reachability finding (N2) is from reading
  the broker code (no check exists); no reproduction test was written (out of scope: no code).
  Prior-art statements in design.md section 7 are unverified (no web access used).
