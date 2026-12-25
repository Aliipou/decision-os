# Status: proof-obligation registry (`docs/proof-obligations`)

Branch `docs/proof-obligations` off `origin/rust/integrate` @ ad3bda0. Local commits only: push to
GitHub returns 403 for the agent account (owner is fixing the token).

## What is here

- `assurance/obligations.toml`: 317 rows, one per obligation, levels L0-L7. Source of truth.
- `assurance/PROOF_OBLIGATIONS.md`: generated from the TOML (`--write`). Summary counts and the
  top-15 list are at the top.
- `scripts/check-obligations.py`: the checker and its planted-case self-test.
- `.github/workflows/formal.yml`: new job `obligations` (self-test, local check, informational
  `--remote` check). `formal.yml` is not a kit/CODEOWNERS path (`scripts/check-protected.sh`:
  "protected paths: unchanged"). There is no docs workflow, so the job went into `formal.yml`.

## Commands (Python 3.13, Windows)

```
python scripts/check-obligations.py --self-test      -> 39/39 cases behave as planted, exit 0
python scripts/check-obligations.py                  -> check-obligations: ok, exit 0
python scripts/check-obligations.py --remote --repo sluicegate=C:/Users/admin/sluicegate
                                                     -> check-obligations: ok, exit 0
bash scripts/check-protected.sh                      -> protected paths: unchanged, exit 0
```

`--remote` resolves rows on local-only branches (proof/closed-discharge, refine/fdk,
fix/classify-freeform) only in a clone that has them. In CI that step is informational until those
branches are pushed.

## Not done / limits

- The CI job has never run (push blocked).
- Statuses taken from branch status docs and CI runs as recorded on 2026-12-25/26. Owner-stated
  statuses (closed-discharge PROVED in the model, dos-cell `allowed` REFINED) are recorded as
  given. The rows name the missing CI run.
- The lead-reported refine/pep CI run 51272673178 returns 404 from this account and is not in the
  branch status, so L3-DOS-PEP stays PARTIAL.
- 60 `*-E2E-nn` rows are imported from the 2026-12-22 assurance baseline without re-verification.
- I10-I12 are not defined in any source read (row L0-INV-I10-12).
