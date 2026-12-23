# status/supersede: conformance vector supersession (E12 option 1)

Branch task/supersede = origin/rust/integrate + merge of origin/fix/install (conflicts in
dos-install entry.rs and jsonfile.rs resolved keeping the install fixes and the clippy/fmt cleanups).

## What changed
- spec/CONFORMANCE.md: optional `supersedes` field and a Supersession section.
- crates/dos-conformance vector.rs: parses `supersedes` (and `divergence`); hard loader errors for a
  missing target, a target in another area, self, a target that itself supersedes (chains, cycles),
  empty/malformed/duplicate lists, no oracle_expected/gap/divergence.
- runner.rs: non-oracle skips superseded vectors, prints `superseded  area/name  (superseded by x)`,
  counts them in the summary and JSON report; oracle mode runs them.
- Five of the seven new install vectors got `supersedes` (the other two, json-lookalike-shapes-are-wrapped
  and json-uninstall-ignores-lookalike, have no old counterpart):
  json-wrapped-lookalike-without-original-command -> json-wrapped-without-original-command;
  codex-wrapped-lookalike-uninstall-ignored -> codex-wrapped-without-original-command;
  json-duplicate-keys-refused -> json-duplicate-keys, json-duplicate-keys-app-edit;
  json-null-or-empty-url-is-stdio -> json-remote-entries-untouched;
  json-numbers-lexemes-preserved -> json-numbers-python-format.
- dos-install tests/vectors.rs honours supersession and asserts all six old vectors stay superseded.
- dos-core-adapter install handler: never an oracle; the runner does not send it superseded vectors (doc note).

## Evidence
- dos-conformance tests: supersession_skips_old_vector, supersession_oracle_still_runs_old,
  bad_supersession_is_a_hard_error ... ok; dos-install vectors: 1 passed; redteam_install 12 passed.
- Real runner: `summary: 795 cases (ok 788, FAIL 0, unsupported 1, MISSING 0, MALFORMED 0, TIMEOUT 0, superseded 6), extra lines 0` result: PASS
  Per area ok: audit 16, install 102 (+6 superseded, 1 unsupported symlink), jcs 106, llm 26, meet 108, policy 331, selftest 15, sign 84.
- fmt --check and clippy -D warnings clean.

## Not done / open
- Pre-existing Windows environment failures, unrelated to this change: adapter_failures
  `orphan_holding_stderr_does_not_hang` (30 s wait on Windows) and redteam_runner h10, h11 x2, h14, h3
  (no working python/yes on this host).
- Oracle-mode runs of the real oracle were not possible here (Python unavailable).
