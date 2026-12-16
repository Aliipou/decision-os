# Red team: dos-decision (first pass, written before reading design/ and status/)

Hypotheses (ranked):
H1 TOML 1.1 syntax (toml_edit 0.25) accepted where the oracle (tomllib, TOML 1.0) rejects: `\x41`, `\e` escapes.
H2 Quadratic work in path normalisation / expandvars on large argument values (hang, S2).
H3 Learned-choice key `client|server|tool` is ambiguous when fields contain `|` (collision).
H4 Duplicate keys / tables, huge or deep TOML input.
H5 Unicode lowercase differences (glob_ci) vs Python.
H6 Path rules: traversal, case, UNC, drive letters, 8.3 names; non-pathlike deny patterns see raw text.
H7 Rule order: first match wins, a later deny is shadowed by an earlier allow (design property).
H8 Default-allow leaks: unknown tool under `open`; non-object payload turns arg rules off.
H9 Panics in glob translation / slicing.
H10 Deeply nested JSON args: recursion in dumps / drop.

## Findings (tests: crates/dos-decision/tests/redteam_decision.rs, all fail today)

| id | sev | summary | test |
|---|---|---|---|
| RT-DEC-01 | S2 | toml_edit 0.25 parses TOML 1.1: `"\x73trict"` and multi-line inline tables load; oracle (tomllib 1.0) rejects with invalid TOML. Policy meaning differs between oracle and Rust (oracle/Rust disagreement: escalate per CLAUDE.md). | rt_dec_01_toml_1_1_escape_rejected, rt_dec_01b_toml_1_1_inline_table_newline_rejected |
| RT-DEC-02 | S2 | normalize_path is quadratic (nt separator runs: `comps.remove`; nt `%`/quote handling re-copies the tail; posix expandvars copies the tail per substitution). 20k backslashes 0.59s, 10k to 20k grows 13x; 100k exceeds 5s. A large tool argument hangs the PDP. | rt_dec_02_nt_normpath_quadratic, rt_dec_02b_posix_expandvars_quadratic |
| RT-DEC-03 | S1 | Deny rule `args.path = "/etc/*"` does not match `path = ["/etc/passwd"]` (non-string values are matched as JSON text, no path normalisation, no element-wise match). Deny falls through to profile (allow for read tools). Same as the oracle (shared design gap), so a conformance vector will not catch it. | rt_dec_03_deny_path_bypassed_by_array_value |
| RT-DEC-04 | S3 | `learned_key` joins with `|` unescaped: remembered choice for (c, "fs\|m", t) applies to client "c\|fs", server "m". | rt_dec_04_learned_key_collision |

## Negative results (tried, held)

| class | result |
|---|---|
| duplicate keys in TOML | rejected ("duplicate key") |
| unknown top-level and rule keys | rejected |
| `\e` escape (1.1) | parsed to ESC, then rejected by vocabulary check; no acceptance |
| posix `..` traversal, `file://`, `~`, `$VAR`, `//` roots | normalised as in oracle (unit tests and vectors) |
| learned allow vs explicit deny rule | deny wins |
| glob translation slicing | read code; no unchecked indexing or panic found (not fuzzed) |
| tool-name classification | write verb wins over read and hints; not bypassed in reading |
| error to fail-open in authority_verdict | policy error and purpose mismatch both Deny |

Not done: 5-minute fuzz of parse_policy and fnmatch, differential run against oracle (Python unavailable here), deep-nesting recursion in Value dumps/drop (H10), macOS case-insensitive FS (posix path rules are case-sensitive, S3 hardening, same as oracle).
