# Finding DEC-FF-01: balanced profile auto-allows any argument through a read-named tool

Found by: an end-to-end attack on a test server (reported by the lead, 2026-12-25). Recorded and
fixed on branch `fix/classify-freeform` (base `origin/rust/integrate` ad3bda0). Revision 2
(2026-12-26) follows the owner's decision on ESCALATION.md E44: an allow-list instead of the
first version's list of dangerous keys, severity S0, and observe mode never lifting this ask.

| id | sev | summary | test |
|---|---|---|---|
| DEC-FF-01 | **S0** (gate bypass, `docs/agents/REDTEAM.md` severity table; owner decision 2026-12-25) | `classify_tool` decides read/write from the tool NAME and hints only. `query_database {"sql": "DROP TABLE users"}` has the read verb `query`, so the balanced profile (`eval.rs` `Profile::Balanced if kind == ToolKind::Read => Decision::Allow`) ALLOWed it without asking, and the test server's table was dropped. The oracle does the same (`policy.py evaluate`: `"allow" if kind == "read"`), so no oracle-generated vector could catch it. The PDP's observe mode then lifted even the fixed Ask to Allow. | Permanent red-team: `crates/dos-decision/tests/rt_dec_ff_01.rs`, `crates/dos-gateway/tests/rt_dec_ff_01_gateway.rs`, vectors `conformance/vectors/policy/redteam-dec-ff-01-*.json` (5). Rule: `crates/dos-decision/tests/readonly_allowlist.rs`, vectors `evaluate-roargs-*`, `pdp-roargs-*`. |

Not previously recorded: `spec/KNOWN_GAPS.md`, `findings/decision-redteam.md` (its negative result
"tool-name classification ... not bypassed in reading" covers only name-vs-hint precedence) and
`ESCALATION.md` E11 do not mention it.

Why S0: the red-team table lists "gate bypass" as S0. Under balanced, the gate's promise is
"read-only tools run, everything else asks"; a state-changing effect (a dropped table) ran with
no approval because the gate trusted a name chosen by the server.

## Root cause

The tool name and `hint:readonly` are chosen by the MCP server and describe intent, not what a
given call does. A tool that takes free-form input can do anything that input can say, whatever
its name. A list of dangerous argument keys (revision 1) fails open on the next key nobody
listed (`q`, `input`, `filter`, `pipeline`, ...).

## Fix (deliberate divergence from the oracle, ESCALATION.md E44, adopted by the owner)

In `evaluate` (not `classify_tool`, whose oracle-facing answer and `classify` vectors stay
unchanged), a strictly narrowing step before the profile fallback: under `balanced`, a tool
classified `read` (by name or by `hint:readonly`) is auto-allowed only when EVERY argument is
known to be safe. Otherwise it asks, with the constant reason `balanced profile asks for
read-only tools unless every argument is known to be safe (<why>)`, where `<why>` is one of
`unknown argument key`, `argument value is not of the expected kind`, `arguments are not an
object` (never caller text). Unchanged: the purpose (`profile:balanced:read`, bound into the
action fingerprint), deny rules, allow/ask rules, learned choices, `open` and `strict`, write and
unclassified tools, and the static check (`tools/list`, no arguments).

In `authority_verdict` (the oracle-shaped PDP), observe mode no longer lifts this Ask: it takes
the enforce path (DEFER, or ALLOW only for an approved exact action) with the reason prefix
`observe mode does not lift a ask: `, the same words the gateway engine uses. The gateway engine
already never lifted an Ask or Deny in observe mode (trusted-path-1); `rt_dec_ff_01_gateway.rs`
pins it for this call. Since the owner decision on E45 (2026-12-29) the PDP's observe mode lifts no
Ask and no Deny at all (vectors `pdp-observe-*-kept` supersede `pdp-14`/`pdp-15`).

### The allow-list

A key is known-safe if its raw form uses only ASCII letters, digits, `_` and `-`, and its
normalised form (split like a tool name: camelCase, `_`, `-`; joined with `_`, so `fileName`,
`file-name` and `FILE_NAME` are `file_name`) is in one of three lists, each with a value kind:

| kind | keys | value allowed |
|---|---|---|
| identifier | `path paths file files filepath file_path file_paths filename file_name filenames dir dirs dir_path directory directories id ids name cursor encoding` | a string with no control characters, an integer, null; or an array of strings/integers |
| number | `limit offset page page_size per_page start end line lines start_line end_line depth`, and `max_<anything>` | an integer or float, null; or an array of integers |
| flag | `recursive` | true, false, null |

Arguments that are not an object ask. An object value is never allowed, so a nested key is never
trusted and the check needs no recursion. An empty object allows (`list_repos {}`).

Why these keys: they are the arguments of the plain reads the profile is meant for (file and
directory reads and listings, lookups by id or name, pagination, line ranges, depth and size
bounds) in the reference MCP servers and common tools. None of them names a language, an
expression or a filter. Why the value kinds: a read tool may treat any string as data, so the
risk is free text where a number, flag or identifier belongs (`limit: "DROP TABLE users"`) and
multi-line text (a script); both ask. Identifiers keep spaces (`My Documents`) because paths and
names have them.

Deliberately NOT in the list (they ask): `query`, `q`, `sql`, `command`, `cmd`, `code`, `script`,
`statement`, `expression`, `eval`, `shell`, `input`, `filter`, `pipeline`, `pattern` (a regex or
glob is a small language), `url`/`uri` (a GET can have side effects and reach internal hosts),
`text`, `body`, `args`, `params`, `owner`/`repo`/`branch` (safe in practice, but kept out until
the owner wants a wider list). `uri` stays out by owner decision (E46, 2026-12-29: a URI can
name any scheme or host), so every MCP `resources/read` asks under balanced.

Cost (accepted by the owner, narrowing only): every read tool with any other argument now asks
under balanced (`search {query}`, `fetch {url}`, `list_issues {owner, repo}`). An explicit allow
rule per tool restores it.

## Not covered (open)

- A tool whose effect is not visible in its arguments (a `get_*` that writes, a lying server
  whose `read_file {path}` executes the path). The name is still a heuristic; only an explicit
  rule or `strict` gives a guarantee.
- The `open` profile allows everything by design and is unchanged.
- A learned "always allow" for such a tool keeps allowing it (a human chose it; unchanged).
- No Lean model or proof covers the profile fallback (tests, vectors and hand mutants only).

## Revision 1 (superseded)

Commit 698f2bc asked only when a key contained a listed dangerous token (`sql`, `query`,
`command`, ...). The owner rejected it on 2026-12-25 because a key list fails open on the next
unknown name. Its test file and its 19 vectors (never pushed or merged) were replaced by the
files above; every case that still holds is carried over.
